package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/fwcheck"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// networkHandler serves the overview of the VPN: what is connected, what
// answers behind it, and whether the firewall lets it through.
type networkHandler struct {
	o     Options
	probe *prober
	// readRules is replaced in tests.
	readRules func() (*fwcheck.Ruleset, error)
	fwMu      sync.Mutex // one dump of the rules at a time
	fwWarned  bool
}

func newNetworkHandler(o Options) *networkHandler {
	return &networkHandler{o: o, probe: proberFor(), readRules: fwcheck.Read}
}

// ── Services: is something listening? ─────────────────────────────────────

// Service states.
const (
	svcOpen      = "open"         // accepts connections
	svcClosed    = "closed"       // the device answers, nothing listens on the port
	svcNoReply   = "no_reply"     // no answer
	svcPeerOff   = "peer_offline" // not tried, the peer is not connected
	svcUnchecked = "unchecked"    // no port given
	svcPartial   = "partial"      // some ports accept connections, others do not
	svcInvalid   = "invalid"      // the address is not routed to the peer any more
	// svcNotRouted: the kernel would send the check out of another interface
	// than WireGuard (no route to the network behind the peer), so it is
	// not made: it would test something outside the VPN.
	svcNotRouted = "not_routed"
)

const (
	probeTimeout = 2 * time.Second
	// probeEvery limits how often a device is bothered while somebody looks
	// at the overview; probeForced applies to the "check now" button.
	probeEvery    = time.Minute
	probeForced   = 5 * time.Second
	probeParallel = 32
)

type probeResult struct {
	state string
	at    time.Time
}

// prober tests TCP ports. It opens a connection and closes it without
// sending a byte: a printer prints whatever arrives on port 9100.
type prober struct {
	mu   sync.Mutex
	last map[netip.AddrPort]probeResult
	// dial connects to addr through iface.
	dial func(ctx context.Context, iface string, addr netip.AddrPort) error
	// route returns the interface the kernel sends a packet to dst through.
	route func(dst netip.Addr) (string, error)
	// addrs returns the addresses of an interface.
	addrs func(iface string) []netip.Addr
	// slots limits the connections open at once, over all requests.
	slots chan struct{}
}

// proberFor makes the prober of a handler; tests replace it.
var proberFor = newProber

func newProber() *prober {
	return &prober{last: map[netip.AddrPort]probeResult{}, route: routeInterface, dial: dialBound,
		addrs: interfaceAddrs, slots: make(chan struct{}, probeParallel)}
}

// viaTunnel reports whether a connection to dst leaves through iface. The
// loopback interface counts only for the server's own address in the
// tunnel; other addresses of the server are outside the VPN.
func (p *prober) viaTunnel(iface string, dst netip.Addr) bool {
	out, err := p.route(dst)
	switch {
	case err != nil:
		return false
	case out == iface:
		return true
	case out == "lo":
		return slices.Contains(p.addrs(iface), dst)
	}
	return false
}

// check returns the states of the addresses, using results younger than
// maxAge. An address the kernel would not send through iface is not tried,
// nor are addresses past model.MaxPorts (a config edited by hand).
func (p *prober) check(ctx context.Context, iface string, addrs []netip.AddrPort, maxAge time.Duration) map[netip.AddrPort]probeResult {
	if len(addrs) > model.MaxPorts {
		addrs = addrs[:model.MaxPorts]
	}
	now := time.Now()
	out := map[netip.AddrPort]probeResult{}
	todo := map[netip.AddrPort]bool{}
	p.mu.Lock()
	for a, r := range p.last { // forget deleted services
		if now.Sub(r.at) > 10*probeEvery {
			delete(p.last, a)
		}
	}
	for _, a := range addrs {
		if r, ok := p.last[a]; ok && now.Sub(r.at) < maxAge {
			out[a] = r
		} else {
			todo[a] = true
		}
	}
	p.mu.Unlock()

	var wait sync.WaitGroup
	var mu sync.Mutex
	for a := range todo {
		wait.Add(1)
		go func() {
			defer wait.Done()
			select {
			case p.slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-p.slots }()
			if !p.viaTunnel(iface, a.Addr()) {
				mu.Lock()
				out[a] = probeResult{state: svcNotRouted, at: time.Now()}
				mu.Unlock()
				return
			}
			err := p.dial(ctx, iface, a)
			if ctx.Err() != nil {
				return // the browser went away, says nothing about the service
			}
			r := probeResult{state: svcNoReply, at: time.Now()}
			switch {
			case err == nil:
				r.state = svcOpen
			case errors.Is(err, syscall.ECONNREFUSED):
				r.state = svcClosed
			case errors.Is(err, errNotBound):
				r.state = svcNotRouted // e.g. the WireGuard interface is down
			}
			mu.Lock()
			out[a] = r
			mu.Unlock()
		}()
	}
	wait.Wait()
	p.mu.Lock()
	for a := range todo {
		if r, ok := out[a]; ok {
			p.last[a] = r
		}
	}
	p.mu.Unlock()
	return out
}

// ── Overview ──────────────────────────────────────────────────────────────

type netPeer struct {
	ID       string     `json:"id,omitempty"`
	Name     string     `json:"name,omitempty"`
	Device   string     `json:"device,omitempty"`
	Address  string     `json:"address"`
	Networks []string   `json:"networks,omitempty"` // routed behind the peer
	Active   bool       `json:"active"`
	Online   bool       `json:"online"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
	// Unmanaged: configured in WireGuard by hand, not known to wgmanage.
	Unmanaged bool `json:"unmanaged,omitempty"`
}

// serviceJSON is a service with all its ports ("port" is the first one).
type serviceJSON struct {
	model.Service
	Ports []uint16 `json:"ports"`
}

type netService struct {
	serviceJSON
	// Target is the address with the ports: "10.0.0.5:9100, 515".
	Target string `json:"target,omitempty"`
	// State sums up Checks, which has one entry per tested port.
	State     string      `json:"state"`
	Checks    []portCheck `json:"checks,omitempty"`
	CheckedAt *time.Time  `json:"checked_at,omitempty"`
}

type portCheck struct {
	Port  uint16 `json:"port"`
	State string `json:"state"`
}

// sumState returns the common state of the ports, or for a mixture whether
// at least one of them works.
func sumState(checks []portCheck) string {
	sum, open := checks[0].State, false
	for _, c := range checks {
		open = open || c.State == svcOpen
		if c.State != sum {
			sum = svcNoReply
		}
	}
	if open && sum != svcOpen {
		return svcPartial
	}
	return sum
}

func serviceTarget(a netip.Addr, ports []uint16) string {
	if len(ports) == 0 {
		return a.String()
	}
	out := netip.AddrPortFrom(a, ports[0]).String()
	for _, p := range ports[1:] {
		out += ", " + strconv.Itoa(int(p))
	}
	return out
}

// Overview lists the peers and the services behind them with their state.
// ?check=1 tests the services now instead of using a recent result.
func (h *networkHandler) Overview(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "iface")
	iface, status, err := loadPeer(h.o.Peers, name, "")
	if err != nil {
		jsonError(w, err, status)
		return
	}
	now := time.Now()
	stats, statsErr := h.o.Mgr.Stats(name)
	byKey := map[string]wg.PeerStats{}
	for _, s := range stats {
		byKey[s.PublicKey] = s
	}
	var act store.ActivityFile
	if h.o.Activity != nil {
		act, _ = h.o.Activity.Snapshot() // zero value: last seen is not shown
	}

	peers := make([]netPeer, 0, len(iface.Peers))
	online := map[string]bool{}
	for _, p := range iface.Peers {
		main := p.PrimaryAddrIn(iface.Subnet)
		np := netPeer{ID: p.ID, Name: p.Name, Device: p.Device, Active: p.Active(now)}
		for _, pr := range p.AllowedPrefixes() {
			if s := pr.String(); s != main {
				np.Networks = append(np.Networks, s)
			}
		}
		np.Address = addrOnly(main)
		if t, ok := act.LastSeen[p.ID]; ok {
			np.LastSeen = &t
		}
		if s, ok := byKey[p.PublicKey]; ok {
			if !s.LastHandshake.IsZero() && (np.LastSeen == nil || s.LastHandshake.After(*np.LastSeen)) {
				np.LastSeen = &s.LastHandshake
			}
			np.Online = np.Active && now.Sub(s.LastHandshake) < OnlineThreshold
			delete(byKey, p.PublicKey)
		}
		online[p.ID] = np.Online
		peers = append(peers, np)
	}
	for _, s := range stats { // in kernel order
		if _, ok := byKey[s.PublicKey]; !ok {
			continue
		}
		p := model.Peer{AllowedIPs: joinComma(s.AllowedIPs)}
		main := p.PrimaryAddrIn(iface.Subnet)
		np := netPeer{Address: addrOnly(main), Unmanaged: true, Active: true, Online: now.Sub(s.LastHandshake) < OnlineThreshold}
		for _, n := range s.AllowedIPs {
			if n != main {
				np.Networks = append(np.Networks, n)
			}
		}
		if !s.LastHandshake.IsZero() {
			np.LastSeen = &s.LastHandshake
		}
		peers = append(peers, np)
	}

	services := make([]netService, len(iface.Services))
	targets := make([]netip.Addr, len(iface.Services)) // valid = is checked
	var probe []netip.AddrPort
	for i, s := range iface.Services {
		ports := s.Ports()
		ns := netService{serviceJSON: serviceJSON{s, ports}}
		a, err := iface.ServiceTarget(s)
		switch {
		case err != nil:
			ns.State = svcInvalid
		case !online[s.PeerID]:
			ns.State = svcPeerOff
		case len(ports) == 0:
			ns.State = svcUnchecked
		default:
			targets[i] = a
			for _, p := range ports {
				probe = append(probe, netip.AddrPortFrom(a, p))
			}
		}
		if err == nil {
			ns.Target = serviceTarget(a, ports)
		}
		services[i] = ns
	}
	if len(probe) > 0 {
		age := probeEvery
		if r.URL.Query().Get("check") == "1" {
			age = probeForced
		}
		res := h.probe.check(r.Context(), name, probe, age)
		for i, t := range targets {
			if !t.IsValid() {
				continue
			}
			s := &services[i]
			for _, p := range s.Ports {
				c := portCheck{Port: p, State: svcUnchecked}
				if pr, ok := res[netip.AddrPortFrom(t, p)]; ok {
					c.State = pr.state
					if s.CheckedAt == nil || pr.at.Before(*s.CheckedAt) {
						s.CheckedAt = &pr.at // the oldest result
					}
				}
				s.Checks = append(s.Checks, c)
			}
			s.State = sumState(s.Checks)
		}
	}
	jsonOK(w, map[string]any{"interface_up": statsErr == nil, "peers": peers, "services": services})
}

func addrOnly(prefix string) string {
	if p, err := netip.ParsePrefix(prefix); err == nil && p.IsSingleIP() {
		return p.Addr().String()
	}
	return prefix
}

func joinComma(list []string) string {
	out := ""
	for i, s := range list {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

// ── Services: edit ────────────────────────────────────────────────────────

type serviceRequest struct {
	Name    *string `json:"name,omitempty"`
	Type    *string `json:"type,omitempty"`
	PeerID  *string `json:"peer_id,omitempty"`
	Address *string `json:"address,omitempty"`
	// Ports are all TCP ports; Port is the short form for a single one
	// (0 = none).
	Ports *[]int `json:"ports,omitempty"`
	Port  *int   `json:"port,omitempty"`
}

// apply writes the given fields into s and validates the result.
func (q serviceRequest) apply(iface *model.Interface, s *model.Service) error {
	if q.Name != nil {
		s.Name = *q.Name
	}
	if q.Type != nil {
		s.Type = *q.Type
	}
	if q.PeerID != nil {
		s.PeerID = *q.PeerID
	}
	if q.Address != nil {
		s.Address = *q.Address
	}
	ports := q.Ports
	if ports == nil && q.Port != nil {
		ports = &[]int{}
		if *q.Port != 0 {
			ports = &[]int{*q.Port}
		}
	}
	if ports != nil {
		before := len(s.Ports())
		if err := s.SetPorts(*ports); err != nil {
			return err
		}
		total := len(s.Ports())
		for _, o := range iface.Services {
			if o.ID != s.ID {
				total += len(o.Ports())
			}
		}
		if total > model.MaxPorts && len(s.Ports()) > before {
			return fmt.Errorf("at most %d ports per interface", model.MaxPorts)
		}
	}
	if err := model.ValidateServiceName(s.Name); err != nil {
		return err
	}
	if err := model.ValidateDeviceType(s.Type); err != nil {
		return err
	}
	_, err := iface.ServiceTarget(*s)
	return err
}

var errServiceNotFound = errors.New("service not found")

// change edits the services of an interface under the store's lock.
func (h *networkHandler) change(w http.ResponseWriter, r *http.Request, fn func(iface *model.Interface) (any, int, error)) {
	name := chi.URLParam(r, "iface")
	var out any
	code, ferr := http.StatusNotFound, fmt.Errorf("interface %s not found", name)
	err := h.o.Peers.SaveBatch(func(pf *store.PeersFile) bool {
		iface, ok := pf.Interfaces[name]
		if !ok {
			return false
		}
		out, code, ferr = fn(iface)
		return ferr == nil
	})
	switch {
	case err != nil:
		jsonError(w, err, http.StatusInternalServerError)
	case ferr != nil:
		jsonError(w, ferr, code)
	default:
		jsonOK(w, out)
	}
}

func (h *networkHandler) AddService(w http.ResponseWriter, r *http.Request) {
	var req serviceRequest
	if err := decodeJSON(r, &req); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	h.change(w, r, func(iface *model.Interface) (any, int, error) {
		if len(iface.Services) >= model.MaxServices {
			return nil, http.StatusConflict, fmt.Errorf("at most %d services per interface", model.MaxServices)
		}
		s := model.Service{ID: uuid.New().String()}
		if err := req.apply(iface, &s); err != nil {
			return nil, http.StatusBadRequest, err
		}
		iface.Services = append(iface.Services, s)
		return serviceJSON{s, s.Ports()}, 0, nil
	})
}

func (h *networkHandler) PatchService(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "service")
	var req serviceRequest
	if err := decodeJSON(r, &req); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	h.change(w, r, func(iface *model.Interface) (any, int, error) {
		for i, s := range iface.Services {
			if s.ID != id {
				continue
			}
			if err := req.apply(iface, &s); err != nil {
				return nil, http.StatusBadRequest, err
			}
			iface.Services[i] = s
			return serviceJSON{s, s.Ports()}, 0, nil
		}
		return nil, http.StatusNotFound, errServiceNotFound
	})
}

func (h *networkHandler) DeleteService(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "service")
	h.change(w, r, func(iface *model.Interface) (any, int, error) {
		for i, s := range iface.Services {
			if s.ID == id {
				iface.Services = append(iface.Services[:i], iface.Services[i+1:]...)
				return map[string]string{"status": "deleted"}, 0, nil
			}
		}
		return nil, http.StatusNotFound, errServiceNotFound
	})
}

// ── Firewall ──────────────────────────────────────────────────────────────

// Firewall answers whether the server's firewall lets the traffic of this
// WireGuard interface through. Only answers leave the server, never rules.
func (h *networkHandler) Firewall(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "iface")
	iface, status, err := loadPeer(h.o.Peers, name, "")
	if err != nil {
		jsonError(w, err, status)
		return
	}
	subnet, err := netip.ParsePrefix(iface.Subnet)
	if err != nil {
		jsonError(w, fmt.Errorf("interface %s has an invalid subnet", name), http.StatusConflict)
		return
	}
	v6 := subnet.Addr().Is6()
	now := time.Now()
	q := fwcheck.Query{
		Iface: name, Subnet: subnet.Masked(), ListenPort: uint16(iface.ListenPort),
		WAN: fwcheck.DefaultRouteInterface(), Forwarding: fwcheck.Forwarding(name, v6),
		NeedInternet: iface.UsesInternetViaVPN(now),
		Panel:        panelAddrPort(h.o.PanelAddr, iface),
	}
	if q.WAN == name {
		q.WAN = "" // the server itself goes out through this VPN
	}
	q.Outside = fwcheck.OutsideInterfaces(name, v6)
	q.Routes, q.NeedInternet = clientRoutes(iface, now, q.NeedInternet, h.probe.route)
	admin := adminAllowed(h.o.AdminCIDRs)
	for _, p := range iface.Peers {
		a, err := netip.ParsePrefix(p.PrimaryAddrIn(iface.Subnet))
		if err != nil || !p.Active(now) || a.Addr().Unmap().Is6() != q.Panel.Addr().Is6() {
			continue
		}
		q.Peers = append(q.Peers, fwcheck.PeerQuery{ID: p.ID, Addr: a.Addr().Unmap(), Admin: admin(a.Addr().Unmap())})
	}
	for _, s := range iface.Services {
		a, err := iface.ServiceTarget(s)
		if err != nil {
			continue
		}
		for _, p := range s.Ports() {
			q.Services = append(q.Services, fwcheck.ServiceQuery{ID: s.ID, Target: netip.AddrPortFrom(a, p)})
		}
	}

	h.fwMu.Lock()
	defer h.fwMu.Unlock()
	rs, err := h.readRules()
	if err != nil {
		if !h.fwWarned { // the UI asks again and again
			slog.Warn("firewall check: rules cannot be read", "err", err)
			h.fwWarned = true
		}
		jsonOK(w, map[string]any{"available": false})
		return
	}
	defer rs.Close()
	jsonOK(w, struct {
		Available bool `json:"available"`
		fwcheck.Report
	}{true, rs.Report(q)})
}

// clientRoutes returns, for each active peer, the networks besides the
// internet its client config sends into the VPN, with the interface the
// server passes them on through. A route as wide as the internet (a
// default route in custom mode) counts as internet instead.
func clientRoutes(iface *model.Interface, now time.Time, internet bool, route func(netip.Addr) (string, error)) ([]fwcheck.RouteQuery, bool) {
	ifaceRoutes, _ := model.ParseRoutes(iface.Routes)
	conflicts := iface.IPConflicts(now) // never configured in WireGuard
	outs := map[netip.Prefix]string{}
	var out []fwcheck.RouteQuery
	for i := range iface.Peers {
		p := &iface.Peers[i]
		a, err := netip.ParsePrefix(p.PrimaryAddrIn(iface.Subnet))
		if _, bad := conflicts[p.ID]; err != nil || bad || !p.Active(now) {
			continue
		}
		src := netip.PrefixFrom(a.Addr().Unmap(), a.Addr().Unmap().BitLen())
		peerRoutes, _ := model.ParseRoutes(p.Routes)
		// Custom: exactly the peer's networks. The other modes send the
		// interface's networks too (in full ones as part of everything).
		nets := peerRoutes
		if iface.EffectiveRouteMode(p) != model.RouteCustom {
			nets = append(append([]netip.Prefix{}, ifaceRoutes...), peerRoutes...)
		}
		for _, n := range nets {
			n = n.Masked()
			if (n.Addr().Is4() && n.Bits() < 8) || (n.Addr().Is6() && n.Bits() < 16) {
				internet = true
				continue
			}
			o, ok := outs[n]
			if !ok {
				o, _ = route(n.Addr())
				outs[n] = o
			}
			out = append(out, fwcheck.RouteQuery{Src: src, Dst: n, Out: o})
		}
	}
	return out, internet
}

// panelAddrPort returns the address of the admin UI as seen from the VPN:
// the listen address, or the server's tunnel address when it listens on all.
func panelAddrPort(listen string, iface *model.Interface) netip.AddrPort {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return netip.AddrPort{}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return netip.AddrPort{}
	}
	a, err := netip.ParseAddr(host)
	if host == "" || err == nil && a.IsUnspecified() {
		var ok bool
		if a, ok = iface.ServerAddr(); !ok {
			return netip.AddrPort{}
		}
	} else if err != nil || a.IsLoopback() {
		return netip.AddrPort{} // a name, or not reachable from the VPN at all
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(n))
}

// adminAllowed answers like IPAllowlist, for the firewall overview.
func adminAllowed(cidrs []string) func(netip.Addr) bool {
	var nets []netip.Prefix
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			nets = append(nets, p.Masked())
		}
	}
	return func(a netip.Addr) bool {
		if len(cidrs) == 0 {
			return true
		}
		for _, n := range nets {
			if n.Contains(a) {
				return true
			}
		}
		return false
	}
}

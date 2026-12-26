package fwcheck

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Level says how much attention an answer needs.
type Level string

const (
	LevelOK   Level = "ok"
	LevelInfo Level = "info" // fine or a matter of taste
	LevelWarn Level = "warn" // probably not what the admin wants
)

// Query describes the WireGuard interface to check.
type Query struct {
	Iface      string
	Subnet     netip.Prefix
	ListenPort uint16
	// WAN is the interface of the default route ("" = not known).
	WAN string
	// Outside are the interfaces traffic from outside may arrive on (WAN
	// among them); none given = just WAN.
	Outside []OutsideIface
	// Forwarding: the kernel forwards packets that arrive on Iface.
	Forwarding bool
	// NeedInternet: some client sends its internet traffic into the VPN.
	NeedInternet bool
	// Routes are networks besides the internet that clients send into the
	// VPN; the zone recipe lets each peer reach its own and no other local
	// network.
	Routes []RouteQuery

	// Panel is the address the admin UI listens on, as seen from the VPN.
	Panel netip.AddrPort
	// Peers are the active peers; Admin tells which of them
	// allowed_admin_cidrs lets in.
	Peers    []PeerQuery
	Services []ServiceQuery
}

// RouteQuery: Src (a peer, or the whole VPN) sends traffic for Dst into the
// VPN, and the server passes it on through Out ("" = not known).
type RouteQuery struct {
	Src, Dst netip.Prefix
	Out      string
}

type OutsideIface struct {
	Name string
	// Forwarding: the kernel forwards packets that arrive on it.
	Forwarding bool
}

type PeerQuery struct {
	ID    string
	Addr  netip.Addr
	Admin bool
}

// ServiceQuery is one port of a service; a service with more has more
// queries with the same ID.
type ServiceQuery struct {
	ID     string
	Target netip.AddrPort // port 0 = any
}

// Report holds answers about one WireGuard interface and nothing else.
type Report struct {
	// Backend: "firewalld", "nftables" (any other tool) or "none".
	Backend string `json:"backend"`
	// Zone is the firewalld zone of the WireGuard interface. ZoneDefault:
	// the interface is in no zone, firewalld only falls back to this one.
	Zone        string `json:"zone,omitempty"`
	ZoneDefault bool   `json:"zone_default,omitempty"`
	// Legacy: iptables-legacy rules exist too and cannot be read.
	Legacy bool `json:"legacy,omitempty"`

	Checks   []Check        `json:"checks"`
	Services []ServiceCheck `json:"services"`
	Panel    PanelCheck     `json:"panel"`
}

// Check ids: forwarding, wg_port, peers, internet.
type Check struct {
	ID     string   `json:"id"`
	Result Result   `json:"result"`
	Level  Level    `json:"level"`
	NAT    Result   `json:"nat,omitempty"`
	Port   uint16   `json:"port,omitempty"`
	Fix    []string `json:"fix,omitempty"`
}

type ServiceCheck struct {
	ID     string `json:"id"`
	Port   uint16 `json:"port"`
	Result Result `json:"result"`
	Level  Level  `json:"level"`
}

type PanelCheck struct {
	Address string      `json:"address"`
	Peers   []PanelPeer `json:"peers"`
}

type PanelPeer struct {
	ID       string `json:"id"`
	Address  string `json:"address"`
	Firewall Result `json:"firewall"`
	// Config: allowed_admin_cidrs lets the peer in.
	Config bool  `json:"config"`
	Level  Level `json:"level"`
	// Fix opens the firewall, FixConfig is the missing entry of
	// allowed_admin_cidrs.
	Fix       []string `json:"fix,omitempty"`
	FixConfig string   `json:"fix_config,omitempty"`
}

const firewalldTable = "firewalld"

// Backend tells which tool the rules come from.
func (rs *Ruleset) backend() string {
	b := "none"
	for _, c := range rs.bases {
		if c.key.table.name == firewalldTable {
			return "firewalld"
		}
		switch c.key.table.family {
		case unix.NFPROTO_INET, unix.NFPROTO_IPV4, unix.NFPROTO_IPV6:
			if c.typ == "filter" && (len(c.rule) > 0 || c.drop) {
				b = "nftables"
			}
		}
	}
	return b
}

// localNets answers whether peers reach private and link-local networks
// behind the outside interfaces, like the provider's internal network or
// the cloud metadata service on 169.254.169.254. A network a peer routes
// on purpose is checked at an address outside that route.
func (rs *Ruleset) localNets(q Query, outside []OutsideIface, rep Report, sharedZone bool, ownZone func() []string) Check {
	v6 := q.Subnet.Addr().Is6()
	c := Check{ID: "local_nets", Level: LevelOK, Result: Blocked}
	policy := ""
	for _, n := range localNets {
		if n.Addr().Is6() != v6 {
			continue
		}
		dst := n
		if routed(n, q.Routes) {
			dst = freeHost(n, q.Routes)
			if !dst.IsValid() {
				continue // all of it is routed on purpose
			}
		}
		for _, o := range outside {
			p := Packet{In: q.Iface, Out: o.Name, V6: v6, Src: q.Subnet, Dst: dst}
			r, _ := rs.check(p, func(from, to chainKey, _ rule) {
				if name, ok := strings.CutPrefix(to.name, "filter_FWD_policy_"); ok && to.table.name == firewalldTable && policy == "" {
					for _, suf := range []string{"_pre", "_log", "_deny", "_allow", "_post"} {
						name = strings.TrimSuffix(name, suf)
					}
					policy = name
				}
			})
			if !q.Forwarding {
				r = Blocked
			}
			c.Result = worse(c.Result, r)
		}
	}
	switch c.Result {
	case Allowed, Partial:
		c.Level = LevelWarn
		switch {
		case sharedZone:
			c.Fix = ownZone()
		case policy != "" && plainName(policy):
			// The policy that lets peers out gets the rejects of the zone recipe.
			for _, n := range localNets {
				if n.Addr().Is6() != v6 {
					continue
				}
				fam := "ipv4"
				if v6 {
					fam = "ipv6"
				}
				c.Fix = append(c.Fix, fmt.Sprintf("sudo firewall-cmd --permanent --policy=%s --add-rich-rule='rule family=%s destination address=%s reject'", policy, fam, n))
			}
			c.Fix = append(c.Fix, "sudo firewall-cmd --reload")
		}
	case Unknown:
		c.Level = LevelInfo
	}
	return c
}

// publicNets are large blocks of public addresses that stand for the
// internet; together they leave out every network in localNets.
func publicNets(v6 bool) []netip.Prefix {
	if v6 {
		return []netip.Prefix{netip.MustParsePrefix("2000::/3")}
	}
	return []netip.Prefix{
		netip.MustParsePrefix("1.0.0.0/8"), netip.MustParsePrefix("8.0.0.0/7"),
		netip.MustParsePrefix("128.0.0.0/3"), netip.MustParsePrefix("200.0.0.0/5"),
	}
}

// merge combines answers for parts of one question: the same answer stays,
// different ones make it partial (unknown wins).
func merge(a, b Result) Result {
	switch {
	case a == b:
		return a
	case a == Unknown || b == Unknown:
		return Unknown
	}
	return Partial
}

// routed reports whether a route of some peer overlaps n.
func routed(n netip.Prefix, routes []RouteQuery) bool {
	for _, r := range routes {
		if r.Dst.Overlaps(n) {
			return true
		}
	}
	return false
}

// freeHost returns an address in n that no route covers (invalid if none of
// the few tried is free); 169.254.169.254 first, the metadata service.
func freeHost(n netip.Prefix, routes []RouteQuery) netip.Prefix {
	try := []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	a := n.Masked().Addr()
	for i := 0; i < 64 && n.Contains(a); i++ {
		try = append(try, a)
		// Next try: halfway through the rest of n, so that a few tries
		// cover networks routed at either end.
		b := a.AsSlice()
		bit := n.Bits() + i/2 + 1
		if bit >= len(b)*8 {
			break
		}
		b[bit/8] |= 0x80 >> (bit % 8)
		a, _ = netip.AddrFromSlice(b)
	}
	for _, h := range try {
		if !n.Contains(h) {
			continue
		}
		free := true
		for _, r := range routes {
			if r.Dst.Contains(h) {
				free = false
			}
		}
		if free {
			return netip.PrefixFrom(h, h.BitLen())
		}
	}
	return netip.Prefix{}
}

// zone returns the firewalld zone packets from an interface end up in, and
// whether that is only the fallback for interfaces without a zone.
func (rs *Ruleset) zone(p Packet) (name string, fallback bool) {
	rs.check(p, func(from, to chainKey, r rule) {
		z, ok := strings.CutPrefix(to.name, "filter_IN_")
		if name != "" || !ok || to.table.name != firewalldTable || strings.HasPrefix(z, "policy_") {
			return
		}
		name, fallback = z, len(r) == 1 // no condition, just the jump
	})
	if !plainName(name) {
		return "", false
	}
	return name, fallback
}

// plainName guards names that go into a suggested shell command.
func plainName(s string) bool {
	if s == "" || s[0] == '-' {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("_.-", c) {
			return false
		}
	}
	return true
}

// Report answers q.
func (rs *Ruleset) Report(q Query) Report {
	v6 := q.Subnet.Addr().Is6()
	host := func(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }
	rep := Report{Backend: rs.backend(), Legacy: rs.LegacyIPTables, Services: []ServiceCheck{}, Panel: PanelCheck{Peers: []PanelPeer{}}}

	wgIn := Packet{In: q.WAN, Proto: unix.IPPROTO_UDP, DstPort: q.ListenPort}
	panelIn := Packet{In: q.Iface, V6: v6, Src: q.Subnet, Proto: unix.IPPROTO_TCP, DstPort: q.Panel.Port()}
	wanZone, wanFallback := "", false
	if rep.Backend == "firewalld" {
		rep.Zone, rep.ZoneDefault = rs.zone(panelIn)
		if q.WAN != "" {
			wanZone, wanFallback = rs.zone(wgIn)
		}
	}
	// firewallCmd builds the suggested commands; none for other tools.
	firewallCmd := func(zone string, args ...string) []string {
		if zone == "" || !plainName(q.Iface) {
			return nil
		}
		var out []string
		for _, a := range args {
			out = append(out, fmt.Sprintf("sudo firewall-cmd --permanent --zone=%s %s", zone, a))
		}
		return append(out, "sudo firewall-cmd --reload")
	}

	// Packets between two peers and to the internet leave through the
	// server only when it forwards.
	fwd := Check{ID: "forwarding", Result: Allowed, Level: LevelOK}
	if !q.Forwarding {
		fwd.Result, fwd.Level = Blocked, LevelWarn
		key := "net.ipv4.ip_forward"
		if v6 {
			key = "net.ipv6.conf.all.forwarding"
		}
		// A file of its own: tee replaces the whole file.
		fwd.Fix = []string{fmt.Sprintf("echo '%s = 1' | sudo tee /etc/sysctl.d/90-wgmanage-forward.conf", key), "sudo sysctl --system"}
	}

	port := Check{ID: "wg_port", Port: q.ListenPort, Result: rs.Check(wgIn), Level: LevelOK}
	switch port.Result {
	case Blocked:
		port.Level = LevelWarn
		port.Fix = firewallCmd(wanZone, fmt.Sprintf("--add-port=%d/udp", q.ListenPort))
	case Partial, Unknown:
		port.Level = LevelInfo
	}

	outside := q.Outside
	if len(outside) == 0 && q.WAN != "" {
		outside = []OutsideIface{{Name: q.WAN, Forwarding: q.Forwarding}}
	}
	// In firewalld, forwarding is allowed between the interfaces of one
	// zone. When WireGuard shares a zone with an outside interface (or
	// falls back to the default zone), forwarding in that zone also lets
	// traffic from outside into the VPN, so WireGuard gets a zone of its own.
	sharedZone := rep.Zone != "" && rep.ZoneDefault
	if rep.Zone != "" {
		for _, o := range outside {
			if z, _ := rs.zone(Packet{In: o.Name, Proto: unix.IPPROTO_UDP, DstPort: q.ListenPort}); z == rep.Zone {
				sharedZone = true
			}
		}
	}
	ownZone := func() []string {
		if wanZone == "" || !plainName(q.Iface) {
			return nil
		}
		zoneOf := func(r RouteQuery) string {
			switch r.Out {
			case "":
				return wanZone // not known: no way past the WAN zone's rejects
			case q.Iface, "lo":
				return "" // behind a peer or the server itself: no policy
			}
			z, _ := rs.zone(Packet{In: r.Out, Proto: unix.IPPROTO_UDP, DstPort: q.ListenPort})
			if z == WireguardZone {
				return ""
			}
			return z
		}
		return wireguardZone(q, rep.Zone, wanZone, zoneOf)
	}

	peers := Check{ID: "peers", Level: LevelOK, Result: rs.Check(Packet{In: q.Iface, Out: q.Iface, V6: v6, Src: q.Subnet, Dst: q.Subnet})}
	switch peers.Result {
	case Blocked:
		peers.Level = LevelWarn
		if sharedZone {
			peers.Fix = ownZone()
		} else {
			peers.Fix = firewallCmd(rep.Zone, "--add-forward")
		}
	case Partial, Unknown:
		peers.Level = LevelInfo
	}

	rep.Checks = []Check{port, fwd, peers}

	// Nothing from outside may open a connection into the VPN (replies to
	// connections from the VPN are fine and not asked about here).
	// Every outside interface counts, the kernel decides about forwarding
	// by the one a packet arrives on.
	if len(outside) > 0 {
		in := Check{ID: "inbound", Level: LevelOK, Result: Blocked}
		for _, o := range outside {
			r := rs.Check(Packet{In: o.Name, Out: q.Iface, V6: v6, Dst: q.Subnet})
			if !o.Forwarding {
				r = Blocked
			}
			in.Result = worse(in.Result, r)
		}
		switch in.Result {
		case Allowed, Partial:
			in.Level = LevelWarn
			if sharedZone {
				in.Fix = ownZone()
			}
		case Unknown:
			in.Level = LevelInfo
		}
		rep.Checks = append(rep.Checks, in)
		rep.Checks = append(rep.Checks, rs.localNets(q, outside, rep, sharedZone, ownZone))
	}
	if q.WAN != "" {
		inet := Check{ID: "internet", Level: LevelInfo}
		// The internet: public addresses. Rejects for local networks (see
		// local_nets) must not make it look partly closed.
		inet.Result, inet.NAT = Blocked, Blocked
		for i, d := range publicNets(v6) {
			r, nat := rs.CheckNAT(Packet{In: q.Iface, Out: q.WAN, V6: v6, Src: q.Subnet, Dst: d})
			if i == 0 {
				inet.Result, inet.NAT = r, nat
				continue
			}
			inet.Result, inet.NAT = merge(inet.Result, r), merge(inet.NAT, nat)
		}
		switch {
		case inet.Result == Allowed && inet.NAT == Allowed:
			inet.Level = LevelOK
		case q.NeedInternet && (inet.Result == Blocked || inet.NAT == Blocked):
			inet.Level = LevelWarn
			// Masquerading belongs to the zone of the outgoing interface; an
			// interface firewalld does not know needs a decision, no recipe.
			if inet.NAT == Blocked && !wanFallback {
				inet.Fix = firewallCmd(wanZone, "--add-masquerade")
			}
		}
		rep.Checks = append(rep.Checks, inet)
	}

	for _, s := range q.Services {
		c := ServiceCheck{ID: s.ID, Port: s.Target.Port(), Level: LevelOK, Result: rs.Check(Packet{
			In: q.Iface, Out: q.Iface, V6: s.Target.Addr().Is6(), Src: q.Subnet,
			Dst: host(s.Target.Addr()), Proto: unix.IPPROTO_TCP, DstPort: s.Target.Port(),
		})}
		if !q.Forwarding {
			c.Result = Blocked
		}
		switch c.Result {
		case Blocked:
			c.Level = LevelWarn
		case Partial, Unknown:
			c.Level = LevelInfo
		}
		rep.Services = append(rep.Services, c)
	}

	if !q.Panel.IsValid() {
		return rep
	}
	rep.Panel.Address = q.Panel.String()
	someBlocked := false
	for _, p := range q.Peers {
		r := rs.Check(Packet{
			In: q.Iface, V6: p.Addr.Is6(), Src: host(p.Addr), Dst: host(q.Panel.Addr()),
			Proto: unix.IPPROTO_TCP, DstPort: q.Panel.Port(),
		})
		someBlocked = someBlocked || r == Blocked
		pp := PanelPeer{ID: p.ID, Address: p.Addr.String(), Firewall: r, Config: p.Admin, Level: LevelInfo}
		if r == Blocked {
			fam := "ipv4"
			if p.Addr.Is6() {
				fam = "ipv6"
			}
			pp.Fix = firewallCmd(rep.Zone, fmt.Sprintf("--add-rich-rule='rule family=%s source address=%s destination address=%s port port=%d protocol=tcp accept'",
				fam, p.Addr, q.Panel.Addr(), q.Panel.Port()))
		}
		if !p.Admin {
			pp.FixConfig = host(p.Addr).String()
		}
		rep.Panel.Peers = append(rep.Panel.Peers, pp)
	}
	allAdmins := true
	for _, p := range q.Peers {
		allAdmins = allAdmins && p.Admin
	}
	for i := range rep.Panel.Peers {
		// Allowed on one side only: a warning where that side picks peers one
		// by one. When it lets everybody in, the other side does the picking.
		p := &rep.Panel.Peers[i]
		switch {
		case p.Config && p.Firewall == Allowed:
			p.Level = LevelOK
		case p.Config && p.Firewall == Blocked && !allAdmins,
			!p.Config && p.Firewall == Allowed && someBlocked:
			p.Level = LevelWarn
		}
	}
	return rep
}

// worse returns the answer that lets more in: Allowed, Partial, Unknown,
// Blocked in this order.
func worse(a, b Result) Result {
	rank := map[Result]int{Blocked: 0, Unknown: 1, Partial: 2, Allowed: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// localNets are networks that are not the internet: peers going out to the
// internet through the server must not reach them unless a route of their
// own says so.
var localNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// WireguardZone and WireguardPolicy name what wireguardZone creates.
const (
	WireguardZone   = "wireguard"
	WireguardPolicy = "wireguard-out"
	// WireguardRoutesPolicy: to networks clients route behind other zones.
	WireguardRoutesPolicy = "wireguard-routes"
)

// wireguardZone moves the WireGuard interface from oldZone into a zone of
// its own: forwarding between peers stays inside it, the way out to the
// internet is a policy to wanZone, and nothing from outside gets in.
// Networks clients route behind other zones (zoneOf, "" = no policy
// needed) get a second policy that lets only their peers through. What the server itself offered the VPN in oldZone (services,
// ports, protocols, rich rules, the SSH a remote admin needs) is copied, so
// the move takes nothing away; admin peers also get the panel. The policy
// leads to the internet, and each peer to the networks it routes, not to
// other local networks of the server.
func wireguardZone(q Query, oldZone, wanZone string, zoneOf func(RouteQuery) string) []string {
	cmd := func(f string, a ...any) string { return "sudo firewall-cmd --permanent " + fmt.Sprintf(f, a...) }
	out := []string{
		cmd("--new-zone=%s", WireguardZone),
		fmt.Sprintf(`for s in $(%s); do %s; done`, cmd("--zone=%s --list-services", oldZone), cmd(`--zone=%s --add-service="$s"`, WireguardZone)),
		fmt.Sprintf(`for p in $(%s); do %s; done`, cmd("--zone=%s --list-ports", oldZone), cmd(`--zone=%s --add-port="$p"`, WireguardZone)),
		fmt.Sprintf(`for p in $(%s); do %s; done`, cmd("--zone=%s --list-protocols", oldZone), cmd(`--zone=%s --add-protocol="$p"`, WireguardZone)),
		fmt.Sprintf(`for p in $(%s); do %s; done`, cmd("--zone=%s --list-source-ports", oldZone), cmd(`--zone=%s --add-source-port="$p"`, WireguardZone)),
		fmt.Sprintf(`%s | while IFS= read -r r; do %s; done`, cmd("--zone=%s --list-rich-rules", oldZone), cmd(`--zone=%s --add-rich-rule="$r"`, WireguardZone)),
		cmd("--zone=%s --change-interface=%s", WireguardZone, q.Iface),
		cmd("--zone=%s --add-forward", WireguardZone),
	}
	if q.Panel.IsValid() {
		for _, p := range q.Peers {
			if !p.Admin {
				continue
			}
			fam := "ipv4"
			if p.Addr.Is6() {
				fam = "ipv6"
			}
			out = append(out, cmd("--zone=%s --add-rich-rule='rule family=%s source address=%s destination address=%s port port=%d protocol=tcp accept'",
				WireguardZone, fam, p.Addr, q.Panel.Addr(), q.Panel.Port()))
		}
	}
	fam := func(p netip.Prefix) string {
		if p.Addr().Is4() {
			return "ipv4"
		}
		return "ipv6"
	}
	// Each peer to its own routes: in the internet policy before its
	// rejects (priority -1), in the other one as all it lets through.
	accepts := map[string][]string{} // zone -> rich rules
	var zones []string
	seen := map[RouteQuery]bool{}
	for _, r := range q.Routes {
		k := RouteQuery{Src: r.Src.Masked(), Dst: r.Dst.Masked()}
		z := zoneOf(r)
		if z == "" || seen[k] || fam(k.Src) != fam(k.Dst) {
			continue
		}
		seen[k] = true
		src := k.Src.String()
		if k.Src.IsSingleIP() {
			src = k.Src.Addr().String()
		}
		if _, ok := accepts[z]; !ok {
			zones = append(zones, z)
		}
		accepts[z] = append(accepts[z], fmt.Sprintf("--add-rich-rule='rule priority=-1 family=%s source address=%s destination address=%s accept'", fam(k.Dst), src, k.Dst))
	}
	policy := func(name string, egress []string, rules []string) {
		pol := func(a string) string { return cmd("--policy=%s %s", name, a) }
		out = append(out, cmd("--new-policy=%s", name), pol("--add-ingress-zone="+WireguardZone))
		for _, z := range egress {
			out = append(out, pol("--add-egress-zone="+z))
		}
		for _, r := range rules {
			out = append(out, pol(r))
		}
	}
	if q.NeedInternet || len(accepts[wanZone]) > 0 {
		rules := accepts[wanZone]
		if q.NeedInternet {
			// Everything else but local networks.
			rules = append(rules, "--set-target=ACCEPT")
			for _, n := range localNets {
				rules = append(rules, fmt.Sprintf("--add-rich-rule='rule family=%s destination address=%s reject'", fam(n), n))
			}
		}
		policy(WireguardPolicy, []string{wanZone}, rules)
	}
	var other []string
	var otherRules []string
	for _, z := range zones {
		if z != wanZone {
			other = append(other, z)
			otherRules = append(otherRules, accepts[z]...)
		}
	}
	if len(other) > 0 {
		policy(WireguardRoutesPolicy, other, otherRules)
	}
	return append(out, "sudo firewall-cmd --reload")
}

// OutsideInterfaces returns the interfaces traffic from outside may arrive
// on: network cards and interfaces with a default route, other than
// wgIface. Bridges and veths of containers and other tunnels are left out.
func OutsideInterfaces(wgIface string, v6 bool) []OutsideIface {
	names := map[string]bool{}
	if n := DefaultRouteInterface(); n != "" {
		names[n] = true
	}
	if b, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			// dest plen src splen next metric ref use flags iface
			f := strings.Fields(l)
			if len(f) == 10 && f[0] == strings.Repeat("0", 32) && f[1] == "00" && f[9] != "lo" {
				names[f[9]] = true
			}
		}
	}
	if ents, err := os.ReadDir("/sys/class/net"); err == nil {
		for _, e := range ents {
			if _, err := os.Stat("/sys/class/net/" + e.Name() + "/device"); err != nil {
				continue
			}
			// A port of a bridge or bond: packets arrive on the master.
			if m, err := os.Readlink("/sys/class/net/" + e.Name() + "/master"); err == nil {
				names[filepath.Base(m)] = true
			} else {
				names[e.Name()] = true
			}
		}
	}
	delete(names, wgIface)
	delete(names, "lo")
	var out []OutsideIface
	for n := range names {
		out = append(out, OutsideIface{Name: n, Forwarding: Forwarding(n, v6)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Forwarding reports whether the kernel forwards packets that arrive on
// iface. IPv4 decides by that interface; IPv6 by "all", or the interface's
// force_forwarding (Linux 6.17+).
func Forwarding(iface string, v6 bool) bool {
	on := func(path string) bool {
		b, err := os.ReadFile(path)
		return err == nil && strings.TrimSpace(string(b)) == "1"
	}
	if v6 {
		return on("/proc/sys/net/ipv6/conf/all/forwarding") || on("/proc/sys/net/ipv6/conf/"+iface+"/force_forwarding")
	}
	return on("/proc/sys/net/ipv4/conf/" + iface + "/forwarding")
}

// DefaultRouteInterface returns the interface of the IPv4 default route.
func DefaultRouteInterface() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	return defaultRoute(f)
}

func defaultRoute(r io.Reader) string {
	best, bestMetric := "", int64(-1)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		// Iface Destination Gateway Flags RefCnt Use Metric Mask …
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := hex.DecodeString(f[3])
		if err != nil || len(flags) == 0 || flags[len(flags)-1]&unix.RTF_UP == 0 {
			continue
		}
		m, err := strconv.ParseInt(f[6], 10, 64)
		if err == nil && (best == "" || m < bestMetric) {
			best, bestMetric = f[0], m
		}
	}
	return best
}

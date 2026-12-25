package fwcheck

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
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
	// Forwarding: the kernel forwards packets between interfaces.
	Forwarding bool
	// NeedInternet: some client sends its internet traffic into the VPN.
	NeedInternet bool

	// Panel is the address the admin UI listens on, as seen from the VPN.
	Panel netip.AddrPort
	// Peers are the active peers; Admin tells which of them
	// allowed_admin_cidrs lets in.
	Peers    []PeerQuery
	Services []ServiceQuery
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

	// In firewalld, forwarding is allowed between the interfaces of one
	// zone. When WireGuard shares a zone with the outside interface (or
	// falls back to its zone), forwarding in that zone also lets traffic
	// from outside into the VPN, so WireGuard gets a zone of its own.
	sharedZone := rep.Zone != "" && (rep.ZoneDefault || rep.Zone == wanZone)
	ownZone := func() []string {
		if wanZone == "" || !plainName(q.Iface) {
			return nil
		}
		return wireguardZone(q, wanZone, host)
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
	if q.WAN != "" {
		in := Check{ID: "inbound", Level: LevelOK, Result: rs.Check(Packet{In: q.WAN, Out: q.Iface, V6: v6, Dst: q.Subnet})}
		if !q.Forwarding {
			in.Result = Blocked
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
	}
	if q.WAN != "" {
		inet := Check{ID: "internet", Level: LevelInfo}
		inet.Result, inet.NAT = rs.CheckNAT(Packet{In: q.Iface, Out: q.WAN, V6: v6, Src: q.Subnet})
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
				fam, host(p.Addr), host(q.Panel.Addr()), q.Panel.Port()))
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

// WireguardZone and WireguardPolicy name what wireguardZone creates.
const (
	WireguardZone   = "wireguard"
	WireguardPolicy = "wireguard-out"
)

// wireguardZone moves the WireGuard interface into a zone of its own:
// forwarding between peers stays inside it, the way out to wanZone is a
// policy, and nothing from wanZone gets in. Admin peers keep their access
// to the panel, which a rich rule in the old zone no longer gives them.
func wireguardZone(q Query, wanZone string, host func(netip.Addr) netip.Prefix) []string {
	cmd := func(f string, a ...any) string { return "sudo firewall-cmd --permanent " + fmt.Sprintf(f, a...) }
	out := []string{
		cmd("--new-zone=%s", WireguardZone),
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
				WireguardZone, fam, host(p.Addr), host(q.Panel.Addr()), q.Panel.Port()))
		}
	}
	return append(out,
		cmd("--new-policy=%s", WireguardPolicy),
		cmd("--policy=%s --add-ingress-zone=%s", WireguardPolicy, WireguardZone),
		cmd("--policy=%s --add-egress-zone=%s", WireguardPolicy, wanZone),
		cmd("--policy=%s --set-target=ACCEPT", WireguardPolicy),
		"sudo firewall-cmd --reload",
	)
}

// Forwarding reports whether the kernel forwards packets that arrive on iface.
func Forwarding(iface string, v6 bool) bool {
	fam := "ipv4"
	if v6 {
		fam = "ipv6"
	}
	b, err := os.ReadFile("/proc/sys/net/" + fam + "/conf/" + iface + "/forwarding")
	return err == nil && strings.TrimSpace(string(b)) == "1"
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

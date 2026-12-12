package model

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// RouteMode says which traffic a client sends into the tunnel: it decides
// the AllowedIPs line of the client config (the server side is unaffected).
type RouteMode string

const (
	// RouteFull: all IPv4 and IPv6 traffic goes through the VPN
	// (AllowedIPs = 0.0.0.0/0, ::/0). The WireGuard app for Windows then
	// turns on its kill switch ("Block untunneled traffic") by itself.
	RouteFull RouteMode = "full"
	// RouteFullNoKill: all traffic goes through the VPN, but the default
	// route is written as two halves (0.0.0.0/1 + 128.0.0.0/1, ::/1 +
	// 8000::/1). That is the same traffic, but Windows does not turn the
	// kill switch on: when the tunnel is switched off, traffic goes out
	// directly again.
	RouteFullNoKill RouteMode = "full_nokill"
	// RouteFullLAN: all traffic goes through the VPN except private and
	// local networks (home LAN, printers, link-local, multicast).
	RouteFullLAN RouteMode = "full_lan"
	// RouteSplit: only the VPN subnet, the interface's extra networks, the
	// peer's own extra networks and networks routed behind other peers of
	// the interface (site-to-site). Internet traffic goes out directly.
	RouteSplit RouteMode = "split"
	// RouteCustom: exactly the networks listed in the peer's Routes.
	RouteCustom RouteMode = "custom"
)

// DefaultRouteMode is used when neither the peer nor the interface sets one
// (the behaviour of wgmanage before route modes existed).
const DefaultRouteMode = RouteFull

// RouteModes lists the valid modes in the order the UI shows them.
var RouteModes = []RouteMode{RouteFull, RouteFullNoKill, RouteFullLAN, RouteSplit, RouteCustom}

// RouteModeInfo is the human explanation of a mode (Czech, shown in the UI,
// the CLI and as a comment in the generated config).
type RouteModeInfo struct {
	Mode    RouteMode `json:"mode"`
	Label   string    `json:"label"`
	Summary string    `json:"summary"`
	// Behaviour lines: what goes through the VPN, what happens when the
	// tunnel drops or is switched off, notes per platform.
	Details []string `json:"details"`
}

var routeModeInfo = map[RouteMode]RouteModeInfo{
	RouteFull: {
		Mode:    RouteFull,
		Label:   "Veškerý provoz přes VPN, s kill switchem",
		Summary: "Všechno jde přes VPN. Když tunel běží a server je nedostupný, internet nejde a nic neuteče mimo VPN.",
		Details: []string{
			"Přes VPN: veškerý IPv4 i IPv6 provoz. Do internetu zařízení vystupuje s IP adresou serveru.",
			"Spadne server nebo spojení: provoz se nikam jinam nepustí, internet nejde, dokud se tunel nespojí (nic neuteče mimo VPN).",
			"Windows: aplikace WireGuard sama zapne „Block untunneled traffic“ (kill switch) a zablokuje i místní síť (tiskárny, NAS). Provoz mimo VPN je zakázaný, dokud tunel ručně nevypneš.",
			"Android: kill switch i po vypnutí tunelu zapneš v systému: Nastavení → Síť → VPN → WireGuard → Trvalá VPN + Blokovat připojení bez VPN.",
			"Linux, macOS, iOS: dokud je tunel zapnutý, jde všechno do něj. Po ručním vypnutí tunelu jde provoz zase napřímo.",
			"Server musí mít zapnutý NAT (nat_interface), jinak klient nebude mít internet.",
		},
	},
	RouteFullNoKill: {
		Mode:    RouteFullNoKill,
		Label:   "Veškerý provoz přes VPN, bez kill switche",
		Summary: "Všechno jde přes VPN, ale Windows nic neblokuje a místní síť zůstane dostupná.",
		Details: []string{
			"Přes VPN: veškerý IPv4 i IPv6 provoz do internetu (výchozí trasa je zapsaná jako dvě poloviny 0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1).",
			"Místní síť (LAN, tiskárny, NAS) zůstává dostupná napřímo, protože její trasa je přesnější.",
			"Spadne server nebo spojení, ale tunel je zapnutý: internet nejde (provoz dál míří do tunelu).",
			"Tunel vypneš nebo aplikace spadne: provoz jde hned napřímo bez VPN, nic se neblokuje.",
			"Windows: kill switch („Block untunneled traffic“) se nezapne.",
			"Server musí mít zapnutý NAT (nat_interface), jinak klient nebude mít internet.",
		},
	},
	RouteFullLAN: {
		Mode:    RouteFullLAN,
		Label:   "Internet přes VPN, místní síť napřímo",
		Summary: "Internet jde přes VPN, soukromé a místní sítě (domácí LAN, tiskárny) napřímo.",
		Details: []string{
			"Přes VPN: internet (veřejné IPv4 a IPv6 adresy), podsíť VPN a sítě za serverem z výčtu sítí.",
			"Napřímo: soukromé sítě 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local a multicast, IPv6 fc00::/7 a fe80::/10. Firemní síť v rozsahu 10.x nebo 192.168.x, která má jít přes VPN, proto přidej do sítí.",
			"Spadne server nebo spojení, ale tunel je zapnutý: internet nejde, místní síť funguje.",
			"Tunel vypneš: všechno jde napřímo. Kill switch na Windows se nezapne.",
			"Hodí se pro notebook v cizí síti, kde chceš tisknout nebo vidět NAS.",
			"Server musí mít zapnutý NAT (nat_interface), jinak klient nebude mít internet.",
		},
	},
	RouteSplit: {
		Mode:    RouteSplit,
		Label:   "Jen VPN síť (split tunnel)",
		Summary: "Přes VPN jde jen provoz do VPN a do sítí za ní. Internet jde napřímo.",
		Details: []string{
			"Přes VPN: podsíť VPN, sítě zadané u interface a u peera a sítě za ostatními peery tohoto interface (site-to-site, např. domácí LAN za routerem).",
			"Napřímo: všechno ostatní, hlavně běžný internet. Zařízení vystupuje do internetu se svou vlastní IP.",
			"Spadne server nebo spojení: nejdou jen VPN sítě, internet funguje dál.",
			"Kill switch nemá smysl a nezapne se.",
			"Pozor na DNS: když je u interface DNS server dostupný jen přes VPN, při výpadku tunelu nepřeloží ani internetové adresy.",
			"Server nepotřebuje NAT do internetu, jen směrování do vnitřních sítí.",
		},
	},
	RouteCustom: {
		Mode:    RouteCustom,
		Label:   "Vlastní výčet sítí",
		Summary: "Přes VPN jdou přesně sítě, které zadáš u peera. Nic se nepřidává.",
		Details: []string{
			"Přes VPN: jen zadané sítě (CIDR), např. 10.10.0.0/24, 192.168.1.0/24. Podsíť VPN se nepřidává sama, zadej ji, pokud ji klient potřebuje.",
			"Napřímo: všechno ostatní.",
			"Zadáš-li 0.0.0.0/0 nebo ::/0, chová se to jako plný tunel a Windows zapne kill switch.",
		},
	},
}

// Info returns the explanation of a mode (the default mode for unknown ones).
func (m RouteMode) Info() RouteModeInfo {
	if i, ok := routeModeInfo[m]; ok {
		return i
	}
	return routeModeInfo[DefaultRouteMode]
}

// AllRouteModeInfo returns the explanations of all modes in UI order.
func AllRouteModeInfo() []RouteModeInfo {
	out := make([]RouteModeInfo, 0, len(RouteModes))
	for _, m := range RouteModes {
		out = append(out, routeModeInfo[m])
	}
	return out
}

// ValidateRouteMode accepts "" (inherit) and the known modes.
func ValidateRouteMode(s string) error {
	if s == "" {
		return nil
	}
	if _, ok := routeModeInfo[RouteMode(s)]; ok {
		return nil
	}
	names := make([]string, len(RouteModes))
	for i, m := range RouteModes {
		names[i] = string(m)
	}
	return fmt.Errorf("route_mode must be one of %s (or empty to inherit)", strings.Join(names, ", "))
}

// MaxRoutes limits the number of entries in a routes list.
const MaxRoutes = 64

// ParseRoutes parses a comma (or whitespace) separated list of CIDR
// networks. Host bits are masked and duplicates dropped; "" is an empty list.
func ParseRoutes(s string) ([]netip.Prefix, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';' })
	if len(fields) > MaxRoutes {
		return nil, fmt.Errorf("too many networks (max %d)", MaxRoutes)
	}
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, f := range fields {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			// A bare address means that one host.
			a, aerr := netip.ParseAddr(f)
			if aerr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%q is not a network in CIDR notation (e.g. 192.168.1.0/24)", f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Zone() != "" {
			return nil, fmt.Errorf("%q: IPv6 zone is not allowed", f)
		}
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// NormalizeRoutes validates a routes list and returns it in canonical form
// ("a/b, c/d").
func NormalizeRoutes(s string) (string, error) {
	ps, err := ParseRoutes(s)
	if err != nil {
		return "", err
	}
	return joinPrefixes(ps), nil
}

func joinPrefixes(ps []netip.Prefix) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}

// EffectiveRouteMode returns the peer's mode, else the interface's, else the
// default.
func (iface *Interface) EffectiveRouteMode(p *Peer) RouteMode {
	if p != nil && p.RouteMode != "" {
		return RouteMode(p.RouteMode)
	}
	if iface.RouteMode != "" {
		return RouteMode(iface.RouteMode)
	}
	return DefaultRouteMode
}

var (
	allV4      = netip.MustParsePrefix("0.0.0.0/0")
	allV6      = netip.MustParsePrefix("::/0")
	halvesNoKS = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
	}
	// Networks kept off the tunnel in RouteFullLAN.
	localNets = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// ClientAllowedIPs returns the AllowedIPs line of the client config of peer p
// according to its effective route mode.
func (iface *Interface) ClientAllowedIPs(p *Peer, now time.Time) (string, error) {
	mode := iface.EffectiveRouteMode(p)
	ifaceRoutes, err := ParseRoutes(iface.Routes)
	if err != nil {
		return "", fmt.Errorf("interface routes: %w", err)
	}
	peerRoutes, err := ParseRoutes(p.Routes)
	if err != nil {
		return "", fmt.Errorf("peer routes: %w", err)
	}
	var vpn []netip.Prefix
	if sn, err := netip.ParsePrefix(iface.Subnet); err == nil {
		vpn = append(vpn, sn.Masked())
	}

	switch mode {
	case RouteFull:
		return joinPrefixes([]netip.Prefix{allV4, allV6}), nil
	case RouteFullNoKill:
		return joinPrefixes(halvesNoKS), nil
	case RouteFullLAN:
		var out []netip.Prefix
		out = append(out, excludePrefixes(allV4, localNets)...)
		out = append(out, excludePrefixes(allV6, localNets)...)
		// The VPN itself and networks behind it must stay in the tunnel
		// even if they are private: the more specific route wins.
		extra := append(append(append([]netip.Prefix{}, vpn...), ifaceRoutes...), peerRoutes...)
		extra = append(extra, iface.routedNetworks(p, now)...)
		for _, e := range extra {
			if overlapsAny(e, localNets) {
				out = append(out, e)
			}
		}
		return joinPrefixes(dedupe(out)), nil
	case RouteSplit:
		out := append(append(append([]netip.Prefix{}, vpn...), ifaceRoutes...), peerRoutes...)
		out = append(out, iface.routedNetworks(p, now)...)
		return joinPrefixes(dedupe(out)), nil
	case RouteCustom:
		if len(peerRoutes) == 0 {
			return "", fmt.Errorf("route mode custom needs at least one network in the peer's routes")
		}
		return joinPrefixes(peerRoutes), nil
	}
	return "", fmt.Errorf("unknown route mode %q", mode)
}

// routedNetworks returns networks routed behind other active peers of the
// interface (AllowedIPs entries other than their own tunnel address), e.g. a
// home LAN behind a site-to-site router. The peer's own networks are left
// out: they are on the client's side of the tunnel.
func (iface *Interface) routedNetworks(self *Peer, now time.Time) []netip.Prefix {
	sn, _ := netip.ParsePrefix(iface.Subnet)
	var out []netip.Prefix
	for i := range iface.Peers {
		o := &iface.Peers[i]
		if (self != nil && o.ID == self.ID) || !o.Active(now) {
			continue
		}
		for _, pr := range o.AllowedPrefixes() {
			pr = pr.Masked()
			if sn.IsValid() && sn.Masked().Contains(pr.Addr()) && pr.Bits() >= sn.Bits() {
				continue // inside the VPN subnet: already routed
			}
			if pr.Bits() == 0 {
				continue
			}
			out = append(out, pr)
		}
	}
	return out
}

func overlapsAny(p netip.Prefix, list []netip.Prefix) bool {
	for _, l := range list {
		if p.Overlaps(l) {
			return true
		}
	}
	return false
}

func dedupe(ps []netip.Prefix) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range ps {
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// excludePrefixes returns base minus every entry of excl (entries of the
// other address family are ignored), as a minimal sorted list of prefixes.
func excludePrefixes(base netip.Prefix, excl []netip.Prefix) []netip.Prefix {
	var rel []netip.Prefix
	for _, e := range excl {
		if e.Addr().Is4() == base.Addr().Is4() && e.Overlaps(base) {
			rel = append(rel, e.Masked())
		}
	}
	var out []netip.Prefix
	var walk func(p netip.Prefix)
	walk = func(p netip.Prefix) {
		inside := false
		for _, e := range rel {
			if e.Bits() <= p.Bits() && e.Contains(p.Addr()) {
				return // p is fully excluded
			}
			if p.Overlaps(e) {
				inside = true
			}
		}
		if !inside {
			out = append(out, p)
			return
		}
		lo, hi := splitPrefix(p)
		walk(lo)
		walk(hi)
	}
	walk(base.Masked())
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

// splitPrefix splits p into its two halves.
func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits() + 1
	lo := netip.PrefixFrom(p.Addr(), bits)
	b := p.Addr().AsSlice()
	idx := p.Bits() / 8
	b[idx] |= 0x80 >> (p.Bits() % 8)
	hiAddr, _ := netip.AddrFromSlice(b)
	return lo, netip.PrefixFrom(hiAddr, bits)
}

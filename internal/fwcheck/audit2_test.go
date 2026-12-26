package fwcheck

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Tests for the findings of the second audit of 2026-12-25. The fixtures
// come from a real firewalld 2.1 in network namespaces: ens3 to the
// internet, ens4 to a second network, wg0 with peers .2 .3 .5.

func userQuery() Query {
	return Query{
		Iface: "wg0", WAN: "ens3", Subnet: netip.MustParsePrefix("10.10.10.0/24"), ListenPort: 51820,
		Outside:    []OutsideIface{{Name: "ens3", Forwarding: true}, {Name: "ens4", Forwarding: true}},
		Forwarding: true, NeedInternet: true,
		Panel: netip.MustParseAddrPort("10.10.10.1:443"),
		Peers: []PeerQuery{
			{ID: "ll", Addr: netip.MustParseAddr("10.10.10.2"), Admin: true},
			{ID: "kajda", Addr: netip.MustParseAddr("10.10.10.3")},
			{ID: "ll-pc", Addr: netip.MustParseAddr("10.10.10.4"), Admin: true},
			{ID: "unifi", Addr: netip.MustParseAddr("10.10.10.5"), Admin: true},
		},
		Services: []ServiceQuery{
			{ID: "printer", Target: netip.MustParseAddrPort("10.10.10.5:9100")},
			{ID: "printer", Target: netip.MustParseAddrPort("10.10.10.5:515")},
		},
	}
}

// noWarnings fails on any answer that asks for attention.
func noWarnings(t *testing.T, name string, r Report) {
	t.Helper()
	for _, c := range r.Checks {
		if c.Level == LevelWarn {
			t.Errorf("%s: check %s warns (%s)", name, c.ID, c.Result)
		}
	}
	for _, c := range r.Services {
		if c.Level == LevelWarn {
			t.Errorf("%s: service %s:%d warns", name, c.ID, c.Port)
		}
	}
	for _, p := range r.Panel.Peers {
		if p.Level == LevelWarn {
			t.Errorf("%s: panel peer %s warns", name, p.ID)
		}
	}
}

// A server set up by the commands of the 2026-12-25 audit (wg0 in zone
// wireguard, a policy with target ACCEPT to public, ens3 and ens4 in
// public) gets no warning from the stricter checks.
func TestOwnZoneSetupNoFalseAlarm(t *testing.T) {
	r := fixture(t, "firewalld-user").Report(userQuery())
	if r.Zone != WireguardZone {
		t.Errorf("zone %q", r.Zone)
	}
	wantResult(t, "inbound", r.check("inbound").Result, Blocked)
	noWarnings(t, "firewalld-user", r)
}

// L1: traffic from outside may come through any outside interface, not
// just the one of the default route. Here wg0 shares a zone with ens4.
func TestInboundEveryOutsideInterface(t *testing.T) {
	rs := fixture(t, "firewalld-second-outside")
	q := userQuery()
	q.Outside = q.Outside[:1] // only the default route: looks fine
	wantResult(t, "inbound via ens3", rs.Report(q).check("inbound").Result, Blocked)

	in := rs.Report(userQuery()).check("inbound")
	wantResult(t, "inbound via ens3 and ens4", in.Result, Allowed)
	if in.Level != LevelWarn || len(in.Fix) == 0 || in.Fix[0] != "sudo firewall-cmd --permanent --new-zone=wireguard" {
		t.Errorf("inbound: level %s fix %q", in.Level, in.Fix)
	}
	// The peers fix in a zone shared with ens4 must not be plain forwarding.
	for _, l := range in.Fix {
		if strings.Contains(l, "--zone=home --add-forward") {
			t.Errorf("fix forwards in the shared zone: %s", l)
		}
	}
}

// L2: the kernel forwards by the interface a packet arrives on, so wg0's
// own forwarding setting says nothing about traffic from outside.
func TestInboundForwardingOfOutsideInterface(t *testing.T) {
	rs := fixture(t, "firewalld-shared")
	q := testQuery()
	q.Forwarding = false
	q.Outside = []OutsideIface{{Name: "eth0", Forwarding: true}}
	wantResult(t, "wg0 off, eth0 on", rs.Report(q).check("inbound").Result, Allowed)
	q.Outside = []OutsideIface{{Name: "eth0", Forwarding: false}}
	wantResult(t, "eth0 off", rs.Report(q).check("inbound").Result, Blocked)
}

// M1 and M2: the zone recipe, run on a real firewalld where wg0 shared
// public with ens3 and ens4, SSH (port 9986) was open to the VPN only and
// ens4 also had a private network.
func TestRecipeKeepsServicesAndLocalNetworks(t *testing.T) {
	rs := fixture(t, "firewalld-recipe")
	r := rs.Report(userQuery())
	if r.Zone != WireguardZone {
		t.Errorf("zone %q", r.Zone)
	}
	noWarnings(t, "firewalld-recipe", r)
	wantResult(t, "inbound", r.check("inbound").Result, Blocked)
	tcp := func(in, out string, src, dst string, port uint16) Result {
		return rs.Check(Packet{In: in, Out: out, Src: netip.MustParsePrefix(src), Dst: netip.MustParsePrefix(dst), Proto: unix.IPPROTO_TCP, DstPort: port})
	}
	// M2: what the server offered the VPN before is still there.
	wantResult(t, "SSH over the VPN", tcp("wg0", "", "10.10.10.3/32", "10.10.10.1/32", 9986), Allowed)
	wantResult(t, "service ssh over the VPN", tcp("wg0", "", "10.10.10.3/32", "10.10.10.1/32", 22), Allowed)
	// M1: the internet, but no local network behind the server.
	wantResult(t, "peer to the internet", tcp("wg0", "ens3", "10.10.10.3/32", "203.0.113.9/32", 80), Allowed)
	wantResult(t, "peer to a private network", tcp("wg0", "ens4", "10.10.10.3/32", "192.168.50.9/32", 80), Blocked)
}

func TestRecipeCommands(t *testing.T) {
	q := userQuery()
	fix := wireguardZone(q, "public", "public", nil)
	for _, want := range []string{
		`for s in $(sudo firewall-cmd --permanent --zone=public --list-services); do sudo firewall-cmd --permanent --zone=wireguard --add-service="$s"; done`,
		`sudo firewall-cmd --permanent --zone=wireguard --add-rich-rule='rule family=ipv4 source address=10.10.10.2 destination address=10.10.10.1 port port=443 protocol=tcp accept'`,
		`sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=192.168.0.0/16 reject'`,
	} {
		if !slices.Contains(fix, want) {
			t.Errorf("missing %s", want)
		}
	}
	if slices.ContainsFunc(fix, func(l string) bool { return strings.Contains(l, "source address=10.10.10.3 ") }) {
		t.Error("non-admin peer gets the panel")
	}

	// A network the clients route stays reachable.
	q.Routes = []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	fix = wireguardZone(q, "public", "public", nil)
	for _, l := range fix {
		if strings.Contains(l, "192.168.0.0/16") || strings.Contains(l, "192.168.50.0/24") {
			t.Errorf("routed network rejected: %s", l)
		}
	}
	if !slices.Contains(fix, `sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=192.168.0.0/19 reject'`) {
		t.Errorf("rest of 192.168.0.0/16 not rejected: %q", fix)
	}

	// No client goes to the internet: only the routed networks, no ACCEPT.
	q.NeedInternet = false
	fix = wireguardZone(q, "public", "public", nil)
	if slices.ContainsFunc(fix, func(l string) bool { return strings.Contains(l, "--set-target=ACCEPT") }) ||
		!slices.Contains(fix, `sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=192.168.50.0/24 accept'`) {
		t.Errorf("routes only: %q", fix)
	}
	q.Routes = nil
	fix = wireguardZone(q, "public", "public", nil)
	if slices.ContainsFunc(fix, func(l string) bool { return strings.Contains(l, "policy") }) {
		t.Errorf("policy without a need: %q", fix)
	}
}

func TestExclude(t *testing.T) {
	p := netip.MustParsePrefix
	got := exclude(p("192.168.0.0/16"), []netip.Prefix{p("192.168.50.0/24"), p("fd00::/8")})
	var all []string
	n := 0
	for _, g := range got {
		all = append(all, g.String())
		n += 1 << (24 - g.Bits())
		if g.Contains(p("192.168.50.0/24").Addr()) {
			t.Errorf("%s covers the cut", g)
		}
	}
	if n != 255 { // /24s left out of 256
		t.Errorf("%d /24s left: %v", n, all)
	}
	if exclude(p("10.0.0.0/8"), []netip.Prefix{p("0.0.0.0/0")}) != nil {
		t.Error("a covering cut leaves something")
	}
	if g := exclude(p("10.0.0.0/8"), nil); len(g) != 1 || g[0] != p("10.0.0.0/8") {
		t.Errorf("no cut: %v", g)
	}
}

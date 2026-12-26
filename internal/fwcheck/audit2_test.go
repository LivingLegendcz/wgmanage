package fwcheck

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Tests for the findings of the second audit of 2026-12-25. The fixtures
// come from a real firewalld 2.1 in network namespaces: eth0 to the
// internet, eth1 to a second network, wg0 with peers .2 .3 .5.

func userQuery() Query {
	return Query{
		Iface: "wg0", WAN: "eth0", Subnet: netip.MustParsePrefix("10.20.30.0/24"), ListenPort: 51820,
		Outside:    []OutsideIface{{Name: "eth0", Forwarding: true}, {Name: "eth1", Forwarding: true}},
		Forwarding: true, NeedInternet: true,
		Panel: netip.MustParseAddrPort("10.20.30.1:443"),
		Peers: []PeerQuery{
			{ID: "phone", Addr: netip.MustParseAddr("10.20.30.2"), Admin: true},
			{ID: "guest", Addr: netip.MustParseAddr("10.20.30.3")},
			{ID: "laptop", Addr: netip.MustParseAddr("10.20.30.4"), Admin: true},
			{ID: "router", Addr: netip.MustParseAddr("10.20.30.5"), Admin: true},
		},
		Services: []ServiceQuery{
			{ID: "printer", Target: netip.MustParseAddrPort("10.20.30.5:9100")},
			{ID: "printer", Target: netip.MustParseAddrPort("10.20.30.5:631")},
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

// wg0 in a zone of its own with a policy to public that has target ACCEPT
// and no rejects: nothing gets in, but peers reach local networks behind
// the server (the provider's, the metadata service). Only that warns, and
// the fix adds the rejects to the policy.
func TestOwnZoneWithoutRejects(t *testing.T) {
	r := fixture(t, "firewalld-own-zone2").Report(userQuery())
	if r.Zone != WireguardZone {
		t.Errorf("zone %q", r.Zone)
	}
	wantResult(t, "inbound", r.check("inbound").Result, Blocked)
	l := r.check("local_nets")
	wantResult(t, "local nets", l.Result, Allowed)
	want := []string{
		"sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=10.0.0.0/8 reject'",
		"sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=100.64.0.0/10 reject'",
		"sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=172.16.0.0/12 reject'",
		"sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=192.168.0.0/16 reject'",
		"sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=169.254.0.0/16 reject'",
		"sudo firewall-cmd --reload",
	}
	if l.Level != LevelWarn || !slices.Equal(l.Fix, want) {
		t.Errorf("local_nets: %+v", l)
	}
	r.Checks = slices.DeleteFunc(r.Checks, func(c Check) bool { return c.ID == "local_nets" })
	noWarnings(t, "firewalld-own-zone2", r)
}

// After the rejects, local networks are closed, also the metadata address;
// a network one peer routes on purpose does not count.
func TestLocalNetsClosed(t *testing.T) {
	r := fixture(t, "firewalld-recipe").Report(userQuery())
	if l := r.check("local_nets"); l.Result != Blocked || l.Level != LevelOK || len(l.Fix) != 0 {
		t.Errorf("recipe: %+v", l)
	}
	rs := fixture(t, "firewalld-recipe-route")
	q := userQuery()
	wantResult(t, "route not known", rs.Report(q).check("local_nets").Result, Partial)
	q.Routes = []RouteQuery{{Src: netip.MustParsePrefix("10.20.30.3/32"), Dst: netip.MustParsePrefix("192.168.50.0/24"), Out: "eth1"}}
	wantResult(t, "route known", rs.Report(q).check("local_nets").Result, Blocked)
	// Forwarding off: nothing leaves the VPN at all.
	q = userQuery()
	q.Forwarding = false
	wantResult(t, "no forwarding", fixture(t, "firewalld-own-zone2").Report(q).check("local_nets").Result, Blocked)
}

func TestFreeHost(t *testing.T) {
	p := netip.MustParsePrefix
	rq := func(s string) []RouteQuery { return []RouteQuery{{Dst: p(s)}} }
	if h := freeHost(p("169.254.0.0/16"), rq("169.254.1.0/24")); h != p("169.254.169.254/32") {
		t.Errorf("metadata first: %v", h)
	}
	if h := freeHost(p("192.168.0.0/16"), rq("192.168.0.0/24")); !h.IsValid() || p("192.168.0.0/24").Contains(h.Addr()) {
		t.Errorf("192.168: %v", h)
	}
	if h := freeHost(p("10.0.0.0/8"), rq("10.0.0.0/8")); h.IsValid() {
		t.Errorf("all routed: %v", h)
	}
}

// L1: traffic from outside may come through any outside interface, not
// just the one of the default route. Here wg0 shares a zone with eth1.
func TestInboundEveryOutsideInterface(t *testing.T) {
	rs := fixture(t, "firewalld-second-outside")
	q := userQuery()
	q.Outside = q.Outside[:1] // only the default route: looks fine
	wantResult(t, "inbound via eth0", rs.Report(q).check("inbound").Result, Blocked)

	in := rs.Report(userQuery()).check("inbound")
	wantResult(t, "inbound via eth0 and eth1", in.Result, Allowed)
	if in.Level != LevelWarn || len(in.Fix) == 0 || in.Fix[0] != "sudo firewall-cmd --permanent --new-zone=wireguard" {
		t.Errorf("inbound: level %s fix %q", in.Level, in.Fix)
	}
	// The peers fix in a zone shared with eth1 must not be plain forwarding.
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
// public with eth0 and eth1, SSH (port 2222) was open to the VPN only and
// eth1 also had a private network.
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
	wantResult(t, "SSH over the VPN", tcp("wg0", "", "10.20.30.3/32", "10.20.30.1/32", 2222), Allowed)
	wantResult(t, "service ssh over the VPN", tcp("wg0", "", "10.20.30.3/32", "10.20.30.1/32", 22), Allowed)
	// M1: the internet, but no local network behind the server.
	wantResult(t, "peer to the internet", tcp("wg0", "eth0", "10.20.30.3/32", "203.0.113.9/32", 80), Allowed)
	wantResult(t, "peer to a private network", tcp("wg0", "eth1", "10.20.30.3/32", "192.168.50.9/32", 80), Blocked)
}

// zoneByOut: eth1 is in zone home, wg0 needs no policy, the rest is public.
func zoneByOut(r RouteQuery) string {
	switch r.Out {
	case "eth1":
		return "home"
	case "wg0":
		return ""
	}
	return "public"
}

func TestRecipeCommands(t *testing.T) {
	q := userQuery()
	fix := wireguardZone(q, "public", "public", zoneByOut)
	for _, want := range []string{
		`for s in $(sudo firewall-cmd --permanent --zone=public --list-services); do sudo firewall-cmd --permanent --zone=wireguard --add-service="$s"; done`,
		`for p in $(sudo firewall-cmd --permanent --zone=public --list-protocols); do sudo firewall-cmd --permanent --zone=wireguard --add-protocol="$p"; done`,
		`sudo firewall-cmd --permanent --zone=wireguard --add-rich-rule='rule family=ipv4 source address=10.20.30.2 destination address=10.20.30.1 port port=443 protocol=tcp accept'`,
		`sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=192.168.0.0/16 reject'`,
	} {
		if !slices.Contains(fix, want) {
			t.Errorf("missing %s", want)
		}
	}
	if slices.ContainsFunc(fix, func(l string) bool { return strings.Contains(l, "source address=10.20.30.3 ") }) {
		t.Error("non-admin peer gets the panel")
	}

	// A network one peer routes is open to that peer only; the rejects
	// stay whole for everybody else.
	lan := RouteQuery{Src: netip.MustParsePrefix("10.20.30.3/32"), Dst: netip.MustParsePrefix("192.168.50.0/24"), Out: "eth1"}
	q.Routes = []RouteQuery{lan, lan, {Src: lan.Src, Dst: netip.MustParsePrefix("192.168.77.0/24"), Out: "wg0"}}
	fix = wireguardZone(q, "public", "public", zoneByOut)
	accept := `sudo firewall-cmd --permanent --policy=wireguard-routes --add-rich-rule='rule priority=-1 family=ipv4 source address=10.20.30.3 destination address=192.168.50.0/24 accept'`
	n := 0
	for _, l := range fix {
		if l == accept {
			n++
		}
		if strings.Contains(l, "192.168.77.") {
			t.Errorf("network behind a peer in the policy: %s", l)
		}
	}
	if n != 1 || !slices.Contains(fix, `sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=192.168.0.0/16 reject'`) ||
		!slices.Contains(fix, `sudo firewall-cmd --permanent --policy=wireguard-routes --add-egress-zone=home`) ||
		slices.Contains(fix, `sudo firewall-cmd --permanent --policy=wireguard-out --add-egress-zone=home`) ||
		slices.ContainsFunc(fix, func(l string) bool { return strings.Contains(l, "wireguard-routes --set-target") }) {
		t.Errorf("routed network: %q", fix)
	}
	// Behind the WAN zone: in the internet policy, before its rejects.
	q.Routes = []RouteQuery{{Src: lan.Src, Dst: lan.Dst, Out: "eth0"}}
	fix = wireguardZone(q, "public", "public", zoneByOut)
	if !slices.Contains(fix, strings.Replace(accept, "wireguard-routes", "wireguard-out", 1)) ||
		slices.ContainsFunc(fix, func(l string) bool { return strings.Contains(l, "wireguard-routes") }) {
		t.Errorf("route behind the WAN zone: %q", fix)
	}
	q.Routes = []RouteQuery{lan}

	// No client goes to the internet: only the routed networks, no ACCEPT.
	q.NeedInternet = false
	fix = wireguardZone(q, "public", "public", zoneByOut)
	if slices.ContainsFunc(fix, func(l string) bool {
		return strings.Contains(l, "--set-target=ACCEPT") || strings.Contains(l, "reject")
	}) ||
		!slices.Contains(fix, accept) {
		t.Errorf("routes only: %q", fix)
	}
	q.Routes = nil
	fix = wireguardZone(q, "public", "public", zoneByOut)
	if slices.ContainsFunc(fix, func(l string) bool { return strings.Contains(l, "policy") }) {
		t.Errorf("policy without a need: %q", fix)
	}
}

// The policy also leads to the zone a routed network leaves through.
func TestRecipeEgressForRoutes(t *testing.T) {
	q := userQuery()
	q.Routes = []RouteQuery{{Src: netip.MustParsePrefix("10.20.30.3/32"), Dst: netip.MustParsePrefix("192.168.50.0/24"), Out: "eth1"}}
	in := fixture(t, "firewalld-second-outside").Report(q).check("inbound")
	if !slices.Contains(in.Fix, `sudo firewall-cmd --permanent --policy=wireguard-routes --add-egress-zone=home`) ||
		!slices.Contains(in.Fix, `sudo firewall-cmd --permanent --policy=wireguard-out --add-egress-zone=public`) {
		t.Errorf("egress zones: %q", in.Fix)
	}
}

// The recipe with a route of peer .3 to 192.168.50.0/24, run on the real
// firewalld: .3 reaches that network, the other peers do not.
func TestRecipeRouteOfOnePeer(t *testing.T) {
	rs := fixture(t, "firewalld-recipe-route")
	q := userQuery()
	q.Routes = []RouteQuery{{Src: netip.MustParsePrefix("10.20.30.3/32"), Dst: netip.MustParsePrefix("192.168.50.0/24"), Out: "eth1"}}
	noWarnings(t, "firewalld-recipe-route", rs.Report(q))
	tcp := func(src string) Result {
		return rs.Check(Packet{In: "wg0", Out: "eth1", Src: netip.MustParsePrefix(src), Dst: netip.MustParsePrefix("192.168.50.9/32"), Proto: unix.IPPROTO_TCP, DstPort: 80})
	}
	wantResult(t, "peer with the route", tcp("10.20.30.3/32"), Allowed)
	wantResult(t, "other peer", tcp("10.20.30.2/32"), Blocked)
}

// wg0 in its own zone, the policy out rejects local networks: they are
// closed, the internet stays open, and traffic between peers (inside one
// of those networks, but not through the policy) stays allowed.
func TestOwnZoneWithRejects(t *testing.T) {
	r := fixture(t, "firewalld-own-zone-rejects").Report(userQuery())
	wantResult(t, "local nets", r.check("local_nets").Result, Blocked)
	wantResult(t, "internet", r.check("internet").Result, Allowed)
	wantResult(t, "internet NAT", r.check("internet").NAT, Allowed)
	wantResult(t, "peers", r.check("peers").Result, Allowed)
	wantResult(t, "printer", r.Services[0].Result, Allowed)
	noWarnings(t, "firewalld-own-zone-rejects", r)
	for _, c := range r.Checks {
		if c.Level != LevelOK {
			t.Errorf("%s: %s %s", c.ID, c.Result, c.Level)
		}
	}
}

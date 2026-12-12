package model

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testIface() *Interface {
	return &Interface{
		Subnet: "10.10.0.0/24",
		Peers: []Peer{
			{ID: "me", AllowedIPs: "10.10.0.5/32", Enabled: true},
			{ID: "router", AllowedIPs: "10.10.0.9/32, 192.168.50.0/24", Enabled: true},
			{ID: "off", AllowedIPs: "10.10.0.10/32, 172.20.0.0/16", Enabled: false},
		},
	}
}

func TestClientAllowedIPsModes(t *testing.T) {
	now := time.Now()
	iface := testIface()
	me := &iface.Peers[0]
	cases := []struct {
		ifaceMode, peerMode, ifaceRoutes, peerRoutes string
		want                                         string
	}{
		{"", "", "", "", "0.0.0.0/0, ::/0"},
		{"full_nokill", "", "", "", "0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1"},
		{"full_nokill", "full", "", "", "0.0.0.0/0, ::/0"},
		{"split", "", "", "", "10.10.0.0/24, 192.168.50.0/24"},
		{"split", "", "10.99.0.0/16", "192.168.1.7", "10.10.0.0/24, 10.99.0.0/16, 192.168.1.7/32, 192.168.50.0/24"},
		{"full", "custom", "", "10.10.0.0/24,192.168.1.0/24", "10.10.0.0/24, 192.168.1.0/24"},
	}
	for _, c := range cases {
		iface.RouteMode, iface.Routes = c.ifaceMode, c.ifaceRoutes
		me.RouteMode, me.Routes = c.peerMode, c.peerRoutes
		got, err := iface.ClientAllowedIPs(me, now)
		if err != nil || got != c.want {
			t.Errorf("%+v: got %q, %v; want %q", c, got, err, c.want)
		}
	}
	me.RouteMode, me.Routes = "custom", ""
	if _, err := iface.ClientAllowedIPs(me, now); err == nil {
		t.Error("custom without routes must fail")
	}
}

func TestClientAllowedIPsFullLAN(t *testing.T) {
	iface := testIface()
	iface.RouteMode = "full_lan"
	got, err := iface.ClientAllowedIPs(&iface.Peers[0], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var ps []netip.Prefix
	for _, s := range strings.Split(got, ", ") {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	covered := func(a string) bool {
		ip := netip.MustParseAddr(a)
		for _, p := range ps {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, in := range []string{"8.8.8.8", "1.1.1.1", "172.15.255.255", "172.32.0.1", "100.64.0.1", "10.10.0.1", "192.168.50.20", "2001:4860::8888"} {
		if !covered(in) {
			t.Errorf("%s should go through the tunnel (%s)", in, got)
		}
	}
	for _, out := range []string{"192.168.1.10", "10.0.0.1", "172.16.5.5", "169.254.1.1", "224.0.0.251", "fe80::1", "fd00::1", "ff02::1"} {
		if covered(out) {
			t.Errorf("%s should stay local (%s)", out, got)
		}
	}
}

func TestExcludePrefixesIsExactComplement(t *testing.T) {
	base := netip.MustParsePrefix("0.0.0.0/0")
	excl := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	out := excludePrefixes(base, excl)
	// Total address count must be 2^32 - 2^24 - 2^16.
	var total uint64
	for i, p := range out {
		total += 1 << (32 - p.Bits())
		for _, q := range out[i+1:] {
			if p.Overlaps(q) {
				t.Fatalf("%s overlaps %s", p, q)
			}
		}
	}
	if want := uint64(1)<<32 - 1<<24 - 1<<16; total != want {
		t.Fatalf("covered %d addresses, want %d", total, want)
	}
}

func TestParseRoutesAndValidate(t *testing.T) {
	if s, err := NormalizeRoutes(" 192.168.1.5/24;10.0.0.1 ,192.168.1.0/24"); err != nil || s != "192.168.1.0/24, 10.0.0.1/32" {
		t.Fatalf("got %q %v", s, err)
	}
	for _, bad := range []string{"foo", "10.0.0.0/33", "fe80::1%eth0/64", "1.2.3.4\nPostUp=x"} {
		if _, err := NormalizeRoutes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if ValidateRouteMode("full") != nil || ValidateRouteMode("") != nil || ValidateRouteMode("bogus") == nil {
		t.Fatal("ValidateRouteMode")
	}
	for _, m := range RouteModes {
		if i := m.Info(); i.Label == "" || len(i.Details) == 0 {
			t.Errorf("mode %s has no explanation", m)
		}
	}
}

package api

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
)

// A service the kernel would reach through another interface than
// WireGuard is not connected to (finding I1 of the 2026-12-25 audit), nor
// is an address of the server outside the tunnel that the kernel delivers
// locally (finding L3 of the second audit that day).
func TestProbeOnlyThroughTunnel(t *testing.T) {
	p := newProber()
	dialed := map[netip.AddrPort]string{}
	var mu sync.Mutex // check dials in parallel
	p.dial = func(_ context.Context, iface string, a netip.AddrPort) error {
		mu.Lock()
		defer mu.Unlock()
		dialed[a] = iface
		return nil
	}
	p.route = func(dst netip.Addr) (string, error) {
		switch dst.String() {
		case "10.10.0.5":
			return "wg0", nil
		case "10.10.0.1", "192.168.50.1":
			return "lo", nil
		}
		return "eth0", nil
	}
	p.addrs = func(iface string) []netip.Addr {
		if iface != "wg0" {
			t.Errorf("addresses of %s asked for", iface)
		}
		return []netip.Addr{netip.MustParseAddr("10.10.0.1")}
	}
	inVPN := netip.MustParseAddrPort("10.10.0.5:9100")
	self := netip.MustParseAddrPort("10.10.0.1:443")
	selfLAN := netip.MustParseAddrPort("192.168.50.1:22")
	outside := netip.MustParseAddrPort("192.168.50.62:9100")
	res := p.check(context.Background(), "wg0", []netip.AddrPort{inVPN, self, selfLAN, outside}, time.Minute)
	if res[inVPN].state != svcOpen || res[self].state != svcOpen {
		t.Errorf("through the tunnel: %+v", res)
	}
	if dialed[inVPN] != "wg0" || dialed[self] != "wg0" {
		t.Errorf("not bound to the tunnel: %v", dialed)
	}
	for _, a := range []netip.AddrPort{outside, selfLAN} {
		if _, ok := dialed[a]; ok || res[a].state != svcNotRouted {
			t.Errorf("%s outside the tunnel: %+v, dialed %v", a, res[a], ok)
		}
	}
}

// However many ports a hand-edited config lists, one request checks at most
// model.MaxPorts, and requests together keep at most probeParallel
// connections open (finding I2).
func TestProbeLimits(t *testing.T) {
	p := newProber()
	p.route = func(netip.Addr) (string, error) { return "wg0", nil }
	var mu sync.Mutex
	open, most, total := 0, 0, 0
	release := make(chan struct{})
	p.dial = func(ctx context.Context, _ string, _ netip.AddrPort) error {
		mu.Lock()
		open++
		total++
		most = max(most, open)
		mu.Unlock()
		<-release
		mu.Lock()
		open--
		mu.Unlock()
		return nil
	}
	addrs := func(base byte) []netip.AddrPort {
		var out []netip.AddrPort
		for i := 1; i <= model.MaxPorts+50; i++ {
			out = append(out, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 10, base, 5}), uint16(i)))
		}
		return out
	}
	var wait sync.WaitGroup
	for _, b := range []byte{1, 2} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			p.check(context.Background(), "wg0", addrs(b), time.Minute)
		}()
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wait.Wait()
	if most > probeParallel {
		t.Errorf("%d connections at once, limit %d", most, probeParallel)
	}
	if total != 2*model.MaxPorts {
		t.Errorf("%d connections, want %d", total, 2*model.MaxPorts)
	}
}

// WGM_ROUTE_LIVE="10.10.0.5=wg0 203.0.113.9=eth0" checks routeInterface
// against the running kernel.
func TestRouteInterfaceLive(t *testing.T) {
	spec := os.Getenv("WGM_ROUTE_LIVE")
	if spec == "" {
		t.Skip("WGM_ROUTE_LIVE not set")
	}
	for _, kv := range strings.Fields(spec) {
		addr, want, _ := strings.Cut(kv, "=")
		got, err := routeInterface(netip.MustParseAddr(addr))
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", addr, got, err, want)
		}
	}
}

// WGM_DIAL_LIVE="10.10.0.5:9100=open 203.0.113.9:80=fail" checks dialBound
// through WGM_DIAL_IFACE (default wg0) against the running kernel.
func TestDialBoundLive(t *testing.T) {
	spec := os.Getenv("WGM_DIAL_LIVE")
	if spec == "" {
		t.Skip("WGM_DIAL_LIVE not set")
	}
	iface := os.Getenv("WGM_DIAL_IFACE")
	if iface == "" {
		iface = "wg0"
	}
	for _, kv := range strings.Fields(spec) {
		addr, want, _ := strings.Cut(kv, "=")
		err := dialBound(context.Background(), iface, netip.MustParseAddrPort(addr))
		got := "open"
		if err != nil {
			got = "fail"
		}
		t.Logf("%s: %v", addr, err)
		if got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
}

// A route as wide as the internet counts as internet and opens no local
// network; other routes belong to the peer that has them.
func TestClientRoutes(t *testing.T) {
	iface := &model.Interface{Name: "wg0", Subnet: "10.20.30.0/24", Routes: "192.168.10.0/24", Peers: []model.Peer{
		{ID: "a", AllowedIPs: "10.20.30.2/32", Enabled: true, RouteMode: "custom", Routes: "0.0.0.0/0"},
		{ID: "b", AllowedIPs: "10.20.30.3/32", Enabled: true, RouteMode: "split", Routes: "192.168.50.7/24"},
		{ID: "c", AllowedIPs: "10.20.30.4/32", Enabled: true, RouteMode: "full", Routes: "172.16.0.0/16"},
		{ID: "d", AllowedIPs: "10.20.30.5/32", Enabled: false, RouteMode: "custom", Routes: "172.17.0.0/16"},
	}}
	route := func(a netip.Addr) (string, error) { return "eth1", nil }
	got, internet := clientRoutes(iface, time.Now(), false, route)
	if !internet {
		t.Error("custom 0.0.0.0/0 is the internet")
	}
	want := []string{"10.20.30.3/32>192.168.10.0/24@eth1", "10.20.30.3/32>192.168.50.0/24@eth1",
		"10.20.30.4/32>192.168.10.0/24@eth1", "10.20.30.4/32>172.16.0.0/16@eth1"}
	var have []string
	for _, r := range got {
		have = append(have, r.Src.String()+">"+r.Dst.String()+"@"+r.Out)
	}
	if strings.Join(have, " ") != strings.Join(want, " ") {
		t.Errorf("routes %v, want %v", have, want)
	}
}

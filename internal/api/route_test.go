package api

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// A service the kernel would reach through another interface than
// WireGuard is not connected to (finding I1 of the 2026-12-25 audit).
func TestProbeOnlyThroughTunnel(t *testing.T) {
	p := newProber()
	dialed := map[netip.AddrPort]bool{}
	var mu sync.Mutex // check dials in parallel
	p.dial = func(_ context.Context, a netip.AddrPort) error {
		mu.Lock()
		defer mu.Unlock()
		dialed[a] = true
		return nil
	}
	p.route = func(dst netip.Addr) (string, error) {
		switch dst.String() {
		case "10.10.0.5":
			return "wg0", nil
		case "10.10.0.1":
			return "lo", nil
		}
		return "eth0", nil
	}
	inVPN := netip.MustParseAddrPort("10.10.0.5:9100")
	self := netip.MustParseAddrPort("10.10.0.1:443")
	outside := netip.MustParseAddrPort("192.168.50.62:9100")
	res := p.check(context.Background(), "wg0", []netip.AddrPort{inVPN, self, outside}, time.Minute)
	if res[inVPN].state != svcOpen || res[self].state != svcOpen {
		t.Errorf("through the tunnel: %+v", res)
	}
	if res[outside].state != svcNotRouted || dialed[outside] {
		t.Errorf("outside the tunnel: %+v, dialed %v", res[outside], dialed[outside])
	}
}

// WGM_ROUTE_LIVE="10.10.0.5=wg0 203.0.113.9=ens3" checks routeInterface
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

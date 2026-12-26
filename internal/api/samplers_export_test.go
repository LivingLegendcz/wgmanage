package api

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// ResetLogSamplers gives a test fresh log budgets, independent of the
// requests earlier tests made in the same window.
func ResetLogSamplers() {
	requestLogs = &logSampler{window: requestLogWindow, burst: requestLogBurst, now: time.Now}
	securityLogs = newSourceSampler(requestLogWindow, securityLogPerSource, securityLogBurst)
}

// ProbeThroughLoopback makes new handlers treat the loopback interface as
// the tunnel, so that services can listen on 127.0.0.x in a test, where no
// WireGuard interface exists. It returns a function that undoes it.
func ProbeThroughLoopback() func() {
	old := proberFor
	proberFor = func() *prober {
		p := newProber()
		p.route = func(dst netip.Addr) (string, error) {
			out, err := routeInterface(dst)
			if out == "lo" {
				out = "wg0"
			}
			return out, err
		}
		p.dial = func(ctx context.Context, _ string, a netip.AddrPort) error {
			c, err := (&net.Dialer{Timeout: probeTimeout}).DialContext(ctx, "tcp", a.String())
			if err != nil {
				return err
			}
			return c.Close()
		}
		return p
	}
	return func() { proberFor = old }
}

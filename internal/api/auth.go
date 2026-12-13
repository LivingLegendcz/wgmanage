package api

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// BearerAuth checks the Authorization: Bearer <api-key> header using
// constant-time comparison to prevent timing attacks.
//
// An empty apiKey never authenticates anyone: comparing an empty token with an
// empty key would otherwise succeed and open the admin API without a password.
func BearerAuth(apiKey string) func(http.Handler) http.Handler {
	apiKeyBytes := []byte(apiKey)
	if apiKey == "" {
		slog.Error("auth.api_key is empty — admin API is disabled")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hdr := r.Header.Get("Authorization")
			token, ok := strings.CutPrefix(hdr, "Bearer ")
			if !ok || len(apiKeyBytes) == 0 || token == "" ||
				subtle.ConstantTimeCompare([]byte(token), apiKeyBytes) != 1 {
				// Structured line for fail2ban & co.
				securityLogs.log(clientIP(r), slog.LevelWarn, "auth failed", "ip", clientIP(r), "path", logPath(r.URL.Path), "has_token", token != "")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// clientIP returns the client's IP: the TCP peer, or behind a trusted
// reverse proxy the address that proxy reported (see clientIPMiddleware).
// Forwarding headers from anyone else are attacker controlled and ignored.
func clientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return ip
	}
	return peerIP(r)
}

func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type clientIPKey struct{}

// ParseTrustedProxies parses server.trusted_proxies (CIDRs or single
// addresses).
func ParseTrustedProxies(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, v := range list {
		v = strings.TrimSpace(v)
		p, err := netip.ParsePrefix(v)
		if err != nil {
			a, err2 := netip.ParseAddr(v)
			if err2 != nil {
				return nil, fmt.Errorf("invalid trusted proxy %q: %w", v, err)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		// An IPv4-mapped prefix (::ffff:127.0.0.0/104) would never match,
		// because client addresses are unmapped: store it as IPv4.
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// BroadProxy reports whether a trusted proxy prefix is suspiciously broad
// or public: every address in it may set the client IP of its requests.
func BroadProxy(p netip.Prefix) bool {
	a := p.Addr()
	if a.Is4() && p.Bits() < 16 || a.Is6() && p.Bits() < 48 {
		return true
	}
	return !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast())
}

func trusted(a netip.Addr, proxies []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	for _, p := range proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientIPMiddleware resolves the client IP once per request. A request
// from a trusted proxy takes the rightmost address of X-Forwarded-For that
// is not itself a trusted proxy: each proxy appends the address it received
// the request from, so everything left of that is what the client sent and
// cannot be trusted. Without trusted proxies, or for any other peer, the TCP
// peer is the client. A malformed entry where a proxy should have written
// an address falls back to the TCP peer.
func clientIPMiddleware(proxies []netip.Prefix) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := peerIP(r)
			if a, err := netip.ParseAddr(ip); err == nil && len(proxies) > 0 && trusted(a, proxies) {
				ip = forwardedClient(r.Header.Values("X-Forwarded-For"), proxies, ip)
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPKey{}, ip)))
		})
	}
}

func forwardedClient(headers []string, proxies []netip.Prefix, peer string) string {
	var hops []string
	for _, h := range headers {
		hops = append(hops, strings.Split(h, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer
		}
		a = a.Unmap().WithZone("")
		if !trusted(a, proxies) {
			return a.String()
		}
		peer = a.String()
	}
	// Every hop is a trusted proxy: the request came from one of them.
	return peer
}

// IPAllowlist restricts access to the given CIDRs.
// If cidrs is empty, all IPs are allowed.
func IPAllowlist(cidrs []string) func(http.Handler) http.Handler {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			slog.Error("ignoring invalid allowed_admin_cidrs entry", "cidr", c, "err", err)
			continue
		}
		nets = append(nets, n)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(cidrs) == 0 {
				next.ServeHTTP(w, r)
				return
			}
			ip := net.ParseIP(clientIP(r))
			for _, n := range nets {
				if ip != nil && n.Contains(ip) {
					next.ServeHTTP(w, r)
					return
				}
			}
			securityLogs.log(clientIP(r), slog.LevelWarn, "admin access denied by allowed_admin_cidrs", "ip", clientIP(r), "path", logPath(r.URL.Path))
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
}

// rateKey groups clients for rate limiting: the full IPv4 address, but the
// /64 prefix for IPv6 (a single host usually controls a whole /64).
func rateKey(ip string) string { return rateKeyBits(ip, 64) }

// rateKeyBits is rateKey with the IPv6 prefix length bits (IPv4 addresses
// are always used whole).
func rateKeyBits(ip string, bits int) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(bits)
		return p.String()
	}
	return a.String()
}

// slidingWindow is a sliding-window-counter limiter: the previous minute's
// count is weighted by how much of it still overlaps the window, so a burst
// at a window boundary cannot reach 2× the limit.
//
// The table of clients is bounded (maxEntries), so a holder of a huge IPv6
// range cannot grow it without limit: idle entries are dropped at most once
// per half window, and when the table is still full a new client is refused
// until entries age out. Clients already in the table keep their budget.
type slidingWindow struct {
	mu         sync.Mutex
	max        int
	window     time.Duration
	entries    map[string]*swEntry
	maxEntries int
	lastSweep  time.Time
}

type swEntry struct {
	start     time.Time
	prev, cur int
}

// rateLimitMaxEntries bounds each limiter's table (about 100 bytes each).
const rateLimitMaxEntries = 100000

func newSlidingWindow(max int, window time.Duration) *slidingWindow {
	return &slidingWindow{max: max, window: window, entries: map[string]*swEntry{}, maxEntries: rateLimitMaxEntries}
}

func (l *slidingWindow) sweepLocked(now time.Time) {
	l.lastSweep = now
	for k, e := range l.entries {
		if now.Sub(e.start) > 2*l.window {
			delete(l.entries, k)
		}
	}
}

// allow records a request for key and reports whether it is within the limit.
func (l *slidingWindow) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) >= l.window/2 {
		l.sweepLocked(now)
	}
	start := now.Truncate(l.window)
	e, ok := l.entries[key]
	switch {
	case !ok:
		if len(l.entries) >= l.maxEntries {
			return false
		}
		e = &swEntry{start: start}
		l.entries[key] = e
	case start.Sub(e.start) == l.window:
		e.prev, e.cur, e.start = e.cur, 0, start
	case start.After(e.start):
		e.prev, e.cur, e.start = 0, 0, start
	}
	weight := 1 - float64(now.Sub(start))/float64(l.window)
	if float64(e.prev)*weight+float64(e.cur) >= float64(l.max) {
		return false
	}
	e.cur++
	return true
}

// RateLimit limits requests per client (IPv4 address or IPv6 /64) to
// maxPerMin using a sliding window.
func RateLimit(maxPerMin int) func(http.Handler) http.Handler {
	l := newSlidingWindow(maxPerMin, time.Minute)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !l.allow(rateKey(clientIP(r)), time.Now()) {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// PrefixRateLimit limits requests per minute per IPv6 prefix of the given
// length, e.g. /48: one holder of a larger IPv6 range cannot use many /64s
// to get around RateLimit. IPv4 clients are limited per address.
func PrefixRateLimit(maxPerMin, bits int) func(http.Handler) http.Handler {
	l := newSlidingWindow(maxPerMin, time.Minute)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !l.allow(rateKeyBits(clientIP(r), bits), time.Now()) {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// GlobalRateLimit limits the total number of requests per minute (all
// clients together), e.g. for the unauthenticated claim pages.
func GlobalRateLimit(maxPerMin int) func(http.Handler) http.Handler {
	l := newSlidingWindow(maxPerMin, time.Minute)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !l.allow("*", time.Now()) {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// MaxBody limits request bodies to n bytes.
func MaxBody(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, n)
			}
			next.ServeHTTP(w, r)
		})
	}
}

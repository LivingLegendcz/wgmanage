package api

import (
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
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
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// clientIP returns the IP of the TCP peer. Forwarding headers such as
// X-Forwarded-For are deliberately ignored: wgmanage is not deployed behind a
// trusted reverse proxy, so those headers are attacker controlled.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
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
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
}

// RateLimit is a per-IP fixed-window rate limiter (1 minute windows).
// A background goroutine purges stale entries to prevent unbounded memory growth.
func RateLimit(maxPerMin int) func(http.Handler) http.Handler {
	type entry struct {
		count  int
		window time.Time
	}
	var mu sync.Mutex
	limits := make(map[string]*entry)

	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for range t.C {
			cutoff := time.Now().Truncate(time.Minute).Add(-2 * time.Minute)
			mu.Lock()
			for ip, e := range limits {
				if e.window.Before(cutoff) {
					delete(limits, ip)
				}
			}
			mu.Unlock()
		}
	}()

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := clientIP(r)
			now := time.Now().Truncate(time.Minute)

			mu.Lock()
			e, ok := limits[host]
			if !ok || e.window != now {
				limits[host] = &entry{count: 1, window: now}
				mu.Unlock()
				next.ServeHTTP(w, r)
				return
			}
			e.count++
			over := e.count > maxPerMin
			mu.Unlock()

			if over {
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

package api

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BearerAuth checks the Authorization: Bearer <api-key> header using
// constant-time comparison to prevent timing attacks.
func BearerAuth(apiKey string) func(http.Handler) http.Handler {
	apiKeyBytes := []byte(apiKey)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hdr := r.Header.Get("Authorization")
			token := strings.TrimPrefix(hdr, "Bearer ")
			if !strings.HasPrefix(hdr, "Bearer ") ||
				subtle.ConstantTimeCompare([]byte(token), apiKeyBytes) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// IPAllowlist restricts access to the given CIDRs.
// If cidrs is empty, all IPs are allowed.
func IPAllowlist(cidrs []string) func(http.Handler) http.Handler {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err == nil {
			nets = append(nets, n)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(nets) == 0 {
				next.ServeHTTP(w, r)
				return
			}
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			ip := net.ParseIP(host)
			for _, n := range nets {
				if n.Contains(ip) {
					next.ServeHTTP(w, r)
					return
				}
			}
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
}

// RateLimit is a per-IP rate limiter (sliding 1-minute window).
// A background goroutine purges stale entries to prevent unbounded memory growth.
func RateLimit(maxPerMin int) func(http.Handler) http.Handler {
	type entry struct {
		count  int
		window time.Time
	}
	var mu sync.Mutex
	limits := make(map[string]*entry)

	// Purge entries older than 2 minutes every 5 minutes.
	go func() {
		for range time.Tick(5 * time.Minute) {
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
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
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

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientIPTrustedProxies(t *testing.T) {
	proxies, err := ParseTrustedProxies([]string{"127.0.0.1", "10.0.0.0/8", "::1"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, peer string
		xff        []string
		proxies    bool
		want       string
	}{
		{"no proxies: header ignored", "203.0.113.5:1", []string{"198.51.100.1"}, false, "203.0.113.5"},
		{"untrusted peer: header ignored", "203.0.113.5:1", []string{"198.51.100.1"}, true, "203.0.113.5"},
		{"trusted proxy", "127.0.0.1:1", []string{"198.51.100.1"}, true, "198.51.100.1"},
		{"client-supplied entries left of the proxy's are ignored", "127.0.0.1:1", []string{"1.2.3.4, 198.51.100.1"}, true, "198.51.100.1"},
		{"chain of trusted proxies", "127.0.0.1:1", []string{"198.51.100.1, 10.1.2.3"}, true, "198.51.100.1"},
		{"several header lines", "[::1]:1", []string{"6.6.6.6", "2001:db8::7"}, true, "2001:db8::7"},
		{"malformed proxy entry falls back to the peer", "127.0.0.1:1", []string{"1.2.3.4, garbage"}, true, "127.0.0.1"},
		{"no header from the proxy", "127.0.0.1:1", nil, true, "127.0.0.1"},
		{"all hops trusted", "127.0.0.1:1", []string{"10.9.9.9"}, true, "10.9.9.9"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var p = proxies
			if !c.proxies {
				p = nil
			}
			var got string
			h := clientIPMiddleware(p)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = clientIP(r) }))
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = c.peer
			for _, v := range c.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
			if got != c.want {
				t.Fatalf("client IP %q, want %q", got, c.want)
			}
		})
	}
	mapped, err := ParseTrustedProxies([]string{"::ffff:127.0.0.0/104"})
	if err != nil || mapped[0].String() != "127.0.0.0/8" {
		t.Fatalf("mapped prefix: %v %v", mapped, err)
	}
	for v, want := range map[string]bool{"127.0.0.1": false, "10.0.0.0/8": true, "10.1.0.0/16": false, "203.0.113.0/24": true, "0.0.0.0/0": true, "fd00::/64": false, "::/0": true} {
		p, _ := ParseTrustedProxies([]string{v})
		if got := BroadProxy(p[0]); got != want {
			t.Errorf("BroadProxy(%s) = %v, want %v", v, got, want)
		}
	}
	if _, err := ParseTrustedProxies([]string{"nope"}); err == nil {
		t.Fatal("invalid proxy accepted")
	}
}

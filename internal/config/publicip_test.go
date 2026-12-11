package config

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func ipServer(t *testing.T, body string) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
	t.Cleanup(s.Close)
	return s.URL
}

// Finding 15: one lying service must not decide the public IP.
func TestDetectPublicIPNeedsQuorum(t *testing.T) {
	c := &http.Client{Timeout: time.Second}
	good, evil := "203.0.113.7", "198.51.100.66"
	if got := detectPublicIP(c, []string{ipServer(t, evil), ipServer(t, good), ipServer(t, good)}, 2, time.Second); got != good {
		t.Errorf("got %q, want %q", got, good)
	}
	if got := detectPublicIP(c, []string{ipServer(t, evil), ipServer(t, good), "http://127.0.0.1:1"}, 2, time.Second); got != "" {
		t.Errorf("disagreeing services: got %q, want empty", got)
	}
	if got := detectPublicIP(c, []string{ipServer(t, "10.0.0.1"), ipServer(t, "10.0.0.1")}, 2, time.Second); got != "" {
		t.Errorf("private address accepted: %q", got)
	}
	if got := detectPublicIP(c, []string{ipServer(t, "2001:db8::1"), ipServer(t, "2001:db8::1")}, 2, time.Second); got != "2001:db8::1" {
		t.Errorf("IPv6: got %q", got)
	}
}

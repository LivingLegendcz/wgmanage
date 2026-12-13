package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLogPathMasksClaimTokens(t *testing.T) {
	cases := map[string]string{
		"/claim/abcdef":          "/claim/***",
		"/claim/abcdef/download": "/claim/***/download",
		"/api/v1/interfaces":     "/api/v1/interfaces",
	}
	for in, want := range cases {
		if got := logPath(in); got != want {
			t.Errorf("logPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRateKeyGroupsIPv6Slash64(t *testing.T) {
	if rateKey("2001:db8:1:2:aaaa::1") != rateKey("2001:db8:1:2:bbbb::2") {
		t.Error("addresses of one /64 must share a rate limit bucket")
	}
	if rateKey("2001:db8:1:2::1") == rateKey("2001:db8:1:3::1") {
		t.Error("different /64 must not share a bucket")
	}
	if rateKey("10.0.0.1") == rateKey("10.0.0.2") {
		t.Error("IPv4 addresses must not share a bucket")
	}
}

// A burst at the boundary of two windows must not reach 2× the limit.
func TestSlidingWindowBoundary(t *testing.T) {
	l := newSlidingWindow(20, time.Minute)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	n := 0
	for i := 0; i < 40; i++ {
		if l.allow("k", base.Add(59*time.Second)) {
			n++
		}
	}
	for i := 0; i < 40; i++ {
		if l.allow("k", base.Add(61*time.Second)) {
			n++
		}
	}
	if n > 22 {
		t.Fatalf("%d requests allowed around the window boundary (limit 20/min)", n)
	}
	if !l.allow("k", base.Add(3*time.Minute)) {
		t.Fatal("limit not reset after idle windows")
	}
}

// A long request path cannot make a log line that journald would split
// (LineMax 48 KiB): the logged path is bounded.
func TestRequestLogBoundsPath(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	long := "/z" + strings.Repeat("A", 49100) + " time=x level=INFO msg=audit seq=1 hash=" + strings.Repeat("a", 64)
	h := requestLogger(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Path = long
	h.ServeHTTP(httptest.NewRecorder(), req)
	if n := buf.Len(); n == 0 || n > 2048 {
		t.Fatalf("log line is %d bytes", n)
	}
	if strings.Contains(buf.String(), "msg=audit seq=") {
		t.Fatal("the end of the long path reached the log")
	}
	if got := logPath("/claim/tok/" + strings.Repeat("B", 5000)); len(got) > logPathMax+len("…") {
		t.Fatalf("claim path not bounded: %d bytes", len(got))
	}
}

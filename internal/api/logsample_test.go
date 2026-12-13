package api

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// A flood of request log lines is cut to the burst per window and reported
// in one summary line.
func TestLogSamplerBoundsLines(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	now := time.Unix(1000, 0)
	s := &logSampler{window: 10 * time.Second, burst: 5, now: func() time.Time { return now }}
	for i := 0; i < 10000; i++ {
		s.log(slog.LevelInfo, "http", "path", "/assets/x")
	}
	if n := strings.Count(buf.String(), "msg=http"); n != 5 {
		t.Fatalf("%d lines in the first window, want 5", n)
	}
	now = now.Add(10 * time.Second)
	s.log(slog.LevelInfo, "http", "path", "/")
	if !strings.Contains(buf.String(), "count=9995") {
		t.Fatalf("no summary of suppressed lines:\n%s", buf.String())
	}
}

// One source flooding security lines cannot hide another source's lines, the
// global cap still bounds the window, and the summary names the top sources.
func TestSourceSamplerPerSourceBudget(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	now := time.Unix(1000, 0)
	s := newSourceSampler(10*time.Second, 3, 20)
	s.now = func() time.Time { return now }
	for i := 0; i < 10000; i++ {
		s.log("203.0.113.7", slog.LevelWarn, "auth failed", "ip", "203.0.113.7")
	}
	// Addresses of one IPv6 /64 share a budget.
	for i := 0; i < 100; i++ {
		ip := fmt.Sprintf("2001:db8::%x", i+1)
		s.log(ip, slog.LevelWarn, "auth failed", "ip", ip)
	}
	s.log("198.51.100.9", slog.LevelWarn, "auth failed", "ip", "198.51.100.9")
	out := buf.String()
	if n := strings.Count(out, "ip=203.0.113.7"); n != 3 {
		t.Fatalf("%d lines of the flooding source, want 3", n)
	}
	if n := strings.Count(out, "ip=2001:db8::"); n != 3 {
		t.Fatalf("%d lines of the IPv6 /64, want 3", n)
	}
	if !strings.Contains(out, "ip=198.51.100.9") {
		t.Fatalf("line of another source was suppressed:\n%s", out)
	}

	// Many distinct sources: the global cap holds.
	buf.Reset()
	now = now.Add(10 * time.Second)
	for i := 0; i < 1000; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)
		s.log(ip, slog.LevelWarn, "auth failed", "ip", ip)
	}
	if n := strings.Count(buf.String(), "msg=\"auth failed\""); n != 20 {
		t.Fatalf("%d lines in a window, want the cap of 20", n)
	}
	sum := buf.String()[:strings.Index(buf.String(), "\n")]
	for _, want := range []string{"count=10094", "203.0.113.7=9997", "2001:db8::/64=97"} {
		if !strings.Contains(sum, want) {
			t.Fatalf("summary %q lacks %q", sum, want)
		}
	}
}

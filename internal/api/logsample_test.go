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

func testSampler(t *testing.T, perSource, burst int) (*sourceSampler, *bytes.Buffer, *time.Time) {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	now := time.Unix(1000, 0)
	s := newSourceSampler(10*time.Second, perSource, burst)
	s.now = func() time.Time { return now }
	s.after = func(time.Duration, func()) {}
	return s, &buf, &now
}

// One source flooding security lines cannot hide another source's lines,
// addresses of one IPv6 /64 share a budget, and the summary has one line per
// source with its IP, written when the window ends without further lines.
func TestSourceSamplerPerSourceBudget(t *testing.T) {
	s, buf, now := testSampler(t, 3, 20)
	for i := 0; i < 10000; i++ {
		s.log("203.0.113.7", slog.LevelWarn, "auth failed", "ip", "203.0.113.7")
	}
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

	buf.Reset()
	*now = now.Add(10 * time.Second)
	s.flush()
	want := []string{
		`msg="security log lines suppressed" ip=203.0.113.7 source=203.0.113.7 count=9997 window=10s`,
		`msg="security log lines suppressed" ip=2001:db8::64 source=2001:db8::/64 count=97 window=10s`,
	}
	for _, w := range want {
		if !strings.Contains(buf.String(), w) {
			t.Fatalf("summary lacks %q:\n%s", w, buf.String())
		}
	}
}

// Many sources exhaust the global budget for repeated lines, but not the
// first line of a new source (finding I8): a victim's failed login is
// written even after 100 /64s of one /56 sent 10 lines each.
func TestSourceSamplerFirstLineAlwaysWritten(t *testing.T) {
	s, buf, now := testSampler(t, securityLogPerSource, securityLogBurst)
	s.fanout = 1 << 20 // no collapsing: the global budget is what is tested
	for i := 0; i < 2000; i++ {
		ip := fmt.Sprintf("2001:db8:%x:%x::1", i/256, i%256)
		for j := 0; j < 10; j++ {
			s.log(ip, slog.LevelWarn, "auth failed", "ip", ip)
		}
	}
	if n := strings.Count(buf.String(), `msg="auth failed"`); n != 2000+securityLogBurst {
		t.Fatalf("%d lines, want one per source plus the burst (%d)", n, 2000+securityLogBurst)
	}
	s.log("198.51.100.7", slog.LevelWarn, "auth failed", "ip", "198.51.100.7")
	s.log("198.51.100.7", slog.LevelWarn, "auth failed", "ip", "198.51.100.7")
	if n := strings.Count(buf.String(), "ip=198.51.100.7"); n != 1 {
		t.Fatalf("victim has %d lines, want its first one", n)
	}
	buf.Reset()
	*now = now.Add(10 * time.Second)
	s.flush()
	if !strings.Contains(buf.String(), `msg="security log lines suppressed" ip=198.51.100.7 source=198.51.100.7 count=1`) {
		t.Fatalf("no summary for the victim:\n%s", buf.String())
	}
}

// A holder of a large range cannot fill the table of sources: addresses
// beyond the fan-out are counted as their parent prefix.
func TestSourceSamplerCollapsesLargeRanges(t *testing.T) {
	s, buf, _ := testSampler(t, securityLogPerSource, securityLogBurst)
	for i := 0; i < 1<<16; i++ { // every /48 of a /32, 4 /64s each
		for j := 0; j < 4; j++ {
			ip := fmt.Sprintf("2001:db8:%x:%x::1", i, j)
			s.log(ip, slog.LevelWarn, "auth failed", "ip", ip)
		}
	}
	for i := 0; i < 1<<12; i++ { // 4096 addresses of one IPv4 /16
		ip := fmt.Sprintf("10.1.%d.%d", i/16, i%16+1)
		s.log(ip, slog.LevelWarn, "auth failed", "ip", ip)
	}
	if n := len(s.perKey); n > 2*300 {
		t.Fatalf("%d tracked sources from one IPv6 /32 and one IPv4 /16", n)
	}
	buf.Reset()
	s.log("198.51.100.7", slog.LevelWarn, "auth failed", "ip", "198.51.100.7")
	if !strings.Contains(buf.String(), "ip=198.51.100.7") {
		t.Fatal("first line of a new source was suppressed")
	}
}

// The limiter's table of clients is bounded; clients already in it keep
// their budget when it is full.
func TestSlidingWindowBoundedTable(t *testing.T) {
	l := newSlidingWindow(5, time.Minute)
	l.maxEntries = 100
	now := time.Unix(1000, 0)
	if !l.allow("known", now) {
		t.Fatal("first request refused")
	}
	for i := 0; i < 100000; i++ {
		l.allow(fmt.Sprintf("2001:db8:%x::/64", i), now)
	}
	if n := len(l.entries); n > 100 {
		t.Fatalf("%d entries, cap is 100", n)
	}
	if !l.allow("known", now) {
		t.Fatal("known client refused while the table is full")
	}
	// Entries age out and new clients get in again.
	now = now.Add(3 * time.Minute)
	if !l.allow("new", now) {
		t.Fatal("new client refused after the table aged out")
	}
}

// The helper tables of the sampler are bounded too, and a full table still
// lets lines through within the global budget.
func TestSourceSamplerBoundedTables(t *testing.T) {
	s, buf, _ := testSampler(t, securityLogPerSource, securityLogBurst)
	s.maxKeys = 1000
	for i := 0; i < 200000; i++ { // one address in each of many IPv6 /32s
		ip := fmt.Sprintf("2001:%x:%x::1", i/256, i%256*256)
		s.log(ip, slog.LevelWarn, "auth failed", "ip", ip)
	}
	if len(s.perKey) > 1000 || len(s.opened) > 1000 || len(s.children) > 2000 {
		t.Fatalf("tables: %d sources, %d opened, %d parents", len(s.perKey), len(s.opened), len(s.children))
	}
	buf.Reset()
	s.n = 0 // a window whose budget is not used up
	s.log("198.51.100.7", slog.LevelWarn, "auth failed", "ip", "198.51.100.7")
	if !strings.Contains(buf.String(), "ip=198.51.100.7") {
		t.Fatal("line refused while the global budget has room")
	}
}

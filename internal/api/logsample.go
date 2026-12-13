package api

import (
	"context"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Per-request log lines (the HTTP access log) are caused by clients, also unauthenticated ones. A
// flood of them would trip journald's per-unit rate limit, and journald then
// drops every message of the service for the rest of its interval — the
// "audit" lines with seq and hash included. So these lines are sampled: at
// most requestLogBurst per requestLogWindow are written, the rest is counted
// and reported in one summary line.
const (
	requestLogWindow = 10 * time.Second
	requestLogBurst  = 50
)

type logSampler struct {
	mu         sync.Mutex
	window     time.Duration
	burst      int
	start      time.Time
	n          int
	suppressed int
	now        func() time.Time
}

var requestLogs = &logSampler{window: requestLogWindow, burst: requestLogBurst, now: time.Now}

// log writes the line if the current window has room, and otherwise only
// counts it. The first line of a new window is preceded by a summary of the
// lines suppressed in the previous one.
func (s *logSampler) log(level slog.Level, msg string, args ...any) {
	s.mu.Lock()
	now := s.now()
	var dropped int
	if now.Sub(s.start) >= s.window {
		dropped, s.suppressed = s.suppressed, 0
		s.start, s.n = now, 0
	}
	ok := s.n < s.burst
	if ok {
		s.n++
	} else {
		s.suppressed++
	}
	s.mu.Unlock()
	if dropped > 0 {
		slog.Warn("request log lines suppressed (too many requests)", "count", dropped, "window", s.window.String())
	}
	if ok {
		slog.Log(context.Background(), level, msg, args...)
	}
}

// Security lines (failed logins, allowlist denials, unrecorded audit events)
// carry the client IP for fail2ban, so they must not share the access log's
// budget: cheap requests from one client would otherwise hide another
// client's failed logins. The sampler guarantees, per window:
//
//   - the first line of every source is written, whatever the global budget
//     says, so fail2ban sees every source at least once;
//   - a source writes at most securityLogPerSource lines, and all sources
//     together at most securityLogBurst beyond their first lines;
//   - every source with suppressed lines gets its own summary line with its
//     IP, written by a timer when the window ends, in a format the fail2ban
//     filter matches (msg="security log lines suppressed" ip=<addr>).
//
// A source is an IPv4 address or an IPv6 /64. So that a holder of a large
// address range cannot fill the table of sources (and so hide the first line
// of a new source), a parent prefix holds at most securityLogFanout sources
// of the level below; further addresses are counted as the parent: IPv6
// /64 → /48 → /32, IPv4 /32 → /24 → /16. One IPv6 /32 or IPv4 /16 thus
// yields at most about 270 sources, and the table holds securityLogMaxKeys.
const (
	securityLogPerSource = 10
	securityLogBurst     = 1000
	securityLogFanout    = 16
	securityLogMaxKeys   = 10000
)

var (
	securityLevels4 = []int{32, 24, 16}
	securityLevels6 = []int{64, 48, 32}
)

type sourceSampler struct {
	mu        sync.Mutex
	window    time.Duration
	perSource int
	burst     int
	fanout    int
	maxKeys   int
	start     time.Time
	n         int // lines beyond each source's first one
	perKey    map[string]*sourceCount
	children  map[string]int  // opened finer prefixes per prefix
	opened    map[string]bool // prefixes that are, or contain, sources
	untracked int             // suppressed lines of sources beyond maxKeys
	timer     bool
	now       func() time.Time
	// after schedules the end-of-window flush (time.AfterFunc; tests
	// replace it and call flush themselves).
	after func(time.Duration, func())
}

type sourceCount struct {
	logged, suppressed int
	ip                 string // last address seen, for the summary line
}

var securityLogs = newSourceSampler(requestLogWindow, securityLogPerSource, securityLogBurst)

func newSourceSampler(window time.Duration, perSource, burst int) *sourceSampler {
	return &sourceSampler{
		window: window, perSource: perSource, burst: burst,
		fanout: securityLogFanout, maxKeys: securityLogMaxKeys,
		now:   time.Now,
		after: func(d time.Duration, f func()) { time.AfterFunc(d, f) },
	}
}

// sourceKey returns the source an address counts as, walking down from the
// coarsest prefix and opening a finer one only while its parent has room.
// Callers hold s.mu.
func (s *sourceSampler) sourceKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "invalid"
	}
	a = a.Unmap().WithZone("")
	levels := securityLevels4
	if a.Is6() {
		levels = securityLevels6
	}
	cur := prefixKey(a, levels[len(levels)-1])
	for i := len(levels) - 2; i >= 0; i-- {
		child := prefixKey(a, levels[i])
		if !s.opened[child] {
			// The table of opened prefixes is bounded like the sources:
			// when it is full, addresses count as their coarsest prefix.
			if s.children[cur] >= s.fanout || len(s.opened) >= s.maxKeys {
				break
			}
			s.children[cur]++
			s.opened[child] = true
		}
		cur = child
	}
	return cur
}

func prefixKey(a netip.Addr, bits int) string {
	if bits == a.BitLen() {
		return a.String()
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// log writes the line unless the source or the whole window used its budget.
func (s *sourceSampler) log(ip string, level slog.Level, msg string, args ...any) {
	s.mu.Lock()
	now := s.now()
	var summary [][]any
	if s.perKey != nil && now.Sub(s.start) >= s.window {
		summary = s.resetLocked()
	}
	if s.perKey == nil {
		s.start = now
		s.perKey = map[string]*sourceCount{}
		s.children = map[string]int{}
		s.opened = map[string]bool{}
		if !s.timer {
			s.timer = true
			s.after(s.window, s.flush)
		}
	}
	key := s.sourceKey(ip)
	c := s.perKey[key]
	if c == nil && len(s.perKey) < s.maxKeys {
		c = &sourceCount{}
		s.perKey[key] = c
	}
	var ok bool
	switch {
	case c == nil && s.n < s.burst:
		// Table full: the line still gets a share of the global budget.
		ok = true
		s.n++
	case c == nil:
		s.untracked++
	case c.logged == 0:
		ok = true
	case c.logged < s.perSource && s.n < s.burst:
		ok = true
		s.n++
	default:
		c.suppressed++
		c.ip = ip
	}
	if ok && c != nil {
		c.logged++
	}
	s.mu.Unlock()
	emitSummary(summary)
	if ok {
		slog.Log(context.Background(), level, msg, args...)
	}
}

// flush ends the window when it is over and writes its summary, so that the
// summary does not wait for the next security line.
func (s *sourceSampler) flush() {
	s.mu.Lock()
	s.timer = false
	var summary [][]any
	if s.perKey != nil {
		if rest := s.window - s.now().Sub(s.start); rest > 0 {
			s.timer = true
			s.after(rest, s.flush)
		} else {
			summary = s.resetLocked()
		}
	}
	s.mu.Unlock()
	emitSummary(summary)
}

// resetLocked ends the window and returns the attributes of its summary
// lines, one per source with suppressed lines.
func (s *sourceSampler) resetLocked() [][]any {
	var out [][]any
	for k, c := range s.perKey {
		if c.suppressed > 0 {
			out = append(out, []any{"ip", c.ip, "source", k, "count", c.suppressed, "window", s.window.String()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][3].(string) < out[j][3].(string) })
	if s.untracked > 0 {
		out = append(out, []any{"count", s.untracked, "window", s.window.String(), "reason", "too many sources"})
	}
	s.perKey, s.children, s.opened, s.n, s.untracked = nil, nil, nil, 0, 0
	return out
}

func emitSummary(lines [][]any) {
	for _, attrs := range lines {
		slog.Warn("security log lines suppressed", attrs...)
	}
}

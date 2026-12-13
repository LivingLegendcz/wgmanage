package api

import (
	"context"
	"log/slog"
	"sort"
	"strconv"
	"strings"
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
// client's failed logins. They have a budget per source (IPv4 address or
// IPv6 /64, see rateKey), so one source cannot push out the lines of
// another, and a global cap that still bounds the journal volume under a
// distributed flood. Suppressed lines are summarized with the sources that
// sent the most of them.
const (
	securityLogPerSource = 10
	securityLogBurst     = 1000
	securityLogTopN      = 5
)

type sourceSampler struct {
	mu        sync.Mutex
	window    time.Duration
	perSource int
	burst     int
	maxKeys   int // bound on tracked sources per window
	start     time.Time
	n         int
	perKey    map[string]*sourceCount
	untracked int // suppressed lines of sources beyond maxKeys
	now       func() time.Time
}

type sourceCount struct {
	logged, suppressed int
}

var securityLogs = newSourceSampler(requestLogWindow, securityLogPerSource, securityLogBurst)

func newSourceSampler(window time.Duration, perSource, burst int) *sourceSampler {
	return &sourceSampler{window: window, perSource: perSource, burst: burst, maxKeys: 4 * burst, now: time.Now}
}

// log writes the line unless the source or the whole window used its budget.
func (s *sourceSampler) log(ip string, level slog.Level, msg string, args ...any) {
	key := rateKey(ip)
	s.mu.Lock()
	now := s.now()
	var summary []any
	if now.Sub(s.start) >= s.window {
		summary = s.summaryLocked()
		s.start, s.n, s.perKey, s.untracked = now, 0, nil, 0
	}
	if s.perKey == nil {
		s.perKey = map[string]*sourceCount{}
	}
	c := s.perKey[key]
	if c == nil && len(s.perKey) < s.maxKeys {
		c = &sourceCount{}
		s.perKey[key] = c
	}
	ok := c != nil && c.logged < s.perSource && s.n < s.burst
	switch {
	case ok:
		c.logged++
		s.n++
	case c != nil:
		c.suppressed++
	default:
		s.untracked++
	}
	s.mu.Unlock()
	if summary != nil {
		slog.Warn("security log lines suppressed (too many)", summary...)
	}
	if ok {
		slog.Log(context.Background(), level, msg, args...)
	}
}

// summaryLocked returns the attributes of the summary line for the ending
// window, or nil when nothing was suppressed.
func (s *sourceSampler) summaryLocked() []any {
	type kc struct {
		key string
		n   int
	}
	total := s.untracked
	var top []kc
	for k, c := range s.perKey {
		if c.suppressed == 0 {
			continue
		}
		total += c.suppressed
		top = append(top, kc{k, c.suppressed})
	}
	if total == 0 {
		return nil
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].n != top[j].n {
			return top[i].n > top[j].n
		}
		return top[i].key < top[j].key
	})
	if len(top) > securityLogTopN {
		top = top[:securityLogTopN]
	}
	parts := make([]string, len(top))
	for i, t := range top {
		parts[i] = t.key + "=" + strconv.Itoa(t.n)
	}
	return []any{"count", total, "sources", len(top), "top", strings.Join(parts, ","), "window", s.window.String()}
}

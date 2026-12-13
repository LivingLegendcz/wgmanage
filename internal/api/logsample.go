package api

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Per-request log lines (HTTP access log, failed logins, rejected or
// unrecorded requests) are caused by clients, also unauthenticated ones. A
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

package api

import (
	"bytes"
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

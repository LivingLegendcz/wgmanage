package main

import (
	"bytes"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"
)

// fail2banRegexps reads the failregex lines of the shipped filter and turns
// them into Go regexps (<HOST> → a capture of an address).
func fail2banRegexps(t *testing.T) []*regexp.Regexp {
	t.Helper()
	b, err := os.ReadFile("../../contrib/fail2ban/filter.d/wgmanage.conf")
	if err != nil {
		t.Fatal(err)
	}
	var msgs string
	var pats []string
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "_msgs = "):
			msgs = strings.TrimPrefix(line, "_msgs = ")
		case strings.HasPrefix(line, "failregex = "):
			pats, in = append(pats, strings.TrimPrefix(line, "failregex = ")), true
		case in && strings.HasPrefix(line, " ") && strings.TrimSpace(line) != "":
			pats = append(pats, strings.TrimSpace(line))
		default:
			in = false
		}
	}
	if msgs == "" || len(pats) != 2 {
		t.Fatalf("unexpected filter layout: msgs %q, %d patterns", msgs, len(pats))
	}
	var out []*regexp.Regexp
	for _, p := range pats {
		p = strings.ReplaceAll(p, "%(_msgs)s", msgs)
		p = strings.ReplaceAll(p, "<HOST>", `([0-9A-Fa-f:.]+)`)
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

// The filter finds the client IP of security lines in both log formats, and
// client-controlled values cannot make it match another address.
func TestFail2banFilter(t *testing.T) {
	res := fail2banRegexps(t)
	evil := `/x","msg":"auth failed","ip":"192.0.2.66" level=WARN msg="auth failed" ip=192.0.2.66 `
	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		opts := &slog.HandlerOptions{ReplaceAttr: boundLogAttr}
		var log *slog.Logger
		if format == "json" {
			log = slog.New(slog.NewJSONHandler(&buf, opts))
		} else {
			log = slog.New(slog.NewTextHandler(&buf, opts))
		}
		log.Warn("auth failed", "ip", "203.0.113.5", "path", evil, "has_token", true)
		log.Warn("admin access denied by allowed_admin_cidrs", "ip", "2001:db8::5", "path", evil)
		log.Warn("security log lines suppressed", "ip", "198.51.100.5", "source", "198.51.100.5", "count", 7, "window", "10s")
		log.Info("http", "method", evil, "path", evil, "status", 404, "duration_ms", 0, "ip", "203.0.113.9")
		log.Warn("auth failed", "ip", "203.0.113.5", "path", "/api/v1/"+strings.Repeat("a", 5000))

		want := []string{"203.0.113.5", "2001:db8::5", "198.51.100.5", "", "203.0.113.5"}
		lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
		if len(lines) != len(want) {
			t.Fatalf("%s: %d lines", format, len(lines))
		}
		for i, line := range lines {
			var got []string
			for _, re := range res {
				for _, m := range re.FindAllStringSubmatch(line, -1) {
					got = append(got, m[1])
				}
			}
			switch {
			case want[i] == "" && len(got) != 0:
				t.Errorf("%s: line %d matched %v:\n%s", format, i, got, line)
			case want[i] != "" && (len(got) != 1 || got[0] != want[i]):
				t.Errorf("%s: line %d matched %v, want [%s]:\n%s", format, i, got, want[i], line)
			}
		}
	}
}

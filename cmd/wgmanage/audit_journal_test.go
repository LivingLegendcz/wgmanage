package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"testing"
)

func TestParseAuditJournalLine(t *testing.T) {
	h := strings.Repeat("ab", 32)
	fake := strings.Repeat("cd", 32)
	for name, line := range map[string]string{
		"text": `time=2026-12-13T09:00:00.000Z level=INFO msg=audit action=peer.create outcome=ok actor=api-key ip=127.0.0.1 peer_name="x seq=1 hash=` + fake + `" seq=42 hash=` + h + ` details="{\"path\":\"/x hash=` + fake + ` y\"}"`,
		"json": `{"time":"2026-12-13T09:00:00Z","level":"INFO","msg":"audit","action":"peer.create","seq":42,"hash":"` + h + `"}`,
	} {
		seq, hash, err := parseAuditJournalLine(line)
		if err != nil || seq != 42 || hash != h {
			t.Errorf("%s: seq=%d hash=%s err=%v", name, seq, hash, err)
		}
	}
	for _, line := range []string{
		`time=x level=INFO msg="audit: rotated" last_seq=4`,
		`time=x level=INFO msg=audit seq=3`, // older version without hash
	} {
		if _, _, err := parseAuditJournalLine(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

// Lines as the service really writes them (slog text and JSON handlers).
func TestParseAuditJournalLineFromSlog(t *testing.T) {
	h := strings.Repeat("ef", 32)
	for _, json := range []bool{false, true} {
		var buf bytes.Buffer
		var hd slog.Handler = slog.NewTextHandler(&buf, nil)
		if json {
			hd = slog.NewJSONHandler(&buf, nil)
		}
		slog.New(hd).Info("audit", "action", "auth.failed", "peer_name", "a b seq=9", "seq", uint64(7), "hash", h,
			"details", `{"path":"/x hash=`+strings.Repeat("00", 32)+` y"}`)
		seq, hash, err := parseAuditJournalLine(strings.TrimSpace(buf.String()))
		if err != nil || seq != 7 || hash != h {
			t.Errorf("json=%v: seq=%d hash=%s err=%v (%s)", json, seq, hash, err, buf.String())
		}
	}
}

// The journal pattern is anchored at the start of the line: a request path
// that contains the same text (logged by the HTTP logger) does not match,
// and among matching lines the newest real audit entry is used.
func TestAuditJournalPatternAnchored(t *testing.T) {
	re := regexp.MustCompile(auditJournalPattern)
	h := strings.Repeat("ab", 32)
	fake := strings.Repeat("cd", 32)
	var real []string
	for _, json := range []bool{false, true} {
		var buf bytes.Buffer
		var hd slog.Handler = slog.NewTextHandler(&buf, nil)
		if json {
			hd = slog.NewJSONHandler(&buf, nil)
		}
		lg := slog.New(hd)
		lg.Info("http", "method", "GET", "path", "/x msg=audit seq=99 hash="+fake, "status", 404)
		lg.Info("http", "path", `/x","level":"INFO","msg":"audit","seq":99`)
		lg.Info("audit", "action", "peer.create", "seq", uint64(5), "hash", h)
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		for i, line := range lines {
			if got, want := re.MatchString(line), i == len(lines)-1; got != want {
				t.Errorf("json=%v: match(%q) = %v", json, line, got)
			}
		}
		real = append(real, lines[len(lines)-1])
	}
	// Newest first, with a non-entry line that still matched first.
	lines := []journalLine{{msg: `time=x level=INFO msg=audit seq=1`}}
	for _, r := range real {
		lines = append(lines, journalLine{msg: r})
	}
	seq, hash, _, err := newestAuditJournalEntry(lines, "wgmanage")
	if err != nil || seq != 5 || hash != h {
		t.Fatalf("seq=%d hash=%s err=%v", seq, hash, err)
	}
}

// A journal record that journald cut out of a longer line is never taken as
// an audit entry: journald marks the cut-off first part (_LINE_BREAK), and the
// unmarked continuation after it (newer, so listed before it with -r) starts
// with text the client chose. Records of another unit are dropped too.
func TestJournalMessagesDropSplitRecords(t *testing.T) {
	h := strings.Repeat("ab", 32)
	fake := strings.Repeat("cd", 32)
	rec := func(msg, extra string) string {
		b, _ := json.Marshal(msg)
		return `{"MESSAGE":` + string(b) + `,"_SYSTEMD_UNIT":"wgmanage.service","_STREAM_ID":"s1"` + extra + `}`
	}
	records := []string{ // newest first
		rec(`time=2026-12-13T10:00:01.000Z level=INFO msg=audit seq=999 hash=`+fake+` x" status=405`, ""),
		rec(`time=2026-12-13T10:00:01.000Z level=INFO msg=http method=`+strings.Repeat("A", 100)+` path="/`, `,"_LINE_BREAK":"line-max"`),
		`{"MESSAGE":"time=2026-12-13T10:00:00.500Z level=INFO msg=audit seq=998 hash=` + fake + `","_SYSTEMD_UNIT":"other.service"}`,
		`{"MESSAGE":[116,105,109,101],"_SYSTEMD_UNIT":"wgmanage.service"}`,
		rec(`time=2026-12-13T09:59:00.000Z level=INFO msg=audit action=peer.create seq=5 hash=`+h, ""),
		rec(`time=2026-12-13T09:58:00.000Z level=INFO msg=http method=GET path=/ status=200`, ""),
	}
	msgs := journalMessages(records, "wgmanage")
	seq, hash, _, err := newestAuditJournalEntry(msgs, "wgmanage")
	if err != nil || seq != 5 || hash != h {
		t.Fatalf("seq=%d hash=%s err=%v (messages %+v)", seq, hash, err, msgs)
	}
}

// Log values are bounded, so a long request method or path cannot make a
// line that journald splits.
func TestBoundLogAttr(t *testing.T) {
	var buf bytes.Buffer
	lg := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{ReplaceAttr: boundLogAttr}))
	lg.Info("http", "method", strings.Repeat("A", 60000), "path", strings.Repeat("/x msg=audit", 5000),
		"err", errors.New(strings.Repeat("e", 60000)))
	if n := buf.Len(); n > 8<<10 {
		t.Fatalf("log line is %d bytes", n)
	}
}

// journald's report that it dropped messages of the unit is recognized.
func TestFindDropReport(t *testing.T) {
	out := "Journal started\nSuppressed 12345 messages from wgmanage.service\nSuppressed 3 messages from other.service\n"
	if got := findDropReport(out, "wgmanage"); got != "Suppressed 12345 messages from wgmanage.service" {
		t.Fatalf("got %q", got)
	}
	if got := findDropReport(out, "nginx.service"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestAdminListenerPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		":443": true, "0.0.0.0:443": true, "[::]:443": true, "203.0.113.10:443": true,
		"10.10.0.1:443": false, "127.0.0.1:8443": false, "[fd00::1]:443": false, "100.100.1.2:443": false, "localhost:8443": false, "vpn.example:443": true,
	} {
		if got := adminListenerPublic(addr); got != want {
			t.Errorf("adminListenerPublic(%q) = %v, want %v", addr, got, want)
		}
	}
}

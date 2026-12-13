package main

import (
	"bytes"
	"log/slog"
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

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"

	"github.com/LivingLegendcz/wgmanage/internal/audit"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/spf13/cobra"
)

// cliActor identifies the operator of a CLI command in the audit log.
func cliActor() string {
	name := "unknown"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if su := os.Getenv("SUDO_USER"); su != "" && su != name {
		name = su + " (sudo " + name + ")"
	}
	return "cli:" + name
}

// audit records a CLI change. Failures are reported but never abort the
// command: the change itself has already happened.
func (d *deps) audit(action, iface, peerID, peerName string, details map[string]any) {
	if err := d.auditLog.Record(audit.Event{
		Actor:    cliActor(),
		Action:   action,
		Iface:    iface,
		PeerID:   peerID,
		PeerName: peerName,
		Details:  details,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "⚠ writing to the audit log failed: %v\n", err)
	}
}

func auditCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "audit", Short: "Audit log (who changed what and when)"}

	open := func() (*audit.Log, error) {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return nil, err
		}
		return audit.New(cfg.Server.DataDir, cfg.Server.MasterSecret)
	}

	verify := &cobra.Command{
		Use:   "verify",
		Short: "Verify the integrity of the hash chain",
		Long: `Verifies the hash chain of the audit log, including rotated files (audit.jsonl.1 …).

Removing the last entries does not break the chain. Every entry is also sent to
the journal (message "audit" with seq and hash), outside the data directory.
Compare with it:

  wgmanage audit verify --from-journal

or by hand (log.format = "json", the default):

  journalctl -u wgmanage -o cat -g '^\{"time":"[^"]*","level":"INFO","msg":"audit",' | tail -n 1

for log.format = "text":

  journalctl -u wgmanage -o cat -g '^time=\S+ level=INFO msg=audit ' | tail -n 1

  wgmanage audit verify --expect-seq <seq> --expect-hash <hash>`,
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			file, _ := cmd.Flags().GetString("file")
			expSeq, _ := cmd.Flags().GetUint64("expect-seq")
			expHash, _ := cmd.Flags().GetString("expect-hash")
			if unit, _ := cmd.Flags().GetString("from-journal"); unit != "" {
				if expSeq != 0 || expHash != "" {
					return fmt.Errorf("--from-journal nejde kombinovat s --expect-seq/--expect-hash")
				}
				if expSeq, expHash, err = lastAuditFromJournal(unit); err != nil {
					return err
				}
				fmt.Printf("  Journal (%s): last entry #%d hash %s\n", unit, expSeq, expHash)
			}
			if expHash != "" && expSeq == 0 {
				return fmt.Errorf("--expect-hash needs --expect-seq")
			}
			cfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			opts := audit.VerifyOptions{ExpectSeq: expSeq, ExpectHash: expHash}
			var res audit.VerifyResult
			if file != "" {
				// A single file, e.g. from a backup: older entries may have
				// been rotated into other files.
				opts.AllowAnchor = true
				res = audit.VerifyFiles([]string{file}, audit.DeriveKey(cfg.Server.MasterSecret), opts)
			} else {
				l, err := audit.New(cfg.Server.DataDir, cfg.Server.MasterSecret)
				if err != nil {
					return err
				}
				file = l.Path()
				res = l.VerifyWith(opts)
			}
			if !res.OK {
				where := file
				if res.File != "" {
					where = res.File
				}
				return fmt.Errorf("✗ audit log %s is broken at line %d (entry #%d): %s", where, res.BadLine, res.BadSeq, res.Error)
			}
			if res.Entries == 0 {
				fmt.Printf("✓ %s: no entries\n", file)
				return nil
			}
			fmt.Printf("✓ %s: %d entries (#%d–#%d), chain intact\n", file, res.Entries, res.FirstSeq, res.LastSeq)
			if res.FirstSeq > 1 {
				fmt.Printf("  Entries before #%d were rotated out.\n", res.FirstSeq)
			}
			fmt.Printf("  Last entry: #%d hash %s\n", res.LastSeq, res.LastHash)
			if expSeq == 0 {
				fmt.Println("  Only a comparison with the journal reveals a cut-off end: --expect-seq and --expect-hash (see --help).")
			}
			return nil
		},
	}
	verify.Flags().String("file", "", "File to verify instead of <data_dir>/audit.jsonl*, e.g. from a backup")
	verify.Flags().Uint64("expect-seq", 0, "Entry number the log must contain (the last seq from the journal)")
	verify.Flags().String("expect-hash", "", "Hash of the --expect-seq entry (from the journal)")
	verify.Flags().String("from-journal", "", "Take the seq and hash of the last entry from the journal of this systemd unit (e.g. wgmanage)")
	verify.Flags().Lookup("from-journal").NoOptDefVal = "wgmanage"

	tail := &cobra.Command{
		Use:   "tail",
		Short: "Show the latest entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			n, _ := cmd.Flags().GetInt("lines")
			asJSON, _ := cmd.Flags().GetBool("json")
			l, err := open()
			if err != nil {
				return err
			}
			entries, err := l.Tail(n)
			if err != nil {
				return err
			}
			for i := len(entries) - 1; i >= 0; i-- {
				e := entries[i]
				if asJSON {
					b, _ := json.Marshal(e)
					fmt.Println(string(b))
					continue
				}
				target := e.Iface
				if e.PeerName != "" || e.PeerID != "" {
					p := e.PeerName
					if p == "" {
						p = e.PeerID
					}
					target += "/" + p
				}
				fmt.Printf("#%-5d %s  %-28s %-7s %-22s %-24s %s\n", e.Seq, e.Time.Local().Format("2006-01-02 15:04:05"),
					e.Actor, e.Outcome, e.Action, target, string(e.Details))
			}
			return nil
		},
	}
	tail.Flags().IntP("lines", "n", 50, "Number of entries")
	tail.Flags().Bool("json", false, "Output as JSON lines")

	cmd.AddCommand(verify, tail)
	return cmd
}

// auditJournalPattern matches the journal lines of audit entries in both log
// formats, anchored at the start of the line: other lines may contain this
// text inside a value (e.g. a request path in the text format).
const auditJournalPattern = `^time=\S+ level=INFO msg=audit |^\{"time":"[^"]*","level":"INFO","msg":"audit",`

// auditJournalScan is how many of the newest journal records are read.
const auditJournalScan = 5000

// lastAuditFromJournal returns the seq and hash of the newest audit entry
// that the service unit wrote to the journal.
func lastAuditFromJournal(unit string) (uint64, string, error) {
	// JSON output carries the journal fields, so lines that journald split
	// can be recognized (see journalMessages). No -g filter: the record
	// before a match must be seen too.
	out, err := exec.Command("journalctl", "-u", unit, "-o", "json", "--no-pager", "-r",
		"-n", strconv.Itoa(auditJournalScan)).Output()
	if err != nil {
		return 0, "", fmt.Errorf("journalctl: %w", err)
	}
	seq, hash, usec, err := newestAuditJournalEntry(journalMessages(strings.Split(string(out), "\n"), unit), unit)
	if err != nil {
		return 0, "", err
	}
	// journald drops every message of a unit that exceeds its rate limit,
	// audit lines included, and reports it afterwards. Newer audit entries
	// may then be missing from the journal, so the end of the log cannot be
	// checked against it.
	dropped, err := journalDroppedSince(unit, usec)
	if err != nil {
		return 0, "", err
	}
	if dropped != "" {
		return 0, "", fmt.Errorf("after the last audit entry in the journal (#%d) journald dropped messages of the service (%s): newer audit entries may be missing from the journal, so the end of the log cannot be verified against it", seq, dropped)
	}
	return seq, hash, nil
}

// journalDroppedSince returns journald's report that it dropped messages of
// unit (rate limit) at or after usec (microseconds since the epoch), or "".
func journalDroppedSince(unit string, usec uint64) (string, error) {
	out, err := exec.Command("journalctl", "SYSLOG_IDENTIFIER=systemd-journald", "-o", "cat", "--no-pager",
		"--since", fmt.Sprintf("@%d", usec/1_000_000)).Output()
	if err != nil {
		return "", fmt.Errorf("journalctl (systemd-journald): %w", err)
	}
	return findDropReport(string(out), unit), nil
}

// findDropReport returns the first "Suppressed N messages from <unit>" line.
func findDropReport(out, unit string) string {
	svc := strings.TrimSuffix(unit, ".service") + ".service"
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Suppressed ") && strings.Contains(line, " from "+svc) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

var auditJournalRe = regexp.MustCompile(auditJournalPattern)

// journalMessages returns the MESSAGE of each `journalctl -o json -r` record
// (newest first) that is a whole line written by the service unit and looks
// like an audit entry. journald splits a line longer than LineMax and marks
// the cut-off part (_LINE_BREAK); the continuation starts with text the
// writer of the line chose and has no mark, so a record whose predecessor
// from the same stream has _LINE_BREAK is dropped as well, and so is the
// oldest record, whose predecessor is not known. Records from another unit
// and binary messages are dropped.
func journalMessages(records []string, unit string) []journalLine {
	type rec struct {
		Message   any    `json:"MESSAGE"`
		LineBreak string `json:"_LINE_BREAK"`
		Unit      string `json:"_SYSTEMD_UNIT"`
		Stream    string `json:"_STREAM_ID"`
		Realtime  string `json:"__REALTIME_TIMESTAMP"`
	}
	var recs []rec
	for _, r := range records {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		var f rec
		if err := json.Unmarshal([]byte(r), &f); err != nil {
			f = rec{LineBreak: "unparsable"} // also taints the next newer record
		}
		recs = append(recs, f)
	}
	var out []journalLine
	for i, f := range recs {
		if f.LineBreak != "" || i+1 >= len(recs) {
			continue
		}
		if prev := recs[i+1]; prev.LineBreak != "" && (prev.Stream == "" || f.Stream == "" || prev.Stream == f.Stream) {
			continue // continuation of a split line
		}
		if f.Unit != "" && f.Unit != unit && f.Unit != unit+".service" {
			continue
		}
		if msg, ok := f.Message.(string); ok && auditJournalRe.MatchString(msg) { // binary messages come as arrays
			usec, _ := strconv.ParseUint(f.Realtime, 10, 64)
			out = append(out, journalLine{msg: msg, usec: usec})
		}
	}
	return out
}

// journalLine is one journal message with its time (µs since the epoch).
type journalLine struct {
	msg  string
	usec uint64
}

// newestAuditJournalEntry returns seq and hash of the first line (newest
// first) that is a real audit entry.
func newestAuditJournalEntry(lines []journalLine, unit string) (uint64, string, uint64, error) {
	for _, l := range lines {
		line := strings.TrimSpace(l.msg)
		if line == "" {
			continue
		}
		if seq, hash, err := parseAuditJournalLine(line); err == nil {
			return seq, hash, l.usec, nil
		}
	}
	return 0, "", 0, fmt.Errorf("the journal of unit %s contains no audit log entry", unit)
}

// parseAuditJournalLine reads seq and hash from one journal line of an audit
// entry, in the text or the JSON log format.
func parseAuditJournalLine(line string) (uint64, string, error) {
	var seq uint64
	var hash string
	if strings.HasPrefix(line, "{") {
		var v struct {
			Msg  string `json:"msg"`
			Seq  uint64 `json:"seq"`
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal([]byte(line), &v); err != nil || v.Msg != "audit" {
			return 0, "", fmt.Errorf("unrecognised journal line: %q", line)
		}
		seq, hash = v.Seq, v.Hash
	} else {
		kv := parseLogfmt(line)
		if !strings.HasPrefix(line, "time=") || kv["msg"] != "audit" {
			return 0, "", fmt.Errorf("unrecognised journal line: %q", line)
		}
		seq, _ = strconv.ParseUint(kv["seq"], 10, 64)
		hash = kv["hash"]
	}
	if seq == 0 || len(hash) != 64 {
		return 0, "", fmt.Errorf("journal line has no seq and hash (older version?): %q", line)
	}
	return seq, hash, nil
}

// parseLogfmt splits a slog text line into its top-level key=value pairs.
// Quoted values (which may contain spaces, '=' or user-controlled text) are
// kept whole, so text inside a value never shows up as a key. The first
// occurrence of a key wins.
func parseLogfmt(line string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(line); {
		for i < len(line) && line[i] == ' ' {
			i++
		}
		start := i
		for i < len(line) && line[i] != '=' && line[i] != ' ' {
			i++
		}
		key := line[start:i]
		if i >= len(line) || line[i] != '=' {
			continue
		}
		i++ // '='
		var val string
		if i < len(line) && line[i] == '"' {
			j := i + 1
			for j < len(line) && line[j] != '"' {
				if line[j] == '\\' {
					j++
				}
				j++
			}
			if uq, err := strconv.Unquote(line[i:min(j+1, len(line))]); err == nil {
				val = uq
			}
			i = j + 1
		} else {
			j := i
			for j < len(line) && line[j] != ' ' {
				j++
			}
			val = line[i:j]
			i = j
		}
		if _, seen := out[key]; !seen && key != "" {
			out[key] = val
		}
	}
	return out
}

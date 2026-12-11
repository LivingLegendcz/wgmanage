// Package audit implements a tamper-evident, append-only audit log.
//
// Every change to the system (peer created, disabled, keys rotated, claim
// link used, …) is appended as one JSON line to audit.jsonl. Each entry
// carries the hash of the previous entry and its own hash, so editing,
// removing or reordering entries breaks the chain and is detected by Verify.
//
// The hash is an HMAC-SHA-256 keyed with a key derived from master_secret.
// Someone who can write the file but does not know master_secret therefore
// cannot recompute a valid chain after tampering with it. Without a key
// (empty master secret) a plain SHA-256 chain is used.
package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/gofrs/flock"
	"golang.org/x/crypto/hkdf"
)

// FileName is the name of the log inside the data directory.
const FileName = "audit.jsonl"

// Genesis is the "previous hash" of the first entry.
var Genesis = string(bytes.Repeat([]byte("0"), 64))

// Outcomes.
const (
	OK     = "ok"
	Denied = "denied"
	Failed = "error"
)

// Entry is one audit record.
type Entry struct {
	Seq       uint64          `json:"seq"`
	Time      time.Time       `json:"time"`
	Actor     string          `json:"actor"`
	IP        string          `json:"ip,omitempty"`
	RequestID string          `json:"request_id,omitempty"`
	Action    string          `json:"action"`
	Outcome   string          `json:"outcome"`
	Iface     string          `json:"iface,omitempty"`
	PeerID    string          `json:"peer_id,omitempty"`
	PeerName  string          `json:"peer_name,omitempty"`
	Details   json.RawMessage `json:"details,omitempty"`
	Prev      string          `json:"prev"`
	Hash      string          `json:"hash"`
}

// Event is what callers record; sequence, time and hashes are filled in by
// the log.
type Event struct {
	Actor     string
	IP        string
	RequestID string
	Action    string
	Outcome   string // defaults to OK
	Iface     string
	PeerID    string
	PeerName  string
	Details   map[string]any
}

// Log appends entries to the audit file. A nil *Log is valid and discards
// everything, so callers do not need to check whether auditing is enabled.
type Log struct {
	mu   sync.Mutex
	path string
	key  []byte
}

// New returns a log stored in dataDir. masterSecret keys the hash chain.
func New(dataDir, masterSecret string) (*Log, error) {
	return &Log{path: filepath.Join(dataDir, FileName), key: DeriveKey(masterSecret)}, nil
}

// DeriveKey derives the HMAC key for the chain from the master secret.
func DeriveKey(masterSecret string) []byte {
	if masterSecret == "" {
		return nil
	}
	k := make([]byte, 32)
	r := hkdf.New(sha256.New, []byte(masterSecret), []byte("wgmanage-audit-v1"), nil)
	if _, err := io.ReadFull(r, k); err != nil {
		panic(err) // cannot happen for 32 bytes
	}
	return k
}

// Path returns the file path of the log.
func (l *Log) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

func newHash(key []byte) hash.Hash {
	if key == nil {
		return sha256.New()
	}
	return hmac.New(sha256.New, key)
}

// computeHash returns the chain hash of e (e.Hash is ignored).
func computeHash(key []byte, e Entry) (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	h := newHash(key)
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Record appends an event. Errors are logged and returned; an audit failure
// never panics.
func (l *Log) Record(ev Event) error {
	if l == nil {
		return nil
	}
	if ev.Outcome == "" {
		ev.Outcome = OK
	}
	e := Entry{
		Time:      time.Now().UTC().Truncate(time.Millisecond),
		Actor:     ev.Actor,
		IP:        ev.IP,
		RequestID: ev.RequestID,
		Action:    ev.Action,
		Outcome:   ev.Outcome,
		Iface:     ev.Iface,
		PeerID:    ev.PeerID,
		PeerName:  ev.PeerName,
	}
	if len(ev.Details) > 0 {
		d, err := json.Marshal(ev.Details)
		if err != nil {
			return fmt.Errorf("audit: marshal details: %w", err)
		}
		e.Details = d
	}

	err := l.append(&e)
	attrs := []any{"action", e.Action, "outcome", e.Outcome, "actor", e.Actor, "ip", e.IP,
		"iface", e.Iface, "peer_id", e.PeerID, "peer_name", e.PeerName, "seq", e.Seq}
	if len(e.Details) > 0 {
		attrs = append(attrs, "details", string(e.Details))
	}
	if err != nil {
		slog.Error("audit: write failed", append(attrs, "err", err)...)
		return err
	}
	// Mirror into the journal so that it reaches syslog / a SIEM as well.
	slog.Info("audit", attrs...)
	return nil
}

func (l *Log) append(e *Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	lockPath := l.path + ".lock"
	lock := flock.New(lockPath)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock audit log: %w", err)
	}
	defer lock.Unlock()
	matchDirOwner(lockPath)

	_, statErr := os.Stat(l.path)
	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	if os.IsNotExist(statErr) {
		matchDirOwner(l.path)
	}

	last, err := lastEntry(f)
	if err != nil {
		return err
	}
	e.Prev = Genesis
	e.Seq = 1
	if last != nil {
		e.Prev = last.Hash
		e.Seq = last.Seq + 1
	}
	if e.Hash, err = computeHash(l.key, *e); err != nil {
		return err
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return f.Sync()
}

// matchDirOwner gives a freshly created file the owner of its directory.
// The CLI usually runs as root while the service runs as the wgmanage user;
// without this a log first written by the CLI could not be appended to by
// the service.
func matchDirOwner(path string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(path, int(st.Uid), int(st.Gid))
	}
}

// lastEntry returns the last complete entry of f, or nil for an empty file.
func lastEntry(f *os.File) (*Entry, error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, err
	}
	if size == 0 {
		return nil, nil
	}
	const chunk = 64 << 10
	var buf []byte
	for off := size; off > 0; {
		n := int64(chunk)
		if off < n {
			n = off
		}
		off -= n
		b := make([]byte, n)
		if _, err := f.ReadAt(b, off); err != nil && err != io.EOF {
			return nil, err
		}
		buf = append(b, buf...)
		trimmed := bytes.TrimRight(buf, "\n")
		if i := bytes.LastIndexByte(trimmed, '\n'); i >= 0 || off == 0 {
			lastLine := trimmed[i+1:]
			var e Entry
			if err := json.Unmarshal(lastLine, &e); err != nil {
				return nil, fmt.Errorf("audit log: last entry is corrupt (run `wgmanage audit verify`): %w", err)
			}
			return &e, nil
		}
		if len(buf) > 16<<20 {
			return nil, errors.New("audit log: last line too long")
		}
	}
	return nil, nil
}

// VerifyResult describes the outcome of a chain verification.
type VerifyResult struct {
	OK      bool   `json:"ok"`
	Entries int    `json:"entries"`
	BadSeq  uint64 `json:"bad_seq,omitempty"`
	BadLine int    `json:"bad_line,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Verify checks the whole chain in r.
func Verify(r io.Reader, key []byte) VerifyResult {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	prev := Genesis
	var seq uint64
	res := VerifyResult{OK: true}
	line := 0
	fail := func(e Entry, msg string) VerifyResult {
		res.OK = false
		res.BadSeq = e.Seq
		res.BadLine = line
		res.Error = msg
		return res
	}
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return fail(Entry{Seq: seq + 1}, "neplatný JSON: "+err.Error())
		}
		if e.Seq != seq+1 {
			return fail(e, fmt.Sprintf("očekáváno pořadí %d, nalezeno %d (chybějící nebo přeházené záznamy)", seq+1, e.Seq))
		}
		if e.Prev != prev {
			return fail(e, "odkaz na předchozí záznam nesouhlasí (záznam byl odstraněn nebo změněn)")
		}
		want, err := computeHash(key, e)
		if err != nil {
			return fail(e, err.Error())
		}
		if !hmac.Equal([]byte(want), []byte(e.Hash)) {
			return fail(e, "hash nesouhlasí (záznam byl změněn nebo je použit jiný master_secret)")
		}
		prev = e.Hash
		seq = e.Seq
		res.Entries++
	}
	if err := sc.Err(); err != nil {
		res.OK = false
		res.Error = err.Error()
	}
	return res
}

// Verify checks the chain of this log's file.
func (l *Log) Verify() VerifyResult {
	if l == nil {
		return VerifyResult{OK: true}
	}
	f, err := os.Open(l.path)
	if os.IsNotExist(err) {
		return VerifyResult{OK: true}
	}
	if err != nil {
		return VerifyResult{Error: err.Error()}
	}
	defer f.Close()
	return Verify(f, l.key)
}

// Tail returns up to n newest entries, newest first.
func (l *Log) Tail(n int) ([]Entry, error) {
	out := []Entry{}
	if l == nil {
		return out, nil
	}
	if n <= 0 {
		n = 100
	}
	f, err := os.Open(l.path)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	ring := make([]Entry, 0, n)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue
		}
		if len(ring) == n {
			ring = ring[1:]
		}
		ring = append(ring, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for i := len(ring) - 1; i >= 0; i-- {
		out = append(out, ring[i])
	}
	return out, nil
}

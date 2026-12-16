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
//
// The log is rotated by size: audit.jsonl becomes audit.jsonl.1 (the older
// ones shift to .2, .3, …) and the oldest beyond the kept count is removed,
// so the log never grows past (keep+1)×maxSize. The chain continues across
// files: the first entry of a new file links to the last of the previous.
//
// Removing entries from the end leaves a valid chain. To detect it, every
// entry's sequence number and hash also go to the journal (slog "audit"),
// outside the data directory; `wgmanage audit verify --expect-seq N
// --expect-hash H` checks the log against them.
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
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/safefile"
	"golang.org/x/crypto/hkdf"
)

// FileName is the name of the log inside the data directory.
const FileName = "audit.jsonl"

// Rotation defaults: audit.jsonl is rotated when it reaches DefaultMaxSize,
// and DefaultKeep rotated files (audit.jsonl.1 … .N) are kept.
const (
	DefaultMaxSize = 8 << 20
	DefaultKeep    = 4
)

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
	mu      sync.Mutex
	path    string
	key     []byte
	maxSize int64
	keep    int
}

// New returns a log stored in dataDir. masterSecret keys the hash chain.
func New(dataDir, masterSecret string) (*Log, error) {
	return &Log{path: filepath.Join(dataDir, FileName), key: DeriveKey(masterSecret),
		maxSize: DefaultMaxSize, keep: DefaultKeep}, nil
}

// SetRotation changes when the log is rotated (maxSize bytes, 0 = never)
// and how many rotated files are kept.
func (l *Log) SetRotation(maxSize int64, keep int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maxSize, l.keep = maxSize, max(keep, 0)
}

// RotatedPath returns the path of the i-th rotated file (1 = newest).
func RotatedPath(path string, i int) string { return fmt.Sprintf("%s.%d", path, i) }

// files returns the existing files of the log, oldest first, and how many
// of them are rotated files.
func (l *Log) files() (paths []string, rotated int) {
	for i := l.keep; i >= 1; i-- {
		p := RotatedPath(l.path, i)
		if _, err := os.Lstat(p); err == nil {
			paths = append(paths, p)
			rotated++
		}
	}
	if _, err := os.Lstat(l.path); err == nil {
		paths = append(paths, l.path)
	}
	return paths, rotated
}

// rotate moves audit.jsonl to audit.jsonl.1, shifts the older files and
// removes the oldest beyond keep. Renames and removals act on the names in
// the data directory and never follow a symlink. Called with the lock held.
func (l *Log) rotate() error {
	if l.keep == 0 {
		return os.Remove(l.path)
	}
	if err := os.Remove(RotatedPath(l.path, l.keep)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for i := l.keep - 1; i >= 1; i-- {
		if err := os.Rename(RotatedPath(l.path, i), RotatedPath(l.path, i+1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return os.Rename(l.path, RotatedPath(l.path, 1))
}

// lockFile takes the lock that every writer and reader of the log files
// holds (also across processes: the CLI runs as root next to the service).
func (l *Log) lockFile() (*safefile.Lock, error) {
	lock := safefile.NewLock(l.path+".lock", filepath.Dir(l.path))
	if err := lock.Lock(); err != nil {
		return nil, fmt.Errorf("lock audit log: %w", err)
	}
	return lock, nil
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
		"iface", e.Iface, "peer_id", e.PeerID, "peer_name", e.PeerName, "seq", e.Seq, "hash", e.Hash}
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

	// The log lives in the service-owned data directory while the CLI runs
	// as root: open the lock and the log without following links, and chown
	// only files that this call created (see package safefile).
	lock, err := l.lockFile()
	if err != nil {
		return err
	}
	defer lock.Unlock()

	f, err := l.openForAppend()
	if err != nil {
		return err
	}
	defer func() { f.Close() }()

	last, err := lastEntry(f)
	if err != nil {
		return err
	}
	if last == nil {
		// A new or rotated file continues the chain of the newest rotated file.
		if last, err = l.lastRotatedEntry(); err != nil {
			return err
		}
	} else if fi, err := f.Stat(); err == nil && l.maxSize > 0 && fi.Size() >= l.maxSize {
		f.Close()
		if err := l.rotate(); err != nil {
			return fmt.Errorf("rotate audit log: %w", err)
		}
		if f, err = l.openForAppend(); err != nil {
			return err
		}
		// The journal (outside the data directory) records where each file
		// starts, so the start of the log can be checked as well.
		slog.Info("audit: rotated", "file", RotatedPath(l.path, 1), "last_seq", last.Seq, "next_seq", last.Seq+1)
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

// openForAppend opens (or creates) the current log file.
func (l *Log) openForAppend() (*os.File, error) {
	f, created, err := safefile.Open(l.path, os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	if created {
		// Without this a log first written by the CLI (root) could not be
		// appended to by the service.
		if err := safefile.ChownToDirOwner(f, filepath.Dir(l.path)); err != nil {
			f.Close()
			return nil, fmt.Errorf("audit log owner: %w", err)
		}
	}
	return f, nil
}

// lastRotatedEntry returns the last entry of the newest rotated file, or nil.
func (l *Log) lastRotatedEntry() (*Entry, error) {
	if l.keep == 0 {
		return nil, nil
	}
	f, err := safefile.OpenRead(RotatedPath(l.path, 1))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open rotated audit log: %w", err)
	}
	defer f.Close()
	return lastEntry(f)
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
	// File is the file with the problem (when several files were checked).
	File  string `json:"file,omitempty"`
	Error string `json:"error,omitempty"`
	// FirstSeq and LastSeq are the first and last verified entries; FirstSeq
	// is above 1 when older entries were rotated away. LastHash is the hash
	// of the last entry: compare LastSeq and LastHash with the journal to
	// detect entries cut from the end (see VerifyOptions).
	FirstSeq uint64 `json:"first_seq,omitempty"`
	LastSeq  uint64 `json:"last_seq,omitempty"`
	LastHash string `json:"last_hash,omitempty"`
}

// VerifyOptions tune a verification.
type VerifyOptions struct {
	// AllowAnchor accepts a chain that does not start at entry 1, i.e. whose
	// oldest entries were rotated away. Without it the first entry must be
	// entry 1 with the genesis link.
	AllowAnchor bool
	// ExpectSeq, when set, is a sequence number the log must reach (e.g. the
	// last "audit" seq in the journal); a log that ends earlier was cut.
	ExpectSeq uint64
	// ExpectHash, when set with ExpectSeq, is the hash entry ExpectSeq must
	// have.
	ExpectHash string
}

type verifier struct {
	key  []byte
	opts VerifyOptions
	prev string
	seq  uint64
	res  VerifyResult
	// hashChecked records that ExpectHash was compared.
	hashChecked bool
}

func newVerifier(key []byte, opts VerifyOptions) *verifier {
	return &verifier{key: key, opts: opts, prev: Genesis, res: VerifyResult{OK: true}}
}

// feed verifies the entries of r as the continuation of what was fed
// before. It reports false once the chain is broken.
func (v *verifier) feed(r io.Reader, file string) bool {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	line := 0
	fail := func(seq uint64, msg string) bool {
		v.res.OK = false
		v.res.BadSeq = seq
		v.res.BadLine = line
		v.res.File = file
		v.res.Error = msg
		return false
	}
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		var e Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return fail(v.seq+1, "invalid JSON: "+err.Error())
		}
		// Every line is exactly what append wrote (json.Marshal of the
		// entry): no blank lines and no extra whitespace or fields, which
		// could pad a file without changing the chain (see VerifyWith).
		if canon, err := json.Marshal(e); err != nil || !bytes.Equal(canon, raw) {
			return fail(e.Seq, "line is not in its original form (empty line, extra whitespace or unknown fields)")
		}
		if v.res.Entries == 0 && e.Seq != 1 {
			if !v.opts.AllowAnchor {
				return fail(e.Seq, fmt.Sprintf("log does not start with entry #1 but #%d (the beginning is missing)", e.Seq))
			}
			// Older entries were rotated away: this entry anchors the chain.
			v.prev, v.seq = e.Prev, e.Seq-1
		}
		if e.Seq != v.seq+1 {
			return fail(e.Seq, fmt.Sprintf("expected sequence %d, found %d (missing or reordered entries)", v.seq+1, e.Seq))
		}
		if e.Prev != v.prev {
			return fail(e.Seq, "link to the previous entry does not match (an entry was removed or changed)")
		}
		want, err := computeHash(v.key, e)
		if err != nil {
			return fail(e.Seq, err.Error())
		}
		if !hmac.Equal([]byte(want), []byte(e.Hash)) {
			return fail(e.Seq, "hash does not match (the entry was changed or a different master_secret is used)")
		}
		if v.opts.ExpectHash != "" && e.Seq == v.opts.ExpectSeq {
			v.hashChecked = true
			if e.Hash != v.opts.ExpectHash {
				return fail(e.Seq, "entry hash does not match the expected one (from the journal): the log was rewritten from that entry on")
			}
		}
		if v.res.Entries == 0 {
			v.res.FirstSeq = e.Seq
		}
		v.prev, v.seq = e.Hash, e.Seq
		v.res.Entries++
		v.res.LastSeq, v.res.LastHash = e.Seq, e.Hash
	}
	if err := sc.Err(); err != nil {
		v.res.OK = false
		v.res.File = file
		v.res.Error = err.Error()
		return false
	}
	return true
}

// finish applies the end-of-log expectations.
func (v *verifier) finish() VerifyResult {
	if !v.res.OK || v.opts.ExpectSeq == 0 {
		return v.res
	}
	if v.res.LastSeq < v.opts.ExpectSeq {
		v.res.OK = false
		v.res.BadSeq = v.res.LastSeq + 1
		v.res.Error = fmt.Sprintf("the end of the log is missing: the last entry is #%d, expected at least #%d", v.res.LastSeq, v.opts.ExpectSeq)
	} else if v.opts.ExpectHash != "" && !v.hashChecked {
		v.res.OK = false
		v.res.BadSeq = v.opts.ExpectSeq
		v.res.Error = fmt.Sprintf("entry #%d is no longer in the log (rotated out), its hash cannot be verified", v.opts.ExpectSeq)
	}
	return v.res
}

// Verify checks the whole chain in r, which must start with entry 1.
func Verify(r io.Reader, key []byte) VerifyResult {
	return VerifyReader(r, key, VerifyOptions{})
}

// VerifyReader checks the chain in r with opts.
func VerifyReader(r io.Reader, key []byte, opts VerifyOptions) VerifyResult {
	v := newVerifier(key, opts)
	if v.feed(r, "") {
		return v.finish()
	}
	return v.res
}

// VerifyFiles checks one chain spread over files, oldest first. Files are
// opened without following symlinks and only if they are regular files.
func VerifyFiles(paths []string, key []byte, opts VerifyOptions) VerifyResult {
	v := newVerifier(key, opts)
	for _, p := range paths {
		f, err := safefile.OpenRead(p)
		if err != nil {
			v.res.OK = false
			v.res.File = p
			v.res.Error = err.Error()
			return v.res
		}
		ok := v.feed(f, p)
		f.Close()
		if !ok {
			return v.res
		}
	}
	return v.finish()
}

// Verify checks the chain of this log's files.
func (l *Log) Verify() VerifyResult { return l.VerifyWith(VerifyOptions{}) }

// VerifyWith checks the chain of this log's files (rotated ones included)
// with opts. The chain may start after entry 1 only when every rotated file
// slot is in use, i.e. when the oldest file was really rotated away;
// otherwise missing files or entries at the start are reported.
func (l *Log) VerifyWith(opts VerifyOptions) VerifyResult {
	if l == nil {
		return VerifyResult{OK: true}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lock, err := l.lockFile()
	if err != nil {
		return VerifyResult{Error: err.Error()}
	}
	defer lock.Unlock()
	paths, rotated := l.files()
	if len(paths) == 0 {
		if opts.ExpectSeq > 0 {
			return VerifyResult{Error: fmt.Sprintf("audit log does not exist, expected entry #%d", opts.ExpectSeq)}
		}
		return VerifyResult{OK: true}
	}
	// A real rotation happens only at maxSize, so every rotated file is at
	// least that large. Smaller rotated files mean the old history was
	// removed and the remaining entries spread over the slots.
	opts.AllowAnchor = l.keep > 0 && rotated == l.keep
	if opts.AllowAnchor && l.maxSize > 0 {
		for _, p := range paths[:rotated] {
			if fi, err := os.Lstat(p); err != nil || fi.Size() < l.maxSize {
				res := VerifyFiles(paths, l.key, VerifyOptions{AllowAnchor: false, ExpectSeq: opts.ExpectSeq, ExpectHash: opts.ExpectHash})
				if res.OK && res.FirstSeq == 1 {
					return res // the full history is still there
				}
				return VerifyResult{File: p, Error: fmt.Sprintf("a rotated file is smaller than the rotation limit (%d B): older history may have been deleted", l.maxSize)}
			}
		}
	}
	return VerifyFiles(paths, l.key, opts)
}

// Tail returns up to n newest entries, newest first, also from rotated
// files when the current one has fewer.
func (l *Log) Tail(n int) ([]Entry, error) {
	out := []Entry{}
	if l == nil {
		return out, nil
	}
	if n <= 0 {
		n = 100
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lock, err := l.lockFile()
	if err != nil {
		return nil, err
	}
	defer lock.Unlock()
	paths, _ := l.files()
	for i := len(paths) - 1; i >= 0 && len(out) < n; i-- {
		entries, err := tailFile(paths[i], n-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, entries...)
	}
	return out, nil
}

// tailFile returns up to n newest entries of one file, newest first.
func tailFile(path string, n int) ([]Entry, error) {
	f, err := safefile.OpenRead(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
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
	out := make([]Entry, 0, len(ring))
	for i := len(ring) - 1; i >= 0; i-- {
		out = append(out, ring[i])
	}
	return out, nil
}

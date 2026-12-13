package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func smallLog(t *testing.T, keep int) (*Log, string) {
	t.Helper()
	dir := t.TempDir()
	l, _ := New(dir, "secret")
	l.SetRotation(2048, keep)
	return l, dir
}

// The log is rotated by size, never grows past (keep+1) files, and the
// chain continues across files.
func TestRotationBoundsSizeAndKeepsChain(t *testing.T) {
	l, dir := smallLog(t, 3)
	for i := 0; i < 200; i++ {
		record(t, l, "peer.create")
	}
	paths, rotated := l.files()
	if rotated != 3 || len(paths) != 4 {
		t.Fatalf("files: %v (rotated %d)", paths, rotated)
	}
	if _, err := os.Stat(RotatedPath(filepath.Join(dir, FileName), 4)); err == nil {
		t.Fatal("more rotated files than kept")
	}
	for _, p := range paths {
		if fi, _ := os.Stat(p); fi.Size() > 2048+1024 {
			t.Fatalf("%s is %d bytes", p, fi.Size())
		}
	}
	res := l.Verify()
	if !res.OK || res.FirstSeq <= 1 || res.LastSeq != 200 {
		t.Fatalf("verify after rotation: %+v", res)
	}
	n := res.Entries - 2 // more than the current file holds
	tail, err := l.Tail(n)
	if err != nil || len(tail) != n || tail[0].Seq != 200 || tail[n-1].Seq != uint64(200-n+1) {
		t.Fatalf("tail across files: %d entries, err %v", len(tail), err)
	}
}

// While rotated slots are free, the chain must start at entry 1: a removed
// rotated file or cut start is reported.
func TestRemovedRotatedFileDetected(t *testing.T) {
	l, dir := smallLog(t, 10)
	for i := 0; i < 30; i++ {
		record(t, l, "peer.create")
	}
	if res := l.Verify(); !res.OK || res.FirstSeq != 1 {
		t.Fatalf("verify: %+v", res)
	}
	_, rotated := l.files()
	if rotated < 2 {
		t.Fatalf("want at least 2 rotated files, have %d", rotated)
	}
	if err := os.Remove(RotatedPath(filepath.Join(dir, FileName), rotated)); err != nil {
		t.Fatal(err)
	}
	if res := l.Verify(); res.OK {
		t.Fatal("removed oldest rotated file not detected")
	}
}

// Entries cut from the end are found by comparing with the last seq and
// hash from the journal.
func TestTruncatedEndDetectedWithExpectation(t *testing.T) {
	l, dir := smallLog(t, 3)
	for i := 0; i < 10; i++ {
		record(t, l, "peer.create")
	}
	full := l.Verify()
	if !full.OK || full.LastSeq != 10 {
		t.Fatalf("verify: %+v", full)
	}
	path := filepath.Join(dir, FileName)
	data, _ := os.ReadFile(path)
	lines := bytes.SplitAfter(bytes.TrimRight(data, "\n"), []byte("\n"))
	cut := bytes.Join(lines[:len(lines)-2], nil)
	if err := os.WriteFile(path, cut, 0600); err != nil {
		t.Fatal(err)
	}
	if res := l.Verify(); !res.OK {
		t.Fatalf("cut chain should still verify without expectations: %+v", res)
	}
	if res := l.VerifyWith(VerifyOptions{ExpectSeq: 10, ExpectHash: full.LastHash}); res.OK {
		t.Fatal("cut end not detected with --expect-seq")
	}
	// Rewritten tail: same length, different last entry.
	record(t, l, "x")
	record(t, l, "y")
	if res := l.VerifyWith(VerifyOptions{ExpectSeq: 10, ExpectHash: full.LastHash}); res.OK {
		t.Fatal("rewritten end not detected with --expect-hash")
	}
}

// Verify and Tail do not follow a symlink or block on a FIFO.
func TestReadersRefuseSymlinkAndFIFO(t *testing.T) {
	dir := t.TempDir()
	l, _ := New(dir, "secret")
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte(`{"seq":1}`+"\n"), 0600)
	path := filepath.Join(dir, FileName)
	if err := os.Symlink(secret, path); err != nil {
		t.Fatal(err)
	}
	if res := l.Verify(); res.OK {
		t.Fatal("verify followed a symlink")
	}
	if _, err := l.Tail(10); err == nil {
		t.Fatal("tail followed a symlink")
	}
	os.Remove(path)
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Skip("mkfifo:", err)
	}
	if res := l.Verify(); res.OK {
		t.Fatal("verify accepted a FIFO")
	}
}

// Deleting the old history and spreading the last valid entries over the
// rotated slots (one entry per file) is reported: a real rotation only
// produces files of at least maxSize.
func TestResplitIntoSmallRotatedFilesDetected(t *testing.T) {
	l, dir := smallLog(t, 4)
	for i := 0; i < 400; i++ {
		record(t, l, "peer.create")
	}
	if res := l.Verify(); !res.OK {
		t.Fatalf("verify: %+v", res)
	}
	base := filepath.Join(dir, FileName)
	one, _ := os.ReadFile(RotatedPath(base, 1))
	lines := bytes.Split(bytes.TrimRight(one, "\n"), []byte("\n"))
	n := len(lines)
	for i := 1; i <= 4; i++ {
		os.Remove(RotatedPath(base, i))
	}
	for i := 0; i < 4; i++ {
		os.WriteFile(RotatedPath(base, 4-i), append(lines[n-4+i], '\n'), 0600)
	}
	if res := l.Verify(); res.OK {
		t.Fatalf("history removed by re-splitting not detected: %+v", res)
	}
}

// Padding re-split files to maxSize with blank lines or whitespace inside the
// JSON does not hide removed history: only lines exactly as written count.
func TestPaddedResplitDetected(t *testing.T) {
	for name, pad := range map[string]func(line []byte, n int) []byte{
		"blank lines": func(line []byte, n int) []byte {
			return append(append(line, '\n'), bytes.Repeat([]byte("\n"), n)...)
		},
		"whitespace in JSON": func(line []byte, n int) []byte {
			return append(append([]byte("{"+string(bytes.Repeat([]byte(" "), n))), line[1:]...), '\n')
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, dir := smallLog(t, 4)
			for i := 0; i < 400; i++ {
				record(t, l, "peer.create")
			}
			base := filepath.Join(dir, FileName)
			one, _ := os.ReadFile(RotatedPath(base, 1))
			lines := bytes.Split(bytes.TrimRight(one, "\n"), []byte("\n"))
			n := len(lines)
			for i := 1; i <= 4; i++ {
				os.Remove(RotatedPath(base, i))
			}
			for i := 0; i < 4; i++ {
				line := append([]byte(nil), lines[n-4+i]...)
				os.WriteFile(RotatedPath(base, 4-i), pad(line, 2048), 0600)
			}
			if res := l.Verify(); res.OK {
				t.Fatalf("padded re-split not detected: %+v", res)
			}
		})
	}
}

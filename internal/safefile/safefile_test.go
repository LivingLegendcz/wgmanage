package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenCreatesRegularFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.lock")
	f, created, err := Open(p, os.O_RDONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if !created {
		t.Fatal("created = false for a new file")
	}
	f, created, err = Open(p, os.O_RDONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if created {
		t.Fatal("created = true for an existing file")
	}
}

func TestOpenRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if f, _, err := Open(link, os.O_RDWR|os.O_APPEND, 0600); err == nil {
		f.Close()
		t.Fatal("Open followed a symlink")
	}
	if b, _ := os.ReadFile(target); string(b) != "secret" {
		t.Fatalf("target changed: %q", b)
	}
}

func TestOpenRefusesDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere", "created-by-root")
	os.MkdirAll(filepath.Dir(target), 0700)
	link := filepath.Join(dir, "peers.yaml.lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if f, _, err := Open(link, os.O_RDONLY, 0600); err == nil {
		f.Close()
		t.Fatal("Open followed a dangling symlink")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("symlink target was created: %v", err)
	}
}

func TestOpenRefusesHardLink(t *testing.T) {
	dir := t.TempDir()
	orig := filepath.Join(dir, "orig")
	if err := os.WriteFile(orig, nil, 0600); err != nil {
		t.Fatal(err)
	}
	hl := filepath.Join(dir, "tokens.yaml.lock")
	if err := os.Link(orig, hl); err != nil {
		t.Skip("hard links not supported:", err)
	}
	f, _, err := Open(hl, os.O_RDONLY, 0600)
	if err == nil {
		f.Close()
		t.Fatal("Open accepted a file with two links")
	}
	if !strings.Contains(err.Error(), "links") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestOpenRefusesFIFOWithoutBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo.lock")
	if err := mkfifo(p); err != nil {
		t.Skip("mkfifo:", err)
	}
	if f, _, err := Open(p, os.O_RDONLY, 0600); err == nil {
		f.Close()
		t.Fatal("Open accepted a FIFO")
	}
}

func TestLockRefusesSymlinkAndLocks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, nil, 0600)
	link := filepath.Join(dir, "x.lock")
	os.Symlink(target, link)
	if err := NewLock(link, dir).Lock(); err == nil {
		t.Fatal("Lock followed a symlink")
	}

	p := filepath.Join(dir, "y.lock")
	l := NewLock(p, dir)
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(); err != nil {
		t.Fatal("second Unlock:", err)
	}
	if err := l.Lock(); err != nil {
		t.Fatal("relock:", err)
	}
	l.Unlock()
}

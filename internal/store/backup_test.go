package store_test

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// The backup (run as root) does not follow a symlink planted in the data
// directory and does not block on a FIFO.
func TestBackupRefusesSymlinkAndFIFO(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "shadow")
	os.WriteFile(secret, []byte("root:secret-hash"), 0600)
	if err := os.Symlink(secret, filepath.Join(dir, "peers.yaml")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := store.WriteBackup(&buf, dir); err == nil {
		t.Fatal("backup followed a symlink")
	}
	if bytes.Contains(buf.Bytes(), []byte("secret-hash")) {
		t.Fatal("symlink target ended up in the archive")
	}

	os.Remove(filepath.Join(dir, "peers.yaml"))
	if err := syscall.Mkfifo(filepath.Join(dir, "peers.yaml"), 0600); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan error, 1)
	go func() { done <- store.WriteBackup(io.Discard, dir) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("backup accepted a FIFO")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("backup blocked on a FIFO")
	}
}

// Rotated audit logs are part of the backup.
func TestBackupIncludesRotatedAuditLogs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "peers.yaml"), []byte("interfaces: {}\n"), 0644)
	os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte("{}\n"), 0600)
	os.WriteFile(filepath.Join(dir, "audit.jsonl.1"), []byte("{}\n"), 0600)
	var buf bytes.Buffer
	if err := store.WriteBackup(&buf, dir); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	if !names["audit.jsonl.1"] || !names["audit.jsonl"] {
		t.Fatalf("archive: %v", names)
	}
}

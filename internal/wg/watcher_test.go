package wg

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type countingRecon struct{ n atomic.Int32 }

func (c *countingRecon) Reconcile() error { c.n.Add(1); return nil }

func atomicWrite(t *testing.T, path, data string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, c *countingRecon, want int32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c.n.Load() >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("reconcile count = %d, want >= %d", c.n.Load(), want)
}

// The watcher must keep working after atomic (tmp + rename) writes and must
// start even when peers.yaml does not exist yet.
func TestWatcherSurvivesAtomicWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "peers.yaml")
	c := &countingRecon{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchPeersFile(ctx, path, c, 50*time.Millisecond)
	time.Sleep(100 * time.Millisecond)

	atomicWrite(t, path, "a: 1\n") // file created
	waitFor(t, c, 1)
	atomicWrite(t, path, "a: 2\n") // inode replaced
	waitFor(t, c, 2)
	os.WriteFile(path, []byte("a: 3\n"), 0644) // manual in-place edit
	waitFor(t, c, 3)

	// Unrelated files in the data dir do not trigger reconcile.
	before := c.n.Load()
	os.WriteFile(filepath.Join(dir, "tokens.yaml"), []byte("x"), 0600)
	time.Sleep(200 * time.Millisecond)
	if c.n.Load() != before {
		t.Fatal("change of another file triggered reconcile")
	}
}

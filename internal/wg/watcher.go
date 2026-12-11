package wg

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Reconcilable is the part of *Reconciler used by the file watcher.
type Reconcilable interface {
	Reconcile() error
}

// WatchPeersFile watches peers.yaml and triggers reconciliation on changes.
//
// The parent directory is watched, not the file itself: the application writes
// peers.yaml atomically (tmp + rename), which replaces the inode and silently
// drops a watch placed on the file. Watching the directory also works when
// peers.yaml does not exist yet (fresh install).
func WatchPeersFile(ctx context.Context, path string, r Reconcilable) {
	watchPeersFile(ctx, path, r, 500*time.Millisecond)
}

func watchPeersFile(ctx context.Context, path string, r Reconcilable, debounce time.Duration) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		slog.Error("fsnotify: create watcher", "err", err)
		return
	}
	defer watcher.Close()

	dir, name := filepath.Split(filepath.Clean(path))
	if err := watcher.Add(filepath.Clean(dir)); err != nil {
		slog.Error("fsnotify: watch data dir", "dir", dir, "err", err)
		return
	}

	timer := time.NewTimer(debounce)
	if !timer.Stop() {
		<-timer.C
	}

	for {
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if filepath.Base(event.Name) != name {
				continue // tmp files, lock files, secrets, tokens …
			}
			if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) || event.Has(fsnotify.Rename) {
				timer.Reset(debounce)
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			slog.Error("fsnotify: watcher error", "err", err)
		case <-timer.C:
			slog.Info("peers.yaml changed, reconciling")
			if err := r.Reconcile(); err != nil {
				slog.Error("reconcile after file change", "err", err)
			}
		}
	}
}

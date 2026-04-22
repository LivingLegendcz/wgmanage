package wg

import (
	"context"
	"log/slog"
	"time"

	"github.com/fsnotify/fsnotify"
)

// WatchPeersFile watches the peers.yaml file and triggers reconciliation on changes.
func WatchPeersFile(ctx context.Context, path string, r *Reconciler) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		slog.Error("fsnotify: create watcher", "err", err)
		return
	}
	defer watcher.Close()

	if err := watcher.Add(path); err != nil {
		slog.Error("fsnotify: watch peers.yaml", "path", path, "err", err)
		return
	}

	// Debounce: wait 500ms after last event before reconciling.
	// Use time.Timer so that rapid events reset the timer properly
	// and no stale channel firing can occur.
	var timerCh <-chan time.Time
	var activeTimer *time.Timer

	resetTimer := func() {
		if activeTimer != nil {
			activeTimer.Stop()
		}
		activeTimer = time.NewTimer(500 * time.Millisecond)
		timerCh = activeTimer.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) || event.Has(fsnotify.Rename) {
				resetTimer()
				// Re-add watch in case of rename (atomic write replaces the inode)
				_ = watcher.Add(path)
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			slog.Error("fsnotify: watcher error", "err", err)
		case <-timerCh:
			timerCh = nil
			activeTimer = nil
			slog.Info("peers.yaml changed, reconciling")
			if err := r.Reconcile(); err != nil {
				slog.Error("reconcile after file change", "err", err)
			}
		}
	}
}

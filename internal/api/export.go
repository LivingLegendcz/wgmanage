package api

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/store"
)

func backupHandler(peers *store.PeerStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Build the archive in memory first so that a failure results in an
		// error response instead of a truncated download.
		var buf bytes.Buffer
		if err := store.WriteBackup(&buf, filepath.Dir(peers.Path())); err != nil {
			slog.Error("backup", "err", err)
			http.Error(w, "backup failed", http.StatusInternalServerError)
			return
		}
		filename := fmt.Sprintf("wgmanage-backup-%s.zip", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.Write(buf.Bytes())
	}
}

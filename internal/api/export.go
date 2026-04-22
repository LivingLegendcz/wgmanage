package api

import (
	"archive/zip"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/store"
)

func backupHandler(peers *store.PeerStore, secrets *store.SecretStore, tokens *store.TokenStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filename := fmt.Sprintf("wgmanage-backup-%s.zip", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))

		zw := zip.NewWriter(w)
		defer zw.Close()

		paths := []string{
			peers.Path(),
			filepath.Join(filepath.Dir(peers.Path()), "peers-secrets.yaml"),
			filepath.Join(filepath.Dir(peers.Path()), "tokens.yaml"),
		}
		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				continue // skip missing files
			}
			f, err := zw.Create(filepath.Base(p))
			if err != nil {
				return
			}
			f.Write(data)
		}
	}
}

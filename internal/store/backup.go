package store

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// BackupFiles are the files included in a backup. tokens.yaml is deliberately
// left out: claim links are short-lived credentials and do not belong in a
// long-lived archive. audit.jsonl is included so that the hash chain can be
// verified later (`wgmanage audit verify --file`).
var BackupFiles = []string{"peers.yaml", "peers-secrets.yaml", "audit.jsonl"}

// WriteBackup writes a ZIP archive of the data directory to w. Every write
// error is reported, so a truncated archive is never presented as complete.
func WriteBackup(w io.Writer, dataDir string) (err error) {
	zw := zip.NewWriter(w)
	defer func() {
		if cerr := zw.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("finalize zip: %w", cerr)
		}
	}()
	for _, name := range BackupFiles {
		data, rerr := os.ReadFile(filepath.Join(dataDir, name))
		if errors.Is(rerr, os.ErrNotExist) {
			continue
		}
		if rerr != nil {
			return fmt.Errorf("read %s: %w", name, rerr)
		}
		fw, cerr := zw.Create(name)
		if cerr != nil {
			return fmt.Errorf("zip %s: %w", name, cerr)
		}
		if _, werr := fw.Write(data); werr != nil {
			return fmt.Errorf("zip %s: %w", name, werr)
		}
	}
	return nil
}

// WriteBackupFile writes the backup to path with 0600 permissions (the
// archive contains encrypted private keys).
func WriteBackupFile(path, dataDir string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := WriteBackup(f, dataDir); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

package store

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gofrs/flock"
	"gopkg.in/yaml.v3"
)

// atomicWriteFile marshals v to YAML and writes it atomically.
func atomicWriteFile(path string, v any, perm os.FileMode) error {
	data, err := yaml.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal yaml: %w", err)
	}
	return AtomicWriteBytes(path, data, perm)
}

// AtomicWriteBytes writes data to path via tmp file + fsync + rename + fsync
// of the directory, so that a crash or power loss leaves either the old or
// the new content, never an empty file.
//
// When running as root (e.g. `sudo wgmanage peer add`), the new file is given
// the owner of its directory. Otherwise the service user could no longer read
// files that root replaced.
func AtomicWriteBytes(path string, data []byte, perm os.FileMode) error {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return fmt.Errorf("rand suffix: %w", err)
	}
	tmp := path + "." + hex.EncodeToString(suffix) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("create tmp: %w", err)
	}
	cleanup := func(e error) error {
		f.Close()
		os.Remove(tmp)
		return e
	}
	if _, err := f.Write(data); err != nil {
		return cleanup(fmt.Errorf("write tmp: %w", err))
	}
	if err := f.Chmod(perm); err != nil { // umask must not loosen or tighten perm
		return cleanup(fmt.Errorf("chmod tmp: %w", err))
	}
	if err := chownToDirOwner(f, filepath.Dir(path)); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(fmt.Errorf("fsync tmp: %w", err))
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("close tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename tmp→%s: %w", path, err)
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// dirOwner returns uid/gid of dir.
func dirOwner(dir string) (int, int, bool) {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0, 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// chownToDirOwner gives f the owner of dir when the process runs as root.
func chownToDirOwner(f *os.File, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, gid, ok := dirOwner(dir)
	if !ok || uid == 0 {
		return nil
	}
	if err := f.Chown(uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", f.Name(), err)
	}
	return nil
}

// newLock returns a file lock for path+".lock". The lock file is created
// up front so that, when root creates it, it can be handed to the owner of
// the data directory (gofrs/flock would create it root:root 0600 and the
// service could never lock it again).
func newLock(path string) *flock.Flock {
	lp := path + ".lock"
	if f, err := os.OpenFile(lp, os.O_RDONLY|os.O_CREATE, 0600); err == nil {
		if err := chownToDirOwner(f, filepath.Dir(lp)); err != nil {
			slog.Warn("lock file owner", "path", lp, "err", err)
		}
		f.Close()
	}
	return flock.New(lp)
}

// FixOwnership hands every root-owned file in dataDir (and its certs/
// subdirectory) to the owner of dataDir. Only acts when running as root and
// dataDir belongs to another user. Repairs installations where the CLI was
// run with sudo by an older version. Returns the repaired paths.
func FixOwnership(dataDir string) ([]string, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	uid, gid, ok := dirOwner(dataDir)
	if !ok || uid == 0 {
		return nil, nil
	}
	var fixed []string
	err := filepath.WalkDir(dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != dataDir && d.Name() != "certs" {
			return fs.SkipDir
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) == uid {
			return nil
		}
		if err := os.Lchown(p, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", p, err)
		}
		fixed = append(fixed, p)
		return nil
	})
	return fixed, err
}

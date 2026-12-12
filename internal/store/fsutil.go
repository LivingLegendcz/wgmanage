package store

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"

	"github.com/LivingLegendcz/wgmanage/internal/safefile"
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
	return safefile.DirOwner(dir)
}

// chownToDirOwner gives f the owner of dir when the process runs as root.
func chownToDirOwner(f *os.File, dir string) error {
	return safefile.ChownToDirOwner(f, dir)
}

// newLock returns a file lock for path+".lock". The lock file is opened
// without following links and, when root creates it, handed to the owner of
// the data directory (otherwise the service could never lock it again).
// See package safefile for why a planted symlink or hard link must not be
// followed here.
func newLock(path string) *safefile.Lock {
	lp := path + ".lock"
	return safefile.NewLock(lp, filepath.Dir(lp))
}

// FixOwnership hands every root-owned file in dataDir (and its certs/
// subdirectory) to the owner of dataDir. Only acts when running as root and
// dataDir belongs to another user. Repairs installations where the CLI was
// run with sudo by an older version. Returns the repaired paths.
//
// dataDir is writable by the service user, who could swap an entry (or the
// certs/ directory) for a symlink between a check and a chown by path. So
// the walk works on descriptors only: directories and files are opened
// relative to their parent's descriptor with O_NOFOLLOW, checked with fstat
// and changed with fchown.
func FixOwnership(dataDir string) ([]string, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	uid, gid, ok := dirOwner(dataDir)
	if !ok || uid == 0 {
		return nil, nil
	}
	root, err := os.OpenFile(dataDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dataDir, err)
	}
	defer root.Close()
	// The descriptor must still be the directory whose owner we read.
	if fi, err := root.Stat(); err != nil {
		return nil, err
	} else if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid {
		return nil, fmt.Errorf("%s changed while fixing ownership", dataDir)
	}

	var fixed []string
	if err := fixDirOwnership(root, dataDir, uid, gid, true, &fixed); err != nil {
		return fixed, err
	}
	return fixed, nil
}

// fixDirOwnership chowns the root-owned regular files directly in dir (an
// open directory descriptor). With descend, it also handles the certs/
// subdirectory, opened relative to dir without following links.
func fixDirOwnership(dir *os.File, name string, uid, gid int, descend bool, fixed *[]string) error {
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	dfd := int(dir.Fd())
	for _, e := range entries {
		p := filepath.Join(name, e.Name())
		if e.IsDir() {
			if !descend || e.Name() != "certs" {
				continue
			}
			fd, err := syscall.Openat(dfd, e.Name(), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err != nil {
				slog.Warn("fix ownership: skipping", "path", p, "err", err)
				continue
			}
			sub := os.NewFile(uintptr(fd), p)
			err = fixDirOwnership(sub, p, uid, gid, false, fixed)
			sub.Close()
			if err != nil {
				return err
			}
			continue
		}
		if !e.Type().IsRegular() {
			continue
		}
		fd, err := syscall.Openat(dfd, e.Name(), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			// Removed or swapped for a link since ReadDir: leave it.
			slog.Warn("fix ownership: skipping", "path", p, "err", err)
			continue
		}
		err = fixFileOwnership(fd, p, uid, gid, fixed)
		syscall.Close(fd)
		if err != nil {
			return err
		}
	}
	return nil
}

// fixFileOwnership chowns the open file fd when it is a root-owned regular
// file with a single link.
func fixFileOwnership(fd int, p string, uid, gid int, fixed *[]string) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat %s: %w", p, err)
	}
	if int(st.Uid) == uid {
		return nil
	}
	// A file with more than one link may be a hard link to a file
	// outside the data directory; never hand that to the service.
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		slog.Warn("fix ownership: skipping", "path", p, "mode", st.Mode, "links", st.Nlink)
		return nil
	}
	if err := syscall.Fchown(fd, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", p, err)
	}
	*fixed = append(*fixed, p)
	return nil
}

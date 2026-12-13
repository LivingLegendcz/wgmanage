// Package safefile opens and locks files inside the data directory without
// following links that a less trusted user may have planted there.
//
// The data directory belongs to the wgmanage service user, while the CLI
// usually runs as root (sudo). A compromised service could replace a lock
// or log file with a symlink (or, where the kernel allows it, a hard link)
// to a root-owned file such as /etc/shadow. Root must then neither write
// through that link nor hand its target to the service user with chown.
package safefile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// Open opens path for flag (O_RDONLY, O_RDWR, O_APPEND, ...; O_CREATE and
// O_EXCL are added by Open itself) and creates it with perm when missing.
//
// It never follows a symlink at path, does not block on a FIFO, and refuses
// anything other than a regular file with exactly one link. created reports
// whether this call created the file, so callers can restrict a chown to
// files that they made themselves.
func Open(path string, flag int, perm os.FileMode) (f *os.File, created bool, err error) {
	flag &^= os.O_CREATE | os.O_EXCL | os.O_TRUNC
	// O_CREATE|O_EXCL fails with EEXIST on any existing name, including a
	// (dangling) symlink, so a planted link is never followed here.
	f, err = os.OpenFile(path, flag|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, perm)
	if err == nil {
		created = true
	} else if errors.Is(err, fs.ErrExist) {
		// O_NOFOLLOW makes a symlink fail with ELOOP; O_NONBLOCK keeps a
		// planted FIFO from hanging the open (it is rejected below).
		f, err = os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, false, fmt.Errorf("open %s: %w", path, err)
		}
	} else {
		return nil, false, fmt.Errorf("create %s: %w", path, err)
	}
	if err := checkRegular(f); err != nil {
		f.Close()
		if created {
			os.Remove(path)
		}
		return nil, false, err
	}
	return f, created, nil
}

// checkRegular verifies, on the open descriptor, that f is a regular file
// with a single link.
// OpenRead opens an existing file for reading without following a symlink
// and without blocking on a FIFO; it must be a regular file with one link.
// A missing file returns an error that matches fs.ErrNotExist.
func OpenRead(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := checkRegular(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func checkRegular(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", f.Name(), err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file (%s)", f.Name(), fi.Mode().Type())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return fmt.Errorf("%s: has %d links, refusing to use it", f.Name(), st.Nlink)
	}
	return nil
}

// DirOwner returns the uid and gid of dir.
func DirOwner(dir string) (uid, gid int, ok bool) {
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

// ChownToDirOwner gives the open file f the owner of dir when the process
// runs as root and dir belongs to another user. It changes the owner through
// the descriptor, never by path, so it cannot be redirected by a link.
func ChownToDirOwner(f *os.File, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, gid, ok := DirOwner(dir)
	if !ok || uid == 0 {
		return nil
	}
	if err := f.Chown(uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", f.Name(), err)
	}
	return nil
}

// Lock is an exclusive advisory lock (flock) on a lock file that is opened
// with Open. When root creates the lock file, it is handed to the owner of
// its directory so that the service can still lock it afterwards.
type Lock struct {
	path string
	dir  string
	f    *os.File
}

// NewLock returns a lock on the file path, which lives in dir.
func NewLock(path, dir string) *Lock {
	return &Lock{path: path, dir: dir}
}

// Lock blocks until the lock is held.
func (l *Lock) Lock() error {
	if l.f != nil {
		return fmt.Errorf("lock %s: already held", l.path)
	}
	f, created, err := Open(l.path, os.O_RDONLY, 0600)
	if err != nil {
		return err
	}
	if created {
		if err := ChownToDirOwner(f, l.dir); err != nil {
			f.Close()
			return err
		}
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		return fmt.Errorf("flock %s: %w", l.path, err)
	}
	l.f = f
	return nil
}

// Unlock releases the lock. It is safe to call when the lock is not held.
func (l *Lock) Unlock() error {
	if l.f == nil {
		return nil
	}
	err := syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	if cerr := l.f.Close(); err == nil {
		err = cerr
	}
	l.f = nil
	return err
}

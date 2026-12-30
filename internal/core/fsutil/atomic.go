// Package fsutil provides private, atomic filesystem helpers for evidence and
// secret-bearing outputs. It is pure stdlib and safe for core imports.
package fsutil

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// MkdirPrivate creates dir (and parents) and tightens the leaf directory to
// 0700 where the platform enforces POSIX mode bits. Callers should use this
// only when they intend to change the permissions of an existing target
// directory; automatic output paths use mkdirAllPrivate with tightening
// disabled for pre-existing directories.
func MkdirPrivate(dir string) error {
	return mkdirAllPrivate(dir, true)
}

func mkdirAllPrivate(dir string, tightenExisting bool) error {
	if dir == "" || dir == "." {
		return nil
	}
	clean := filepath.Clean(dir)
	var missing []string
	for current := clean; ; current = filepath.Dir(current) {
		info, err := os.Stat(current)
		if err == nil {
			if !info.IsDir() {
				return fmt.Errorf("fsutil: %s is not a directory", current)
			}
			if tightenExisting && current == clean {
				return os.Chmod(clean, 0o700)
			}
			break
		}
		if !os.IsNotExist(err) {
			return err
		}
		missing = append(missing, current)
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	for i := len(missing) - 1; i >= 0; i-- {
		path := missing[i]
		if err := os.Mkdir(path, 0o700); err != nil {
			if os.IsExist(err) {
				info, statErr := os.Stat(path)
				if statErr != nil {
					return statErr
				}
				if !info.IsDir() {
					return fmt.Errorf("fsutil: %s is not a directory", path)
				}
				continue
			}
			return err
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// AtomicFile writes to a same-directory temporary 0600 file and only replaces
// dest on Commit, preventing partial or world-readable destinations.
type AtomicFile struct {
	dest string
	tmp  string
	f    *os.File
	done bool
}

// NewAtomicFile opens a private temporary file next to dest.
func NewAtomicFile(dest string) (*AtomicFile, error) {
	if dest == "" {
		return nil, fmt.Errorf("fsutil: destination path is required")
	}
	dir := filepath.Dir(dest)
	if err := mkdirAllPrivate(dir, false); err != nil {
		return nil, fmt.Errorf("fsutil: create directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".adioe-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("fsutil: create temporary file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("fsutil: chmod temporary file: %w", err)
	}
	return &AtomicFile{dest: dest, tmp: f.Name(), f: f}, nil
}

// Write writes bytes to the temporary file.
func (a *AtomicFile) Write(p []byte) (int, error) {
	if a == nil || a.f == nil || a.done {
		return 0, fmt.Errorf("fsutil: atomic file is closed")
	}
	return a.f.Write(p)
}

// Commit syncs, closes, and atomically renames the temporary file to dest.
func (a *AtomicFile) Commit() error {
	if a == nil || a.f == nil || a.done {
		return fmt.Errorf("fsutil: atomic file is closed")
	}
	a.done = true
	if err := a.f.Sync(); err != nil {
		_ = a.f.Close()
		_ = os.Remove(a.tmp)
		return fmt.Errorf("fsutil: sync: %w", err)
	}
	if err := a.f.Close(); err != nil {
		_ = os.Remove(a.tmp)
		return fmt.Errorf("fsutil: close: %w", err)
	}
	if err := os.Rename(a.tmp, a.dest); err != nil {
		_ = os.Remove(a.tmp)
		return fmt.Errorf("fsutil: rename: %w", err)
	}
	_ = os.Chmod(a.dest, 0o600)
	return nil
}

// Abort closes and removes the temporary file. It is safe to call after Commit.
func (a *AtomicFile) Abort() {
	if a == nil {
		return
	}
	if a.f != nil && !a.done {
		_ = a.f.Close()
		a.done = true
	}
	if a.tmp != "" {
		_ = os.Remove(a.tmp)
	}
}

// WriteFileAtomic0600 atomically writes data to dest with mode 0600.
func WriteFileAtomic0600(dest string, data []byte) error {
	a, err := NewAtomicFile(dest)
	if err != nil {
		return err
	}
	defer a.Abort()
	if _, err := a.Write(data); err != nil {
		return fmt.Errorf("fsutil: write: %w", err)
	}
	return a.Commit()
}

// WriteStreamAtomic0600 atomically copies r to dest with mode 0600.
func WriteStreamAtomic0600(dest string, r io.Reader) (int64, error) {
	a, err := NewAtomicFile(dest)
	if err != nil {
		return 0, err
	}
	defer a.Abort()
	n, err := io.Copy(a, r)
	if err != nil {
		return n, fmt.Errorf("fsutil: copy: %w", err)
	}
	if err := a.Commit(); err != nil {
		return n, err
	}
	return n, nil
}

// OpenPrivateAppend opens path for append after ensuring the parent directory
// is private and tightening the file mode to 0600 even for pre-existing files.
func OpenPrivateAppend(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("fsutil: path is required")
	}
	if err := mkdirAllPrivate(filepath.Dir(path), false); err != nil {
		return nil, fmt.Errorf("fsutil: create directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("fsutil: chmod %s: %w", path, err)
	}
	return f, nil
}

// SecureExistingFile tightens an existing file to 0600. Used after vendored
// save helpers that write directly to the destination.
func SecureExistingFile(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("fsutil: chmod %s: %w", path, err)
	}
	return nil
}

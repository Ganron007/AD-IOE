package workspace

import (
	"fmt"
	"os"
	"time"
)

// acquireWorkspaceLock provides a cross-process critical section using an OS
// advisory file lock. Unlike the previous mkdir-with-age-steal scheme it never
// removes an active lock based on a timestamp, so a stalled writer cannot have
// its lock stolen.
func acquireWorkspaceLock(path string) (func(), error) {
	// Recover a legacy empty lock directory left by older releases. Non-empty
	// directories are not removed: they may still be in use by an old process.
	if info, err := os.Lstat(path); err == nil && info.IsDir() {
		if entries, rerr := os.ReadDir(path); rerr == nil && len(entries) == 0 {
			_ = os.Remove(path)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open lock: %w", err)
	}
	_ = f.Chmod(0o600)
	deadline := time.Now().Add(10 * time.Second)
	for {
		ok, lerr := tryLockFile(f)
		if lerr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("audit: acquire lock: %w", lerr)
		}
		if ok {
			return func() {
				_ = unlockFile(f)
				_ = f.Close()
			}, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("audit: lock acquisition timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

package auth

import (
	"path/filepath"
	"strings"
	"sync"
)

var authDirLocks sync.Map

func authDirLockKey(dir string) string {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if abs, err := filepath.Abs(clean); err == nil && strings.TrimSpace(abs) != "" {
		clean = abs
	}
	return clean
}

func lockAuthDir(dir string) func() {
	key := authDirLockKey(dir)
	value, _ := authDirLocks.LoadOrStore(key, &sync.Mutex{})
	mu := value.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// WithAuthDirLock serializes account-limit checks and auth file writes for one
// login directory across all in-process stores and management entry points.
func WithAuthDirLock(dir string, fn func() error) error {
	if fn == nil {
		return nil
	}
	unlock := lockAuthDir(dir)
	defer unlock()
	return fn()
}

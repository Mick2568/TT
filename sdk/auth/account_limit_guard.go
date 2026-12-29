package auth

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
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

// WriteAuthFileWithinAccountLimit runs write, which stores auths at path, unless
// that adds an account to a family already at its limit. Check and write share
// one lock per login directory with every login save.
func WriteAuthFileWithinAccountLimit(ctx context.Context, cfg *config.Config, path string, auths []*coreauth.Auth, write func() error) error {
	if !slices.ContainsFunc(auths, func(auth *coreauth.Auth) bool { return coreauth.AccountLimitForAuth(cfg, auth) > 0 }) {
		return write()
	}
	dir := filepath.Dir(path)
	defer lockAuthDir(dir)()
	store := NewFileTokenStore()
	store.SetBaseDir(dir)
	existing, errList := store.List(ctx)
	if errList != nil && !os.IsNotExist(errList) {
		return fmt.Errorf("account limit check failed: %w", errList)
	}
	for _, auth := range auths {
		if errLimit := coreauth.CheckLoginAccountLimit(existing, cfg, auth); errLimit != nil {
			return errLimit
		}
	}
	return write()
}

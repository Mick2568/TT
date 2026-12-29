package management

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func configHasAccountLimit(cfg *config.Config) bool {
	return cfg != nil && (cfg.ClaudeAccountLimit > 0 || cfg.GPTAccountLimit > 0 || cfg.GeminiAccountLimit > 0)
}

func anyAccountLimitForAuths(cfg *config.Config, auths []*coreauth.Auth) bool {
	if cfg == nil {
		return false
	}
	for _, auth := range auths {
		if coreauth.AccountLimitForAuth(cfg, auth) > 0 {
			return true
		}
	}
	return false
}

func (h *Handler) withAccountLimitConfigContext(ctx context.Context) context.Context {
	if cfg := h.configSnapshot(); cfg != nil {
		return coreauth.WithAccountLimitConfig(ctx, cfg)
	}
	return ctx
}

func (h *Handler) withUploadAccountLimit(ctx context.Context, dst string, cfg *config.Config, auths []*coreauth.Auth, fn func() error) error {
	if fn == nil {
		return nil
	}
	if !anyAccountLimitForAuths(cfg, auths) {
		return fn()
	}
	return sdkAuth.WithAuthDirLock(filepath.Dir(dst), func() error {
		if errLimit := h.checkUploadAccountLimitLocked(ctx, dst, cfg, auths); errLimit != nil {
			return errLimit
		}
		return fn()
	})
}

func (h *Handler) checkUploadAccountLimitLocked(ctx context.Context, dst string, cfg *config.Config, auths []*coreauth.Auth) error {
	var candidate *coreauth.Auth
	for _, auth := range auths {
		if auth != nil {
			candidate = auth.Clone()
			break
		}
	}
	if candidate == nil {
		return nil
	}
	if candidate.Attributes == nil {
		candidate.Attributes = make(map[string]string)
	}
	if strings.TrimSpace(candidate.Attributes[coreauth.AttributePath]) == "" {
		candidate.Attributes[coreauth.AttributePath] = dst
	}
	if strings.TrimSpace(candidate.FileName) == "" {
		candidate.FileName = filepath.Base(dst)
	}
	var existing []*coreauth.Auth
	if store := h.tokenStoreWithBaseDir(); store != nil {
		listed, errList := store.List(ctx)
		if errList == nil {
			existing = listed
		} else if !os.IsNotExist(errList) {
			if h.authManager == nil {
				return errList
			}
			existing = h.authManager.List()
		}
	} else if h.authManager != nil {
		existing = h.authManager.List()
	}
	return coreauth.CheckLoginAccountLimit(existing, cfg, candidate)
}

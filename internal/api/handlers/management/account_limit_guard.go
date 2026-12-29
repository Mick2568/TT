package management

import (
	"context"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func configHasAccountLimit(cfg *config.Config) bool {
	return cfg != nil && (cfg.ClaudeAccountLimit > 0 || cfg.GPTAccountLimit > 0 || cfg.GeminiAccountLimit > 0)
}

func (h *Handler) withAccountLimitConfigContext(ctx context.Context) context.Context {
	if cfg := h.configSnapshot(); cfg != nil {
		return coreauth.WithAccountLimitConfig(ctx, cfg)
	}
	return ctx
}

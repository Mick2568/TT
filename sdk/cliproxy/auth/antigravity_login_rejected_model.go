package auth

import (
	"context"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
)

// AntigravityLoginRequiredError reports the terminal selection error for a model
// whose Antigravity routes disappeared only because every enabled account needs
// a new login. It returns nil unless every precondition holds.
func (m *Manager) AntigravityLoginRequiredError(model string) error {
	if m == nil {
		return nil
	}
	enabled := make([]*Auth, 0)
	for _, auth := range m.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			continue
		}
		if len(registry.GetGlobalRegistry().GetModelsForClient(auth.ID)) > 0 {
			return nil
		}
		if auth.Disabled || auth.Status == StatusDisabled {
			continue
		}
		enabled = append(enabled, auth)
	}
	if len(enabled) == 0 {
		return nil
	}
	now := time.Now()
	for _, auth := range enabled {
		if !isLoginRejected(auth, now) {
			return nil
		}
	}
	cfg := m.runtimeConfigSnapshot()
	if !antigravityRejectedLoginOwnsModel(enabled, cfg, model) {
		return nil
	}
	_, err := m.availableAuthsForRouteModelForRequest(context.Background(), enabled, "antigravity", model, now, false)
	if err == nil || !IsTerminalAuthError(err) {
		return nil
	}
	return err
}

func antigravityRejectedLoginOwnsModel(auths []*Auth, cfg *config.Config, model string) bool {
	requested := strings.TrimSpace(model)
	if requested == "" {
		return false
	}
	base := strings.TrimSpace(thinking.ParseSuffix(requested).ModelName)
	if base == "" {
		base = requested
	}
	candidates := []string{base}
	for _, auth := range auths {
		if rest, ok := trimAntigravityModelPrefix(base, auth.Prefix); ok && rest != "" {
			candidates = append(candidates, rest)
		}
	}
	if rest, ok := trimAntigravityModelPrefix(base, "antigravity"); ok && rest != "" {
		candidates = append(candidates, rest)
	}
	builtin := antigravityBuiltinModelSet()
	ownedIDs := make([]string, 0, len(candidates)*2)
	for _, candidate := range candidates {
		ownedIDs = append(ownedIDs, candidate)
		for _, auth := range auths {
			aliases := antigravityModelAliases(auth, cfg)
			res, matched := resolveUpstreamModelFromAliases(aliases, candidate)
			if !matched || strings.TrimSpace(res.UpstreamModel) == "" {
				continue
			}
			target := strings.TrimSpace(thinking.ParseSuffix(res.UpstreamModel).ModelName)
			if target == "" {
				target = strings.TrimSpace(res.UpstreamModel)
			}
			ownedIDs = append(ownedIDs, target)
		}
	}
	owned := false
	for _, id := range ownedIDs {
		key := strings.ToLower(strings.TrimSpace(id))
		if strings.HasPrefix(key, "gemini-") || builtin[key] {
			owned = true
			break
		}
	}
	if !owned {
		return false
	}
	for _, auth := range auths {
		if !antigravityRejectedModelExcluded(auth, cfg, ownedIDs...) {
			return true
		}
	}
	return false
}

func trimAntigravityModelPrefix(model, prefix string) (string, bool) {
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	if prefix == "" {
		return "", false
	}
	needle := prefix + "/"
	if len(model) <= len(needle) || !strings.EqualFold(model[:len(needle)], needle) {
		return "", false
	}
	return model[len(needle):], true
}

func antigravityBuiltinModelSet() map[string]bool {
	models := registry.GetAntigravityModels()
	set := make(map[string]bool, len(models)*2)
	for _, model := range models {
		if model == nil {
			continue
		}
		for _, id := range []string{model.ID, model.Name} {
			if key := strings.ToLower(strings.TrimSpace(id)); key != "" {
				set[key] = true
			}
		}
	}
	return set
}

func antigravityModelAliases(auth *Auth, cfg *config.Config) []config.OAuthModelAlias {
	if auth == nil {
		return nil
	}
	var global []config.OAuthModelAlias
	if cfg != nil {
		global = cfg.OAuthModelAlias["antigravity"]
	}
	return OAuthModelAliasesForAuth(auth.Attributes, global)
}

// antigravityRejectedModelExcluded mirrors model registration: an account's own
// exclusions replace the global ones.
func antigravityRejectedModelExcluded(auth *Auth, cfg *config.Config, ids ...string) bool {
	var patterns []string
	if value := strings.TrimSpace(auth.Attributes["excluded_models"]); value != "" {
		patterns = strings.Split(value, ",")
	} else if cfg != nil {
		patterns = cfg.OAuthExcludedModels["antigravity"]
	}
	for _, id := range ids {
		if AntigravityModelExcluded(id, patterns) {
			return true
		}
	}
	return false
}

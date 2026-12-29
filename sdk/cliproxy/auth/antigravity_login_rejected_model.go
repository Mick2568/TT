package auth

import (
	"context"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravitycatalog"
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
	now := time.Now()
	var rejected []*Auth
	for _, id := range m.IDsByProvider("antigravity") {
		auth, ok := m.GetByID(id)
		if !ok || auth == nil {
			continue
		}
		if len(registry.GetGlobalRegistry().GetModelsForClient(id)) > 0 {
			return nil
		}
		if auth.Disabled || auth.Status == StatusDisabled {
			continue
		}
		if !isLoginRejected(auth, now) {
			return nil
		}
		rejected = append(rejected, auth)
	}
	if len(rejected) == 0 || !m.antigravityAccountsOfferModel(rejected, m.runtimeConfigSnapshot(), model) {
		return nil
	}
	_, err := m.availableAuthsForRouteModelForRequest(context.Background(), rejected, "antigravity", model, now, false)
	if err == nil || !IsTerminalAuthError(err) {
		return nil
	}
	return err
}

// antigravityAccountsOfferModel matches against the built-in catalog, the only
// one known without a login. Misspelled names must stay unknown models.
func (m *Manager) antigravityAccountsOfferModel(auths []*Auth, cfg *config.Config, model string) bool {
	builtin := make(map[string]bool)
	for _, info := range registry.GetAntigravityModels() {
		if info != nil {
			id := strings.ToLower(strings.TrimSpace(info.ID))
			builtin[id], builtin[antigravityModelFamily(id)] = true, true
		}
	}
	for _, auth := range auths {
		id := strings.ToLower(strings.TrimSpace(thinking.ParseSuffix(m.selectionModelForAuth(auth, model)).ModelName))
		if id != "" && (builtin[id] || builtin[antigravityModelFamily(id)]) &&
			!AntigravityModelExcluded(id, AntigravityExcludedModels(auth, cfg)) {
			return true
		}
	}
	return false
}

// antigravityModelFamily drops a trailing thinking level, such as "-high".
func antigravityModelFamily(id string) string {
	if end := strings.LastIndexByte(id, '-'); end > 0 {
		if level := id[end+1:]; level != "" && antigravitycatalog.NormalizeThinkingLevelString(level) == level {
			return id[:end]
		}
	}
	return id
}

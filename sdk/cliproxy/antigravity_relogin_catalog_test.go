package cliproxy

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	reloginAuthID = "antigravity.json"
	reloginModel  = "gemini-3-flash"
)

type reloginHarness struct {
	*realServiceHarness
	metadata map[string]any
	release  func()
}

// startReloginWithPendingCatalog serves one account, then replaces its login file
// while the provider withholds the catalog of the new login.
func startReloginWithPendingCatalog(t *testing.T, change func(map[string]any)) *reloginHarness {
	t.Helper()
	metadata := authMetadata(t, "antigravity", "first-login", false)
	metadata["email"] = "owner@example.com"
	backend := newFakeAuthUpstream()
	backend.catalogModels = []string{reloginModel, "gemini-4-neon"}
	h := &reloginHarness{
		realServiceHarness: startRealService(t, backend, map[string]map[string]any{reloginAuthID: metadata}, nil, nil),
		metadata:           metadata,
	}
	h.waitFor("first catalog", func() bool { return h.serves(reloginModel) && h.serves("gemini-4-neon") })
	h.svc.WaitAntigravityProbes()

	gate := make(chan struct{})
	var once sync.Once
	h.release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(h.release)
	backend.mu.Lock()
	backend.catalogGate = gate
	calls := backend.catalogCalls
	backend.mu.Unlock()

	metadata["refresh_token"] = "second-login"
	metadata["access_token"] = "access-second-login"
	if change != nil {
		change(metadata)
	}
	writeAuthMetadata(t, h.authDir, reloginAuthID, metadata)
	h.waitFor("catalog request for the new login", func() bool {
		backend.mu.Lock()
		defer backend.mu.Unlock()
		return backend.catalogCalls > calls
	})
	return h
}

func (h *reloginHarness) serves(model string) bool {
	return registry.GetGlobalRegistry().ClientSupportsModel(reloginAuthID, model)
}

func (h *reloginHarness) clientModels() []string {
	var ids []string
	for _, info := range registry.GetGlobalRegistry().GetModelsForClient(reloginAuthID) {
		ids = append(ids, info.ID)
	}
	slices.Sort(ids)
	return ids
}

func (h *reloginHarness) inferenceLogins() []string {
	h.backend.mu.Lock()
	defer h.backend.mu.Unlock()
	used := slices.Clone(h.backend.inferenceAuth)
	slices.Sort(used)
	return slices.Compact(used)
}

func (h *reloginHarness) setCatalog(status int, models ...string) {
	h.backend.mu.Lock()
	defer h.backend.mu.Unlock()
	h.backend.catalogStatus, h.backend.catalogModels = status, models
}

func TestAntigravityReloginKeepsServingUntilNewCatalogArrives(t *testing.T) {
	h := startReloginWithPendingCatalog(t, nil)
	h.assertAllInterfaces(t, reloginModel, http.StatusOK, "")
	if used := h.inferenceLogins(); !slices.Equal(used, []string{"Bearer access-second-login"}) {
		t.Fatalf("requests used %q, want only the new login", used)
	}

	h.setCatalog(http.StatusOK, reloginModel)
	h.release()
	h.waitFor("new catalog to replace the old one", func() bool { return !h.serves("gemini-4-neon") })
	if !h.serves(reloginModel) {
		t.Fatalf("models after the new catalog = %v", h.clientModels())
	}
}

func TestAntigravityReloginAppliesNewExclusionsWhileCatalogIsPending(t *testing.T) {
	h := startReloginWithPendingCatalog(t, func(metadata map[string]any) {
		metadata["excluded_models"] = []string{"gemini-4-neon"}
	})
	if !h.serves(reloginModel) || h.serves("gemini-4-neon") {
		t.Fatalf("models = %v, want %s without the excluded model", h.clientModels(), reloginModel)
	}
}

func TestAntigravityReloginWithdrawsOldModelsWhenNewCatalogFails(t *testing.T) {
	h := startReloginWithPendingCatalog(t, nil)
	h.setCatalog(http.StatusInternalServerError)
	h.release()
	h.waitFor("old models to be withdrawn", func() bool { return len(h.clientModels()) == 0 })
}

func TestAntigravityOtherAccountInSameFileDoesNotInheritModels(t *testing.T) {
	for name, email := range map[string]any{"different email": "someone-else@example.com", "no email": nil} {
		t.Run(name, func(t *testing.T) {
			h := startReloginWithPendingCatalog(t, func(metadata map[string]any) { metadata["email"] = email })
			if models := h.clientModels(); len(models) != 0 {
				t.Fatalf("models = %v, want none until this account's catalog arrives", models)
			}
		})
	}
}

func TestAntigravityReloginStillRemovesDisabledOrDeletedAccount(t *testing.T) {
	for name, remove := range map[string]func(*testing.T, *reloginHarness){
		"disabled": func(t *testing.T, h *reloginHarness) {
			h.metadata["disabled"] = true
			writeAuthMetadata(t, h.authDir, reloginAuthID, h.metadata)
		},
		"deleted": func(t *testing.T, h *reloginHarness) {
			if err := os.Remove(filepath.Join(h.authDir, reloginAuthID)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := startReloginWithPendingCatalog(t, nil)
			if !h.serves(reloginModel) {
				t.Fatal("models were already gone before the account was removed")
			}
			remove(t, h)
			h.waitFor("models to be removed", func() bool { return len(h.clientModels()) == 0 })
			h.release()
			h.svc.WaitAntigravityProbes()
			if models := h.clientModels(); len(models) != 0 {
				t.Fatalf("late catalog restored %v", models)
			}
		})
	}
}

// Lazy discovery has no background refresh to replace a retained catalog. The
// next request fetches the new one instead and waits for it.
func TestAntigravityLazyReloginFetchesNewCatalogOnRequest(t *testing.T) {
	metadata := authMetadata(t, "antigravity", "first-login", false)
	metadata["email"] = "owner@example.com"
	backend := newFakeAuthUpstream()
	backend.catalogModels = []string{reloginModel, "gemini-4-neon"}
	h := &reloginHarness{realServiceHarness: startRealService(t, backend, map[string]map[string]any{reloginAuthID: metadata}, func(cfg *config.Config) {
		cfg.Antigravity.RefreshMode = "lazy"
	}, nil), metadata: metadata}
	// A discovery that overlaps the file being loaded is discarded, so each step
	// waits for loading to settle before it checks the result.
	h.waitFor("first login to serve", func() bool { return h.chat(reloginModel).status == http.StatusOK && h.serves("gemini-4-neon") })
	h.svc.WaitAntigravityProbes()

	h.setCatalog(http.StatusOK, reloginModel)
	metadata["refresh_token"], metadata["access_token"] = "second-login", "access-second-login"
	writeAuthMetadata(t, h.authDir, reloginAuthID, metadata)
	h.waitFor("new login to load", func() bool {
		auth, ok := h.svc.coreManager.GetByID(reloginAuthID)
		return ok && coreauth.AntigravityAccessToken(auth) == "access-second-login" && !h.serves("gemini-4-neon")
	})
	h.waitFor("second login to serve", func() bool { return h.chat(reloginModel).status == http.StatusOK && h.serves(reloginModel) })
	if h.serves("gemini-4-neon") {
		t.Fatalf("models after the second login = %v, want only its own catalog", h.clientModels())
	}
}

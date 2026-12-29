package cliproxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	h.waitForCatalogWork()

	gate := make(chan struct{})
	var once sync.Once
	h.release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(h.release)
	backend.mu.Lock()
	backend.catalogGate = gate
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
		return slices.Contains(backend.catalogAuth, "Bearer access-second-login")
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
			h.waitForCatalogWork()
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
	h.waitForCatalogWork()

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

type routeSwitch struct {
	svc      *Service
	auth     *coreauth.Auth
	oldEpoch uint64
	// refuse makes the new route fail at once; otherwise its catalog never arrives.
	refuse atomic.Bool
	// pending receives each catalog request the new route is holding.
	pending chan struct{}
}

// startRouteSwitch serves one account from its first route, then moves the same
// account to a second route whose catalog has not been fetched yet.
func startRouteSwitch(t *testing.T, change func(*coreauth.Auth)) *routeSwitch {
	t.Helper()
	resetAntigravityCapabilityCache()
	t.Setenv("USE_AICODE", "")
	t.Setenv("AICODE_ENDPOINT_URL", "")
	r := &routeSwitch{pending: make(chan struct{}, 8)}

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"models":{%q:{"model":"MODEL_PLACEHOLDER_M18"}}}`, reloginModel)
	}))
	gate := make(chan struct{})
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !r.refuse.Load() {
			r.pending <- struct{}{}
			<-gate
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))

	manager := coreauth.NewManager(nil, nil, nil)
	r.svc = &Service{cfg: &config.Config{}, coreManager: manager}
	auth := antigravityTestAuth("route-switch", first.URL)
	auth.Metadata["refresh_token"] = "route-switch-login"
	auth.Metadata["email"] = "owner@example.com"
	if change != nil {
		change(auth)
	}
	registered, err := manager.Register(t.Context(), auth)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		close(gate)
		r.svc.WaitAntigravityProbes()
		second.Close()
		first.Close()
		registry.GetGlobalRegistry().UnregisterClient(registered.ID)
		resetAntigravityCapabilityCache()
	})
	r.svc.registerModelsForAuth(t.Context(), registered)
	r.svc.WaitAntigravityProbes()
	if !registry.GetGlobalRegistry().ClientSupportsModel(registered.ID, reloginModel) {
		t.Fatal("first route did not publish its catalog")
	}
	r.oldEpoch = registry.GetGlobalRegistry().ClientRegistrationEpoch(registered.ID)

	latest, _ := manager.GetByID(registered.ID)
	moved := latest.Clone()
	moved.Attributes["base_url"] = second.URL
	if r.auth, err = manager.Update(t.Context(), moved); err != nil {
		t.Fatal(err)
	}
	return r
}

// servesAfterReload loads the login again and reports whether the old model is
// served while the new route holds its catalog request.
func (r *routeSwitch) servesAfterReload(t *testing.T) bool {
	t.Helper()
	r.svc.registerModelsForAuth(t.Context(), r.auth)
	select {
	case <-r.pending:
	case <-time.After(10 * time.Second):
		t.Fatal("the reload did not request the catalog of the new route")
	}
	return registry.GetGlobalRegistry().ClientSupportsModel(r.auth.ID, reloginModel)
}

// Only an OAuth email identifies the account behind a login. An API key does not,
// so its models wait for the catalog of the new route.
func TestAntigravityRouteChangeKeepsModelsOnlyForKnownOAuthAccount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*coreauth.Auth)
		want   bool
	}{
		{name: "oauth", want: true},
		{name: "api key", want: false, change: func(auth *coreauth.Auth) {
			auth.Attributes[coreauth.AttributeAuthKind] = coreauth.AuthKindAPIKey
			auth.Attributes[coreauth.AttributeAPIKey] = "test-key"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := startRouteSwitch(t, tc.change)
			if got := r.servesAfterReload(t); got != tc.want {
				t.Fatalf("old model served while the new catalog is pending = %v, want %v", got, tc.want)
			}
		})
	}
}

// Once the new route has failed, the old models are due for removal. Loading the
// login again before that removal lands must not bring them back.
func TestAntigravityReloadDoesNotReviveModelsWaitingToBeRevoked(t *testing.T) {
	r := startRouteSwitch(t, nil)
	reg := registry.GetGlobalRegistry()

	// A concurrent registration makes the removal miss, so it stays owed.
	reg.RegisterClient(r.auth.ID, "antigravity", reg.GetModelsForClient(r.auth.ID))
	r.refuse.Store(true)
	r.svc.probeAndRegisterAntigravityModels(t.Context(), r.auth, "antigravity", r.auth.RegistrationEpoch, r.oldEpoch)
	if !reg.ClientSupportsModel(r.auth.ID, reloginModel) {
		t.Fatal("the removal was meant to miss")
	}

	// End the failure backoff and let the next catalog request hang, so only the
	// reload decides what is served.
	r.refuse.Store(false)
	antigravityCapabilityMu.Lock()
	clear(antigravityAuthFailureCache)
	antigravityCapabilityMu.Unlock()
	if r.servesAfterReload(t) {
		t.Fatal("reload brought back models that were waiting to be revoked")
	}
}

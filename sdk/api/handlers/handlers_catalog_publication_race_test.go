package handlers

import (
	"net/http"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// A refused login answers 503 both before and after its catalog is published, so
// no request may see "unknown model" while the publication happens. Each round
// publishes once under a tight request loop; unfixed code fails within a few rounds.
func TestRefusedLoginNeverReportsUnknownModelWhileCatalogIsPublished(t *testing.T) {
	const (
		authID = "catalog-publication-race.json"
		model  = "gemini-3-flash"
		rounds = 2000
	)
	manager := coreauth.NewManager(nil, nil, nil)
	_, err := manager.Register(t.Context(), &coreauth.Auth{
		ID:       authID,
		Provider: "antigravity",
		Metadata: map[string]any{
			"type":          "antigravity",
			"access_token":  "expired-access",
			"refresh_token": "refused-refresh",
			"expired":       time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		},
		Status:               coreauth.StatusError,
		Unavailable:          true,
		RequiresSignIn:       true,
		RejectedRefreshToken: "refused-refresh",
		RefreshError:         &coreauth.Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: http.StatusBadRequest},
		LastError:            &coreauth.Error{Code: "unauthorized", Message: "unauthorized", HTTPStatus: http.StatusUnauthorized},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := registry.GetGlobalRegistry()
	t.Cleanup(func() { reg.UnregisterClient(authID) })
	handler := &BaseAPIHandler{AuthManager: manager}
	resolve := func() ([]string, int) {
		providers, _, errMsg := handler.providersForExecution(model, model, false, modelRouteDecision{}, modelExecutionOptions{}, t.Context())
		if errMsg != nil {
			return nil, errMsg.StatusCode
		}
		return providers, 0
	}

	if _, status := resolve(); status != http.StatusServiceUnavailable {
		t.Fatalf("status before publication = %d, want 503", status)
	}
	for round := range rounds {
		reg.UnregisterClient(authID)
		start := make(chan struct{})
		go func() {
			<-start
			for range round % 64 {
				runtime.Gosched()
			}
			reg.RegisterClient(authID, "antigravity", []*registry.ModelInfo{{ID: model}})
		}()
		close(start)
		for {
			providers, status := resolve()
			if slices.Equal(providers, []string{"antigravity"}) {
				break
			}
			if status != http.StatusServiceUnavailable {
				t.Fatalf("round %d: status = %d providers = %v while the catalog was published, want 503", round, status, providers)
			}
		}
	}
}

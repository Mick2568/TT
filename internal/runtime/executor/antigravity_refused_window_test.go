package executor

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// Inside the refresh window every request needs a refresh, so a refused login is
// reported as such at once instead of as a temporary failure.
func TestAntigravityRefusedLoginStopsInsideRefreshWindow(t *testing.T) {
	cfg := &config.Config{}
	m := cliproxyauth.NewManager(nil, nil, nil)
	m.SetConfig(cfg)
	m.RegisterExecutor(NewAntigravityExecutor(cfg))
	a := &cliproxyauth.Auth{
		ID: "refused-window", Provider: "antigravity", Status: cliproxyauth.StatusActive,
		Attributes: map[string]string{"base_url": "http://127.0.0.1:1"},
		Metadata: map[string]any{
			"type": "antigravity", "access_token": "still-valid", "refresh_token": "refused",
			"project_id": "p", "expired": time.Now().Add(3 * time.Minute).UTC().Format(time.RFC3339),
		},
	}
	cliproxyauth.ApplyCredentialRefreshFailure(a, &cliproxyauth.Error{HTTPStatus: http.StatusBadRequest,
		Message: `token refresh failed with status 400: {"error":"invalid_grant","error_description":"Bad Request"}`},
		time.Now(), cliproxyauth.RefreshFailureOptions{})
	if _, err := m.Register(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	const model = "gemini-3-pro-preview"
	registry.GetGlobalRegistry().RegisterClient(a.ID, "antigravity", []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(a.ID) })
	for i := range 2 {
		_, errExec := m.Execute(context.Background(), []string{"antigravity"}, cliproxyexecutor.Request{
			Model: model, Payload: []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"hi"}]}`),
		}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAI})
		if !cliproxyauth.IsTerminalAuthError(errExec) {
			t.Fatalf("request %d = %v, want a rejected login", i+1, errExec)
		}
		if got := m.FamilyHealth(context.Background(), cliproxyauth.FamilyGemini, time.Now(), cfg, nil); got.Reason != cliproxyauth.HealthReasonLoginRequired {
			t.Fatalf("health after request %d = %+v", i+1, got)
		}
	}
}

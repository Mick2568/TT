package executor

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

type loginTransport func(*http.Request) (int, string)

func (f loginTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := f(r)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// askOnce sends one request through the real executor and returns the login afterwards.
func askOnce(t *testing.T, executor cliproxyauth.ProviderExecutor, model string, format sdktranslator.Format, payload string, expires time.Duration, transport loginTransport) *cliproxyauth.Auth {
	t.Helper()
	manager := cliproxyauth.NewManager(nil, nil, nil)
	t.Cleanup(manager.StopAutoRefresh)
	manager.RegisterExecutor(executor)
	provider := executor.Identifier()
	id := "login-status-" + provider
	if _, err := manager.Register(context.Background(), &cliproxyauth.Auth{ID: id, Provider: provider, Status: cliproxyauth.StatusActive, Metadata: map[string]any{
		"type": provider, "access_token": "sk-ant-oat01-fake", "refresh_token": "fake-refresh", "project_id": "p",
		"expired": time.Now().Add(expires).Format(time.RFC3339),
	}}); err != nil {
		t.Fatal(err)
	}
	registry.GetGlobalRegistry().RegisterClient(id, provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(transport))
	if _, err := manager.Execute(ctx, []string{provider}, cliproxyexecutor.Request{Model: model, Payload: []byte(payload)}, cliproxyexecutor.Options{SourceFormat: format}); err == nil {
		t.Fatal("the rejected login served a request")
	}
	auth, _ := manager.GetByID(id)
	return auth
}

// The account lookup before the first request fails with an error of our own.
func TestClaudeAccountLookup401RejectsTheToken(t *testing.T) {
	auth := askOnce(t, NewClaudeExecutor(&config.Config{}), "claude-lookup", sdktranslator.FormatClaude,
		`{"model":"claude-lookup","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`, time.Hour,
		func(r *http.Request) (int, string) {
			if !strings.HasSuffix(r.URL.Path, "/profile") {
				t.Errorf("unexpected call to %s", r.URL.Path)
			}
			return http.StatusUnauthorized, `{"error":{"type":"authentication_error"}}`
		})
	if auth.RejectedAccessToken == "" {
		t.Error("a 401 from the account lookup does not reject the token, so nothing renews it")
	}
}

func TestAntigravityInvalidGrantCoolsTheLoginAtOnce(t *testing.T) {
	auth := askOnce(t, NewAntigravityExecutor(&config.Config{}), "gemini-3-flash", sdktranslator.FormatGemini,
		`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`, 40*time.Second,
		func(*http.Request) (int, string) {
			return http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Bad Request"}`
		})
	if !auth.Unavailable {
		t.Error("the first refused renewal did not cool the login")
	}
}

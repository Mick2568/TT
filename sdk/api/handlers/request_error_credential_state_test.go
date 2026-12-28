package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// refreshRecorder replaces the token exchange, so no test reaches a real login service.
type refreshRecorder struct {
	calls int
	err   error
}

func (r *refreshRecorder) refresh(auth *coreauth.Auth) (*coreauth.Auth, error) {
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	auth.Metadata["access_token"] = fmt.Sprintf("renewed-%d", r.calls)
	return auth, nil
}

type claudeWithFakeRefresh struct {
	*executor.ClaudeExecutor
	*refreshRecorder
}

func (e claudeWithFakeRefresh) Refresh(_ context.Context, a *coreauth.Auth) (*coreauth.Auth, error) {
	return e.refresh(a)
}

type codexWithFakeRefresh struct {
	*executor.CodexExecutor
	*refreshRecorder
}

func (e codexWithFakeRefresh) Refresh(_ context.Context, a *coreauth.Auth) (*coreauth.Auth, error) {
	return e.refresh(a)
}

type antigravityWithFakeRefresh struct {
	*executor.AntigravityExecutor
	*refreshRecorder
}

func (e antigravityWithFakeRefresh) Refresh(_ context.Context, a *coreauth.Auth) (*coreauth.Auth, error) {
	return e.refresh(a)
}

// fakeProviderServer answers every provider and also serves as the outbound
// proxy: plain HTTP lands here whatever its host, and HTTPS tunnels are refused.
func fakeProviderServer(t *testing.T, status int, errorBody func(provider string) string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		provider := "claude"
		if strings.Contains(r.URL.Path, "v1internal") {
			provider = "antigravity"
		} else if strings.HasSuffix(r.URL.Path, "/responses") {
			provider = "codex"
		}
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "POISON") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, errorBody(provider))
			return
		}
		switch provider {
		case "antigravity":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"ok\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":1,\"candidatesTokenCount\":1,\"totalTokenCount\":2}}}\n\n")
		case "codex":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":1,\"output_tokens\":1,\"total_tokens\":2}}}\n\n")
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"m","type":"message","role":"assistant","content":[],"model":"m","stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// customerErrorBody is a real 400 whose message repeats what the customer sent.
func customerErrorBody(text string) func(string) string {
	return func(provider string) string {
		quoted, _ := json.Marshal(text + ": Extra inputs are not permitted")
		switch provider {
		case "antigravity":
			return `{"error":{"code":400,"status":"INVALID_ARGUMENT","message":` + string(quoted) + `}}`
		case "codex":
			return `{"error":{"type":"invalid_request_error","code":"invalid_value","message":` + string(quoted) + `}}`
		default:
			return `{"type":"error","error":{"type":"invalid_request_error","message":` + string(quoted) + `}}`
		}
	}
}

type credentialProbe struct {
	manager *coreauth.Manager
	handler *BaseAPIHandler
	refresh *refreshRecorder
	model   string
	authID  string
}

func newCredentialProbe(t *testing.T, provider string, server *httptest.Server) *credentialProbe {
	t.Helper()
	cfg := &config.Config{}
	cfg.ProxyURL = server.URL
	id := strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	probe := &credentialProbe{refresh: &refreshRecorder{}, model: "model-" + id, authID: id}
	probe.manager = coreauth.NewManager(nil, nil, nil)
	t.Cleanup(probe.manager.StopAutoRefresh)
	switch provider {
	case "claude":
		probe.manager.RegisterExecutor(claudeWithFakeRefresh{executor.NewClaudeExecutor(cfg), probe.refresh})
	case "codex":
		probe.manager.RegisterExecutor(codexWithFakeRefresh{executor.NewCodexExecutor(cfg), probe.refresh})
	case "antigravity":
		probe.model = "gemini-3-flash"
		probe.manager.RegisterExecutor(antigravityWithFakeRefresh{executor.NewAntigravityExecutor(cfg), probe.refresh})
	}
	auth := &coreauth.Auth{
		ID: id, Provider: provider, Status: coreauth.StatusActive,
		Attributes: map[string]string{"base_url": server.URL},
		Metadata: map[string]any{
			"access_token": "fake-access", "refresh_token": "fake-refresh", "project_id": "fake-project",
			"account_uuid": "11111111-1111-1111-1111-111111111111", "expired": time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
	if _, err := probe.manager.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	registry.GetGlobalRegistry().RegisterClient(id, provider, []*registry.ModelInfo{{ID: probe.model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	probe.handler = NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, probe.manager)
	return probe
}

func (p *credentialProbe) ask(content string) (int, string) {
	payload := fmt.Sprintf(`{"model":%q,"max_tokens":5,"messages":[{"role":"user","content":%q}]}`, p.model, content)
	_, _, failure := p.handler.ExecuteWithAuthManager(context.Background(), "claude", p.model, []byte(payload), "")
	if failure == nil {
		return http.StatusOK, ""
	}
	return failure.StatusCode, failure.Error.Error()
}

func TestCustomerErrorTextDoesNotChangeTheCredential(t *testing.T) {
	for _, text := range []string{
		"harmless",
		"invalid_grant",
		"invalid_grant: unauthorized",
		"value (401)",
		"status 401",
		"401 unauthorized",
		"refresh_token_reused invalid or expired token",
		`token refresh failed with status 400: {"error":"invalid_grant"}`,
		`token refresh failed with status 401: {"error":"invalid_grant"}`,
	} {
		for _, provider := range []string{"claude", "codex", "antigravity"} {
			t.Run(provider+"/"+text, func(t *testing.T) {
				probe := newCredentialProbe(t, provider, fakeProviderServer(t, http.StatusBadRequest, customerErrorBody(text)))
				probe.refresh.err = errors.New("refresh must not run")
				for range 3 {
					if status, message := probe.ask("POISON"); status != http.StatusBadRequest {
						t.Errorf("customer request = %d %s, want its own 400", status, message)
					}
				}
				if probe.refresh.calls != 0 {
					t.Errorf("customer text renewed the login %d times", probe.refresh.calls)
				}
				if status, message := probe.ask("hello"); status != http.StatusOK {
					t.Errorf("next customer = %d %s, want 200", status, message)
				}
				auth, _ := probe.manager.GetByID(probe.authID)
				if auth.RejectedAccessToken != "" || auth.Unavailable {
					t.Errorf("credential changed: rejected=%t unavailable=%t", auth.RejectedAccessToken != "", auth.Unavailable)
				}
			})
		}
	}
}

// The structured signals must keep working.
func TestProviderCredentialErrorsStillChangeTheCredential(t *testing.T) {
	for _, provider := range []string{"claude", "codex", "antigravity"} {
		t.Run(provider+"/real 401", func(t *testing.T) {
			server := fakeProviderServer(t, http.StatusUnauthorized, func(string) string {
				return `{"error":{"code":401,"status":"UNAUTHENTICATED","type":"authentication_error","message":"session ended"}}`
			})
			probe := newCredentialProbe(t, provider, server)
			probe.ask("POISON")
			// Antigravity renews inside its own executor, so only the mark is visible there.
			if auth, _ := probe.manager.GetByID(probe.authID); probe.refresh.calls != 1 && auth.RejectedAccessToken == "" {
				t.Error("a real 401 no longer rejects the token")
			}
		})
		t.Run(provider+"/structured invalid_grant", func(t *testing.T) {
			server := fakeProviderServer(t, http.StatusBadRequest, func(string) string {
				return `{"error":"invalid_grant","error_description":"Bad Request"}`
			})
			probe := newCredentialProbe(t, provider, server)
			probe.ask("POISON")
			if status, _ := probe.ask("hello"); status == http.StatusOK {
				t.Error("a structured invalid_grant no longer cools the login")
			}
		})
	}
}

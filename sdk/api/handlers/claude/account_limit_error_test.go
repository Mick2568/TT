package claude_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/openai"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

type accountLimitReplyExecutor struct {
	provider string
	calls    int
}

func (e *accountLimitReplyExecutor) Identifier() string { return e.provider }
func (e *accountLimitReplyExecutor) Execute(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	e.calls++
	return coreexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
}
func (e *accountLimitReplyExecutor) ExecuteStream(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	e.calls++
	chunks := make(chan coreexecutor.StreamChunk, 1)
	chunks <- coreexecutor.StreamChunk{Payload: []byte("data: {}\n\n")}
	close(chunks)
	return &coreexecutor.StreamResult{Chunks: chunks}, nil
}
func (e *accountLimitReplyExecutor) Refresh(context.Context, *coreauth.Auth) (*coreauth.Auth, error) {
	return nil, nil
}
func (e *accountLimitReplyExecutor) CountTokens(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	e.calls++
	return coreexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
}
func (e *accountLimitReplyExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func askEveryInterfaceWithConfig(t *testing.T, cfg *config.Config, provider string, auths ...*coreauth.Auth) map[string]loginReply {
	t.Helper()
	replies := make(map[string]loginReply)
	for label, selector := range map[string]coreauth.Selector{"scheduler": &coreauth.RoundRobinSelector{}, "legacy": coreauth.NewSessionAffinitySelector(&coreauth.RoundRobinSelector{})} {
		gin.SetMode(gin.TestMode)
		model := "account-limit-" + strings.ReplaceAll(t.Name(), "/", "-")
		manager := coreauth.NewManager(nil, selector, nil)
		executor := &accountLimitReplyExecutor{provider: provider}
		manager.RegisterExecutor(executor)
		manager.SetConfig(cfg)
		t.Cleanup(manager.StopAutoRefresh)
		for _, auth := range auths {
			if _, err := manager.Register(context.Background(), auth.Clone()); err != nil {
				t.Fatal(err)
			}
			registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
			id := auth.ID
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
		}
		handlersBase := handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager)
		router := gin.New()
		router.POST("/v1/messages", claude.NewClaudeCodeAPIHandler(handlersBase).ClaudeMessages)
		router.POST("/v1/chat/completions", openai.NewOpenAIAPIHandler(handlersBase).ChatCompletions)
		router.POST("/v1/responses", openai.NewOpenAIResponsesAPIHandler(handlersBase).Responses)
		for _, path := range []string{"/v1/messages", "/v1/chat/completions", "/v1/responses"} {
			for _, stream := range []bool{false, true} {
				body := fmt.Sprintf(`{"model":%q,"max_tokens":8,"stream":%t,"input":"hi","messages":[{"role":"user","content":"hi"}]}`, model, stream)
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				executor.calls = 0
				router.ServeHTTP(rec, req)
				raw := rec.Body.Bytes()
				replies[fmt.Sprintf("%s %s stream=%t", label, path, stream)] = loginReply{
					status:  rec.Code,
					kind:    ojson.GetBytesNoCopy(raw, "error.type").String(),
					code:    ojson.GetBytesNoCopy(raw, "error.code").String(),
					message: ojson.GetBytesNoCopy(raw, "error.message").String(),
					calls:   executor.calls,
				}
			}
		}
	}
	return replies
}

func TestAccountLimitExceededReturns503OnEveryInterface(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra", "codex"} {
		t.Run(provider, func(t *testing.T) {
			cfg := &config.Config{ClaudeAccountLimit: 1, GPTAccountLimit: 1, GeminiAccountLimit: 1}
			a := liveLogin("limit-a-"+provider+".json", provider)
			b := liveLogin("limit-b-"+provider+".json", provider)
			a.Metadata["access_token"] = "live-" + provider
			b.Metadata["access_token"] = "live-" + provider
			a.Metadata["account_id"] = "account-a"
			b.Metadata["account_id"] = "account-b"
			a.Metadata["organization_uuid"], a.Metadata["account_uuid"] = "org-a", "acct-a"
			b.Metadata["organization_uuid"], b.Metadata["account_uuid"] = "org-b", "acct-b"
			for name, got := range askEveryInterfaceWithConfig(t, cfg, provider, a, b) {
				if got.status != http.StatusServiceUnavailable || got.code != "account_limit_exceeded" || got.calls != 0 {
					t.Errorf("%s = %+v, want 503 account_limit_exceeded without upstream calls", name, got)
				}
				if got.code == loginRejectedCode {
					t.Errorf("%s must not report %s", name, loginRejectedCode)
				}
			}
		})
	}
}

func TestAccountLimitExceededHealthyFamilyStillWorks(t *testing.T) {
	cfg := &config.Config{ClaudeAccountLimit: 1}
	codex := liveLogin("limit-codex-only.json", "codex")
	codex.Metadata["access_token"] = "live-codex"
	codex.Metadata["account_id"] = "ws-user"
	replies := askEveryInterfaceWithConfig(t, cfg, "codex", codex)
	for name, got := range replies {
		if got.status == http.StatusServiceUnavailable && got.code == "account_limit_exceeded" {
			t.Errorf("%s = %+v, codex must not be blocked by claude limit", name, got)
		}
		if got.calls != 1 {
			t.Errorf("%s calls = %d, want 1", name, got.calls)
		}
	}
}

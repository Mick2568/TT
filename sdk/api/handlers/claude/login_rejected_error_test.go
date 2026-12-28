package claude_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/openai"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

const loginRejectedCode = "upstream_authentication_required"

type loginExecutor struct {
	provider string
	calls    int
}

func (e *loginExecutor) Identifier() string { return e.provider }
func (e *loginExecutor) Execute(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	e.calls++
	return coreexecutor.Response{}, errors.New("must not be reached")
}
func (e *loginExecutor) ExecuteStream(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	e.calls++
	return nil, errors.New("must not be reached")
}
func (e *loginExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	return auth, nil
}
func (e *loginExecutor) CountTokens(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, errors.New("unused")
}
func (e *loginExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func expiredLogin(id, provider string) *coreauth.Auth {
	return &coreauth.Auth{
		ID: id, Provider: provider, Status: coreauth.StatusActive,
		Metadata: map[string]any{
			"access_token":  "expired-access",
			"refresh_token": "refused-refresh",
			"expired":       time.Now().Add(-time.Hour).Format(time.RFC3339),
		},
	}
}

func invalidGrant() error {
	return &coreauth.Error{
		HTTPStatus: http.StatusBadRequest,
		Message:    `token refresh failed with status 400: {"error":"invalid_grant","error_description":"Bad Request"}`,
	}
}

func applyRefreshFailure(auth *coreauth.Auth, err error) *coreauth.Auth {
	coreauth.ApplyCredentialRefreshFailure(auth, err, time.Now(), coreauth.RefreshFailureOptions{})
	return auth
}

type loginReply struct {
	status        int
	code, message string
	calls         int
}

// askEveryInterface sends one request per interface and mode through both the
// indexed scheduler and the legacy selection path.
func askEveryInterface(t *testing.T, provider string, auths ...*coreauth.Auth) map[string]loginReply {
	t.Helper()
	replies := make(map[string]loginReply)
	for name, selector := range map[string]coreauth.Selector{"scheduler": &coreauth.RoundRobinSelector{}, "legacy": coreauth.NewSessionAffinitySelector(&coreauth.RoundRobinSelector{})} {
		askWithSelector(t, replies, name, selector, provider, auths...)
	}
	return replies
}

func askWithSelector(t *testing.T, replies map[string]loginReply, label string, selector coreauth.Selector, provider string, auths ...*coreauth.Auth) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	model := "login-rejected-" + strings.ReplaceAll(t.Name(), "/", "-")
	executor := &loginExecutor{provider: provider}
	manager := coreauth.NewManager(nil, selector, nil)
	manager.RegisterExecutor(executor)
	t.Cleanup(manager.StopAutoRefresh)
	for _, auth := range auths {
		if _, errRegister := manager.Register(context.Background(), auth.Clone()); errRegister != nil {
			t.Fatal(errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	}
	base := handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager)
	router := gin.New()
	router.POST("/v1/messages", claude.NewClaudeCodeAPIHandler(base).ClaudeMessages)
	router.POST("/v1/chat/completions", openai.NewOpenAIAPIHandler(base).ChatCompletions)
	router.POST("/v1/responses", openai.NewOpenAIResponsesAPIHandler(base).Responses)

	for path, codePath := range map[string]string{
		"/v1/messages":         "error.details.error_code",
		"/v1/chat/completions": "error.code",
		"/v1/responses":        "error.code",
	} {
		for _, stream := range []bool{false, true} {
			body := fmt.Sprintf(`{"model":%q,"max_tokens":8,"stream":%t,"input":"hi","messages":[{"role":"user","content":"hi"}]}`, model, stream)
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			recorder := httptest.NewRecorder()
			executor.calls = 0
			router.ServeHTTP(recorder, req)
			raw := recorder.Body.Bytes()
			replies[fmt.Sprintf("%s %s stream=%t", label, path, stream)] = loginReply{
				status:  recorder.Code,
				code:    ojson.GetBytesNoCopy(raw, codePath).String(),
				message: ojson.GetBytesNoCopy(raw, "error.message").String(),
				calls:   executor.calls,
			}
		}
	}
}

func TestRejectedLoginUsesOneStableCodeOnEveryInterface(t *testing.T) {
	// The central gateway still matches these sentences, so they must not change.
	for provider, cause := range map[string]string{
		"claude":      "invalid_grant); check Claude auth/key session and cooldown state via /v0/management/auth-files",
		"antigravity": "invalid_grant)",
		"codex":       `unauthorized: token: [REDACTED]"error_description":"Bad Request"})`,
	} {
		t.Run(provider, func(t *testing.T) {
			auth := applyRefreshFailure(expiredLogin("rejected-"+provider, provider), invalidGrant())
			if provider != "codex" && auth.NextRefreshAfter.IsZero() {
				t.Error("background refresh retry is no longer scheduled")
			}
			for name, got := range askEveryInterface(t, provider, auth) {
				if got.status != http.StatusServiceUnavailable || got.code != loginRejectedCode || got.calls != 0 {
					t.Errorf("%s = %+v, want 503 %s without an upstream call", name, got, loginRejectedCode)
				}
				if !strings.HasPrefix(got.message, "auth_unavailable: no auth available (providers="+provider+", model=") ||
					!strings.HasSuffix(got.message, "; last upstream error: "+cause) {
					t.Errorf("%s message changed: %q", name, got.message)
				}
			}
		})
	}
}

func TestRejectedLoginPoolKeepsItsMessage(t *testing.T) {
	expired := &coreauth.Error{HTTPStatus: http.StatusBadRequest,
		Message: `token refresh failed with status 400: {"error":"invalid_grant","error_description":"Refresh token expired"}`}
	pool := []*coreauth.Auth{
		applyRefreshFailure(expiredLogin("pool-expired", "claude"), expired),
		applyRefreshFailure(expiredLogin("pool-retrying", "claude"), invalidGrant()),
	}
	for name, got := range askEveryInterface(t, "claude", pool...) {
		if got.code != loginRejectedCode || !strings.Contains(got.message, "; blocked: unauthorized (1), other (1); last upstream error: ") {
			t.Errorf("%s = %+v", name, got)
		}
	}
}

// A Codex login has two partitions and records only one refresh error, so an
// overload of the healthy partition must not look like a rejected login.
func TestCodexOverloadAfterOtherPartitionWasRejectedIsNotReportedAsRejected(t *testing.T) {
	auth := applyRefreshFailure(expiredLogin("codex-partition", "codex"), invalidGrant())
	auth.LastError = &coreauth.Error{HTTPStatus: http.StatusServiceUnavailable, Message: "overloaded"}
	auth.NextRetryAfter = time.Now().Add(time.Minute)
	for name, got := range askEveryInterface(t, "codex", auth) {
		if got.code == loginRejectedCode {
			t.Errorf("%s = %+v", name, got)
		}
	}
}

func TestOtherUnavailableLoginsAreNotReportedAsRejected(t *testing.T) {
	transportFailure := &coreauth.Error{Message: "token refresh failed: dial tcp 127.0.0.1:1: connection refused"}
	overloaded := &coreauth.Error{HTTPStatus: http.StatusServiceUnavailable, Message: "token refresh failed with status 503: overloaded"}
	for _, provider := range []string{"claude", "antigravity"} {
		for name, auths := range map[string][]*coreauth.Auth{
			"refresh transport failure": {applyRefreshFailure(expiredLogin("transport-"+provider, provider), transportFailure)},
			"refresh overloaded":        {applyRefreshFailure(expiredLogin("overloaded-"+provider, provider), overloaded)},
			"rejected then transport failure": {applyRefreshFailure(
				applyRefreshFailure(expiredLogin("flapping-"+provider, provider), invalidGrant()), transportFailure)},
			"one rejected and one cooling down": {
				applyRefreshFailure(expiredLogin("mixed-rejected-"+provider, provider), invalidGrant()),
				coolingLogin("mixed-cooling-"+provider, provider),
			},
			"valid access cooling down after a rejected refresh": {
				applyRefreshFailure(coolingLogin("cooling-"+provider, provider), invalidGrant()),
			},
		} {
			t.Run(provider+"/"+name, func(t *testing.T) {
				for request, got := range askEveryInterface(t, provider, auths...) {
					if got.code == loginRejectedCode {
						t.Errorf("%s = %+v, must not be reported as a rejected login", request, got)
					}
					if got.calls != 0 {
						t.Errorf("%s reached the executor %d times", request, got.calls)
					}
				}
			})
		}
	}
}

func coolingLogin(id, provider string) *coreauth.Auth {
	until := time.Now().Add(time.Hour)
	auth := expiredLogin(id, provider)
	auth.Metadata["access_token"] = "valid-access"
	auth.Metadata["expired"] = until.Add(time.Hour).Format(time.RFC3339)
	auth.Status = coreauth.StatusError
	auth.Unavailable = true
	auth.NextRetryAfter = until
	auth.LastError = &coreauth.Error{HTTPStatus: http.StatusTooManyRequests, Message: "rate limited"}
	auth.Quota = coreauth.QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: until}
	return auth
}

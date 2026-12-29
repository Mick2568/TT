package claude_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	codexauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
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
	provider  string
	calls     int
	inference error
	refresh   func(*coreauth.Auth) (*coreauth.Auth, error)
	refreshes int
	// inSession renews inside the executor after a 401, as Antigravity does.
	inSession bool
}

type refreshAttemptedError struct{ error }

func (refreshAttemptedError) IsUnauthorizedRefreshAttempted() bool { return true }
func (refreshAttemptedError) StatusCode() int                      { return http.StatusUnauthorized }

func (e *loginExecutor) Identifier() string { return e.provider }
func (e *loginExecutor) Execute(ctx context.Context, auth *coreauth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (coreexecutor.Response, error) {
	e.calls++
	if answer, ok := e.inference.(*coreauth.Error); ok && e.inSession && answer.HTTPStatus == http.StatusUnauthorized {
		token, _ := auth.Metadata["access_token"].(string)
		_, _ = coreauth.RefreshExecutionAuth(coreauth.WithRejectedAccessToken(ctx, token), auth, e.Refresh)
		return coreexecutor.Response{}, refreshAttemptedError{answer}
	}
	return coreexecutor.Response{}, e.inferenceError()
}
func (e *loginExecutor) ExecuteStream(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	e.calls++
	return nil, e.inferenceError()
}
func (e *loginExecutor) inferenceError() error {
	if e.inference == nil {
		return errors.New("must not be reached")
	}
	return e.inference
}
func (e *loginExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	e.refreshes++
	if e.refresh == nil {
		return auth, nil
	}
	return e.refresh(auth.Clone())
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
	status              int
	kind, code, message string
	calls               int
}

// askEveryInterface sends one request per interface and mode through both the
// indexed scheduler and the legacy selection path.
func askEveryInterface(t *testing.T, provider string, auths ...*coreauth.Auth) map[string]loginReply {
	t.Helper()
	replies := make(map[string]loginReply)
	for name, selector := range map[string]coreauth.Selector{"scheduler": &coreauth.RoundRobinSelector{}, "legacy": coreauth.NewSessionAffinitySelector(&coreauth.RoundRobinSelector{})} {
		askWithSelector(t, replies, name, selector, &loginExecutor{provider: provider}, auths...)
	}
	return replies
}

func askWithSelector(t *testing.T, replies map[string]loginReply, label string, selector coreauth.Selector, executor *loginExecutor, auths ...*coreauth.Auth) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	model := "login-rejected-" + strings.ReplaceAll(t.Name(), "/", "-")
	manager := coreauth.NewManager(nil, selector, nil)
	manager.RegisterExecutor(executor)
	t.Cleanup(manager.StopAutoRefresh)
	for _, auth := range auths {
		if _, errRegister := manager.Register(context.Background(), auth.Clone()); errRegister != nil {
			t.Fatal(errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, executor.provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	}
	base := handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager)
	router := gin.New()
	router.POST("/v1/messages", claude.NewClaudeCodeAPIHandler(base).ClaudeMessages)
	router.POST("/v1/chat/completions", openai.NewOpenAIAPIHandler(base).ChatCompletions)
	router.POST("/v1/responses", openai.NewOpenAIResponsesAPIHandler(base).Responses)

	if executor.inference != nil {
		// The first answer decides what later requests see.
		body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}]}`, model)
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body)))
	}
	for _, path := range []string{"/v1/messages", "/v1/chat/completions", "/v1/responses"} {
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
				kind:    ojson.GetBytesNoCopy(raw, "error.type").String(),
				code:    ojson.GetBytesNoCopy(raw, "error.code").String(),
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
			if !auth.NextRefreshAfter.IsZero() {
				t.Error("background refresh retry should not be scheduled after a refused login")
			}
			for name, got := range askEveryInterface(t, provider, auth) {
				if got.status != http.StatusServiceUnavailable || got.code != loginRejectedCode || got.calls != 0 {
					t.Errorf("%s = %+v, want 503 %s without an upstream call", name, got, loginRejectedCode)
				}
				wantKind := "authentication_error"
				if strings.Contains(name, "/v1/messages") {
					wantKind = "api_error"
				}
				if got.kind != wantKind {
					t.Errorf("%s type = %q, want %q", name, got.kind, wantKind)
				}
				if !strings.HasPrefix(got.message, "auth_unavailable: no auth available (providers="+provider+", model=") ||
					!strings.HasSuffix(got.message, "; last upstream error: "+cause) {
					t.Errorf("%s message changed: %q", name, got.message)
				}
			}
		})
	}
}

func TestRecordedRejectionAfterRestartUsesLoginCodeOnEveryInterface(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		t.Run(provider, func(t *testing.T) {
			dir := t.TempDir()
			const token = "restart-rejected-token"
			family, okFamily := refreshstate.FamilyForProvider(provider)
			if !okFamily {
				t.Fatalf("no refresh family for %s", provider)
			}
			if err := refreshstate.ForDir(dir).RecordRejected(family, token, "invalid_grant", time.Now()); err != nil {
				t.Fatal(err)
			}
			authPath := filepath.Join(dir, provider+".json")
			if err := os.WriteFile(authPath, []byte(`{"type":"`+provider+`","refresh_token":"`+token+`"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			auth := expiredLogin("restored-"+provider, provider)
			auth.Attributes = map[string]string{"path": authPath, "source": authPath}
			auth.Metadata["refresh_token"] = token
			for name, got := range askEveryInterface(t, provider, auth) {
				if got.status != http.StatusServiceUnavailable || got.code != loginRejectedCode || got.calls != 0 {
					t.Errorf("%s = %+v, want 503 %s without an upstream call", name, got, loginRejectedCode)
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
				wantRejected := name == "rejected then transport failure"
				for request, got := range askEveryInterface(t, provider, auths...) {
					if (got.code == loginRejectedCode) != wantRejected {
						t.Errorf("%s = %+v, rejected want %t", request, got, wantRejected)
					}
					if got.calls != 0 {
						t.Errorf("%s reached the executor %d times", request, got.calls)
					}
				}
			})
		}
	}
}

func TestApplicationRejectedRefreshIsNotLoginRejectedOnEveryInterface(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		for _, tc := range []struct {
			code   string
			status int
		}{
			{"invalid_client", http.StatusUnauthorized},
			{"unauthorized_client", http.StatusBadRequest},
		} {
			t.Run(provider+"/"+tc.code, func(t *testing.T) {
				err := &coreauth.Error{
					HTTPStatus: tc.status,
					Message:    fmt.Sprintf(`token refresh failed with status %d: {"error":%q}`, tc.status, tc.code),
				}
				auth := applyRefreshFailure(expiredLogin("app-rejected-"+provider+"-"+tc.code, provider), err)
				if auth.RefreshError == nil || auth.RefreshError.Code != tc.code {
					t.Fatalf("RefreshError = %+v, want code %s", auth.RefreshError, tc.code)
				}
				for name, got := range askEveryInterface(t, provider, auth) {
					if got.code == loginRejectedCode {
						t.Errorf("%s = %+v, must not report application rejection as login rejected", name, got)
					}
					if got.calls != 0 {
						t.Errorf("%s reached executor %d times", name, got.calls)
					}
				}
			})
		}
	}
}

type terminalApplicationRejection struct {
	code   string
	status int
}

func (e terminalApplicationRejection) Error() string   { return e.code }
func (e terminalApplicationRejection) StatusCode() int { return e.status }
func (e terminalApplicationRejection) Unwrap() error {
	return antigravity.TerminalOAuthGrantError(e.code)
}

type model401ApplicationRefreshExecutor struct {
	id     string
	code   string
	status int
}

func (e *model401ApplicationRefreshExecutor) Identifier() string { return e.id }
func (e *model401ApplicationRefreshExecutor) Execute(ctx context.Context, auth *coreauth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (coreexecutor.Response, error) {
	token, _ := auth.Metadata["access_token"].(string)
	_, errRefresh := coreauth.RefreshExecutionAuth(coreauth.WithRejectedAccessToken(ctx, token), auth, func(context.Context, *coreauth.Auth) (*coreauth.Auth, error) {
		return nil, terminalApplicationRejection{code: e.code, status: e.status}
	})
	if errRefresh == nil {
		return coreexecutor.Response{}, errors.New("unexpected nil refresh error")
	}
	return coreexecutor.Response{}, errRefresh
}
func (e *model401ApplicationRefreshExecutor) ExecuteStream(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	return nil, errors.New("unused")
}
func (e *model401ApplicationRefreshExecutor) Refresh(context.Context, *coreauth.Auth) (*coreauth.Auth, error) {
	return nil, errors.New("unused")
}
func (e *model401ApplicationRefreshExecutor) CountTokens(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, errors.New("unused")
}
func (e *model401ApplicationRefreshExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func TestAntigravityApplicationRejectionAfterModel401IsNotLoginRejectedOnEveryInterface(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
	}{
		{"invalid_client", http.StatusUnauthorized},
		{"unauthorized_client", http.StatusBadRequest},
	} {
		t.Run(tc.code, func(t *testing.T) {
			model := "login-rejected-app-" + tc.code
			manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
			manager.RegisterExecutor(&model401ApplicationRefreshExecutor{id: "antigravity", code: tc.code, status: tc.status})
			auth := liveLogin("app-model-401-"+tc.code, "antigravity")
			if _, errReg := manager.Register(context.Background(), auth); errReg != nil {
				t.Fatal(errReg)
			}
			registry.GetGlobalRegistry().RegisterClient(auth.ID, "antigravity", []*registry.ModelInfo{{ID: model}})
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
			_, errExec := manager.Execute(context.Background(), []string{"antigravity"}, coreexecutor.Request{Model: model}, coreexecutor.Options{})
			if errExec == nil {
				t.Fatal("application rejection Execute returned nil error")
			}
			cur, _ := manager.GetByID(auth.ID)
			if cur == nil || cur.RefreshError == nil || cur.RefreshError.Code != tc.code {
				t.Fatalf("RefreshError = %+v (errExec=%v), want application code %s", cur.RefreshError, errExec, tc.code)
			}
			for name, got := range askEveryInterface(t, "antigravity", cur.Clone()) {
				if got.code == loginRejectedCode {
					t.Errorf("%s = %+v, must not report application rejection as login rejected", name, got)
				}
				if got.calls != 0 {
					t.Errorf("%s reached executor %d times", name, got.calls)
				}
			}
		})
	}
}

func liveLogin(id, provider string) *coreauth.Auth {
	auth := expiredLogin(id, provider)
	auth.Metadata["access_token"] = "live-access"
	auth.Metadata["expired"] = time.Now().Add(time.Hour).Format(time.RFC3339)
	return auth
}

func refreshFails(status int, body string) func(*coreauth.Auth) (*coreauth.Auth, error) {
	return refreshReturns(&coreauth.Error{HTTPStatus: status, Message: fmt.Sprintf("token refresh failed with status %d: %s", status, body)})
}

func refreshReturns(err error) func(*coreauth.Auth) (*coreauth.Auth, error) {
	return func(*coreauth.Auth) (*coreauth.Auth, error) { return nil, err }
}

func refreshSucceeds(auth *coreauth.Auth) (*coreauth.Auth, error) {
	auth.Metadata["access_token"] = fmt.Sprintf("renewed-%d", time.Now().UnixNano())
	return auth, nil
}

// Runs the real order of events: an inference answer, the refresh it triggers,
// then what every interface reports for the next requests.
func TestLoginStateAfterInferenceFailure(t *testing.T) {
	unauthorized := &coreauth.Error{HTTPStatus: http.StatusUnauthorized, Message: "fake e401"}
	overloaded := `{"error":"temporarily_unavailable","error_description":"invalid_grant (401) refresh token expired"}`
	for name, test := range map[string]struct {
		inference error
		refresh   func(*coreauth.Auth) (*coreauth.Auth, error)
		rejected  bool
	}{
		"refresh refused":           {unauthorized, refreshFails(400, `{"error":"invalid_grant","error_description":"x"}`), true},
		"refresh unauthorized":      {unauthorized, refreshFails(401, `{"error":"unauthorized"}`), true},
		"our client is refused":     {unauthorized, refreshFails(401, `{"error":"invalid_client"}`), false},
		"our client is refused 400": {unauthorized, refreshFails(400, `{"error":"unauthorized_client"}`), false},
		"still 401 after a refresh": {unauthorized, refreshSucceeds, true},
		"refresh 500":               {unauthorized, refreshFails(500, overloaded), false},
		"refresh 503":               {unauthorized, refreshFails(503, overloaded), false},
		"refresh 429":               {unauthorized, refreshFails(429, overloaded), false},
		"refresh transport failure": {unauthorized, refreshReturns(errors.New("token refresh request failed: dial tcp: i/o timeout")), false},
		"refresh canceled":          {unauthorized, refreshReturns(context.Canceled), false},
		"refresh outcome unknown":   {unauthorized, refreshReturns(&codexauth.RefreshOutcomeUnknownError{Stage: "response-status"}), false},
		"customer text with a working refresh": {
			customerError("invalid_grant unauthorized (401) status 401 refresh_token_reused upstream_authentication_required"), refreshSucceeds, false},
		"customer text while the refresh is overloaded": {
			customerError("invalid_grant unauthorized (401) status 401"), refreshFails(503, overloaded), false},
		"customer text while the refresh outcome is unknown": {
			customerError("Invalid value: (401)"), refreshReturns(&codexauth.RefreshOutcomeUnknownError{Stage: "transport"}), false},
	} {
		for _, provider := range []string{"claude", "antigravity", "codex"} {
			t.Run(provider+"/"+name, func(t *testing.T) {
				replies := make(map[string]loginReply)
				for label, selector := range map[string]coreauth.Selector{"scheduler": &coreauth.RoundRobinSelector{}, "legacy": coreauth.NewSessionAffinitySelector(&coreauth.RoundRobinSelector{})} {
					executor := &loginExecutor{provider: provider, inference: test.inference, refresh: test.refresh, inSession: provider == "antigravity"}
					askWithSelector(t, replies, label, selector, executor, liveLogin("live-"+provider, provider))
					if test.inference == error(unauthorized) && executor.refreshes != 1 {
						t.Errorf("%s refreshes = %d, want 1", label, executor.refreshes)
					}
				}
				for request, got := range replies {
					if (got.code == loginRejectedCode) != test.rejected {
						t.Errorf("%s = %+v, rejected want %t", request, got, test.rejected)
					}
				}
			})
		}
	}
}

type scriptedExecutor struct {
	loginExecutor
	answers []error
}

func (e *scriptedExecutor) Execute(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	answer := e.answers[0]
	e.answers = e.answers[1:]
	return coreexecutor.Response{Payload: []byte(`{}`)}, answer
}

// A renewed token that has worked is an ordinary token again: a later 401 with
// a canceled refresh proves nothing.
func TestRenewedLoginThatWorkedIsNotRejectedByOneMore401(t *testing.T) {
	unauthorized := &coreauth.Error{HTTPStatus: http.StatusUnauthorized, Message: "fake e401"}
	executor := &scriptedExecutor{loginExecutor: loginExecutor{provider: "claude", refresh: refreshSucceeds}, answers: []error{unauthorized, nil, unauthorized}}
	manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
	t.Cleanup(manager.StopAutoRefresh)
	manager.RegisterExecutor(executor)
	auth := liveLogin("worked-once", "claude")
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	registry.GetGlobalRegistry().RegisterClient(auth.ID, "claude", []*registry.ModelInfo{{ID: "worked-once"}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	ask := func() error {
		_, err := manager.Execute(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "worked-once"}, coreexecutor.Options{})
		return err
	}
	if err := ask(); err != nil {
		t.Fatalf("renewed login = %v", err)
	}
	executor.refresh = refreshReturns(context.Canceled)
	_ = ask()
	if err := ask(); err == nil || coreauth.IsTerminalAuthError(err) {
		t.Errorf("pool error = %v, want an ordinary unavailable error", err)
	}
}

func customerError(text string) error {
	return &coreauth.Error{HTTPStatus: http.StatusBadRequest, Message: fmt.Sprintf(`{"error":{"type":"invalid_request_error","message":%q}}`, text)}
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

package executor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/googleultra"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func seedExecutorRejection(t *testing.T, dir, provider, token string) {
	t.Helper()
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok {
		t.Fatalf("provider %s has no refresh state family", provider)
	}
	if err := refreshstate.ForDir(dir).RecordRejected(family, token, "invalid_grant", time.Now()); err != nil {
		t.Fatalf("RecordRejected: %v", err)
	}
}

func executorAuthFixture(t *testing.T, dir, provider, token string) *cliproxyauth.Auth {
	t.Helper()
	path := filepath.Join(dir, provider+".json")
	if err := os.WriteFile(path, []byte(`{"type":"`+provider+`","refresh_token":"`+token+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	metadata := map[string]any{
		"type":          provider,
		"access_token":  "old-access",
		"refresh_token": token,
		"expired":       time.Now().Add(-time.Hour).Format(time.RFC3339),
	}
	if provider == "google-ultra" {
		_, jwk, errKey := googleultra.GenerateDPoPKey()
		if errKey != nil {
			t.Fatal(errKey)
		}
		metadata["dpop"] = googleultra.DPoPToMetadataMap(&googleultra.DPoPConfig{JWK: jwk})
	}
	return &cliproxyauth.Auth{
		ID:         filepath.Base(path),
		Provider:   provider,
		FileName:   filepath.Base(path),
		Status:     cliproxyauth.StatusActive,
		Attributes: map[string]string{"path": path, "source": path},
		Metadata:   metadata,
	}
}

func TestExecutorSelfRefreshBlocksRecordedRejection(t *testing.T) {
	t.Run("claude", func(t *testing.T) {
		dir := t.TempDir()
		const token = "executor-claude-rejected"
		seedExecutorRejection(t, dir, "claude", token)
		auth := executorAuthFixture(t, dir, "claude", token)
		exec := NewClaudeExecutor(&config.Config{})
		var calls atomic.Int32
		exec.oauthTokenRefresher = func(context.Context, *cliproxyauth.Auth, string) (*claude.ClaudeTokenData, error) {
			calls.Add(1)
			return &claude.ClaudeTokenData{AccessToken: "new", RefreshToken: token}, nil
		}
		if _, err := exec.Refresh(cliproxyauth.WithForceRefresh(context.Background()), auth); err == nil {
			t.Fatal("claude executor refresh with recorded rejection returned nil error")
		}
		if calls.Load() != 0 {
			t.Fatalf("claude refresher calls = %d, want 0", calls.Load())
		}
	})

	t.Run("antigravity", func(t *testing.T) {
		dir := t.TempDir()
		const token = "executor-antigravity-rejected"
		seedExecutorRejection(t, dir, "antigravity", token)
		auth := executorAuthFixture(t, dir, "antigravity", token)
		var calls atomic.Int32
		rt := roundTripperFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"access_token":"new","expires_in":3600}`))}, nil
		})
		ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
		exec := NewAntigravityExecutor(&config.Config{})
		if _, err := exec.Refresh(cliproxyauth.WithForceRefresh(ctx), auth); err == nil {
			t.Fatal("antigravity executor refresh with recorded rejection returned nil error")
		}
		if calls.Load() != 0 {
			t.Fatalf("antigravity token endpoint calls = %d, want 0", calls.Load())
		}
	})

	t.Run("google-ultra", func(t *testing.T) {
		dir := t.TempDir()
		const token = "executor-google-ultra-rejected"
		seedExecutorRejection(t, dir, "google-ultra", token)
		auth := executorAuthFixture(t, dir, "google-ultra", token)
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"new","refresh_token":"new-refresh","expires_in":3600}`))
		}))
		defer srv.Close()
		exec := NewGoogleUltraExecutor(testGoogleUltraExecutorConfig())
		exec.tokenURL = srv.URL
		if _, err := exec.Refresh(cliproxyauth.WithForceRefresh(context.Background()), auth); err == nil {
			t.Fatal("google-ultra executor refresh with recorded rejection returned nil error")
		}
		if calls.Load() != 0 {
			t.Fatalf("google-ultra token endpoint calls = %d, want 0", calls.Load())
		}
	})
}

func TestExecutorRejectionRecordsAndStopsNextAttempt(t *testing.T) {
	t.Run("claude", func(t *testing.T) {
		dir := t.TempDir()
		const token = "record-claude"
		auth := executorAuthFixture(t, dir, "claude", token)
		exec := NewClaudeExecutor(&config.Config{})
		var calls atomic.Int32
		exec.oauthTokenRefresher = func(context.Context, *cliproxyauth.Auth, string) (*claude.ClaudeTokenData, error) {
			calls.Add(1)
			return nil, &cliproxyauth.Error{HTTPStatus: http.StatusBadRequest, Message: `token refresh failed with status 400: {"error":"invalid_grant","error_description":"Bad Request"}`}
		}
		if _, err := exec.Refresh(context.Background(), auth); err == nil {
			t.Fatal("first claude refresh returned nil error")
		}
		family, _ := refreshstate.FamilyForProvider("claude")
		if res := refreshstate.ForDir(dir).Check(family, token); res.Status != refreshstate.StatusRejected {
			t.Fatalf("record after claude rejection = %+v", res)
		}
		if _, err := exec.Refresh(cliproxyauth.WithForceRefresh(context.Background()), auth); err == nil {
			t.Fatal("second claude refresh returned nil error")
		}
		if calls.Load() != 1 {
			t.Fatalf("claude refresher calls = %d, want 1", calls.Load())
		}
	})
	t.Run("antigravity", func(t *testing.T) {
		dir := t.TempDir()
		const token = "record-antigravity"
		auth := executorAuthFixture(t, dir, "antigravity", token)
		var calls atomic.Int32
		rt := roundTripperFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant","error_description":"Bad Request"}`))}, nil
		})
		ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
		exec := NewAntigravityExecutor(&config.Config{})
		if _, err := exec.Refresh(ctx, auth); err == nil {
			t.Fatal("first antigravity refresh returned nil error")
		}
		family, _ := refreshstate.FamilyForProvider("antigravity")
		if res := refreshstate.ForDir(dir).Check(family, token); res.Status != refreshstate.StatusRejected {
			t.Fatalf("record after antigravity rejection = %+v", res)
		}
		if _, err := exec.refreshTokenWithOptions(cliproxyauth.WithForceRefresh(ctx), auth, ctx, false); err == nil {
			t.Fatal("forced antigravity refresh returned nil error")
		}
		if calls.Load() != 1 {
			t.Fatalf("antigravity token endpoint calls = %d, want 1", calls.Load())
		}
	})

	t.Run("google-ultra", func(t *testing.T) {
		dir := t.TempDir()
		const token = "record-google-ultra"
		auth := executorAuthFixture(t, dir, "google-ultra", token)
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Bad Request"}`))
		}))
		defer srv.Close()
		exec := NewGoogleUltraExecutor(testGoogleUltraExecutorConfig())
		exec.tokenURL = srv.URL
		if _, err := exec.Refresh(context.Background(), auth); err == nil {
			t.Fatal("first google-ultra refresh returned nil error")
		}
		family, _ := refreshstate.FamilyForProvider("google-ultra")
		if res := refreshstate.ForDir(dir).Check(family, token); res.Status != refreshstate.StatusRejected {
			t.Fatalf("record after google-ultra rejection = %+v", res)
		}
		if _, err := exec.Refresh(cliproxyauth.WithForceRefresh(context.Background()), auth); err == nil {
			t.Fatal("second google-ultra refresh returned nil error")
		}
		if calls.Load() != 1 {
			t.Fatalf("google-ultra token endpoint calls = %d, want 1", calls.Load())
		}
	})
}

type appRejectionCase struct {
	code   string
	status int
}

var appRejectionCases = []appRejectionCase{
	{code: "invalid_client", status: http.StatusUnauthorized},
	{code: "unauthorized_client", status: http.StatusBadRequest},
}

func assertApplicationRefreshLoop(ctx context.Context, t *testing.T, manager *cliproxyauth.Manager, authID, wantCode string) {
	t.Helper()
	var firstMessage string
	for i := 0; i < 3; i++ {
		if _, errForce := manager.ForceRefreshAuth(ctx, authID); errForce == nil {
			t.Fatalf("force %d returned nil error", i+1)
		}
		cur, _ := manager.GetByID(authID)
		if cur == nil || cur.RefreshError == nil || cur.RefreshError.Code != wantCode || !strings.Contains(cur.RefreshError.Message, wantCode) {
			t.Fatalf("force %d state = %+v, want error code %s", i+1, cur, wantCode)
		}
		if i == 0 {
			firstMessage = cur.RefreshError.Message
		} else if cur.RefreshError.Message != firstMessage {
			t.Fatalf("force %d message = %q, want unchanged %q", i+1, cur.RefreshError.Message, firstMessage)
		}
	}
}

func TestAntigravityApplicationRejectionForceRefreshAndRestart(t *testing.T) {
	for _, tc := range appRejectionCases {
		t.Run(tc.code, func(t *testing.T) {
			dir := t.TempDir()
			token := "ag-app-" + tc.code
			var calls atomic.Int32
			var accept atomic.Bool
			rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() != "https://oauth2.googleapis.com/token" {
					return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
				}
				calls.Add(1)
				if accept.Load() {
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`)), Request: req}, nil
				}
				body := fmt.Sprintf(`{"error":%q}`, tc.code)
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
			manager := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
			manager.RegisterExecutor(NewAntigravityExecutor(&config.Config{}))
			auth := executorAuthFixture(t, dir, "antigravity", token)
			if _, errReg := manager.Register(ctx, auth); errReg != nil {
				t.Fatal(errReg)
			}
			assertApplicationRefreshLoop(ctx, t, manager, auth.ID, tc.code)
			if calls.Load() != 1 {
				t.Fatalf("provider calls after 3 forced refreshes = %d, want 1", calls.Load())
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("application rejection wrote refresh-state: %v", errStat)
			}
			accept.Store(true)
			m2 := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
			m2.RegisterExecutor(NewAntigravityExecutor(&config.Config{}))
			auth2 := executorAuthFixture(t, dir, "antigravity", token)
			if _, errReg := m2.Register(ctx, auth2); errReg != nil {
				t.Fatal(errReg)
			}
			if _, errForce := m2.ForceRefreshAuth(ctx, auth2.ID); errForce != nil {
				t.Fatalf("restart force refresh: %v", errForce)
			}
			if calls.Load() != 2 {
				t.Fatalf("restart provider calls = %d, want 2", calls.Load())
			}
		})
	}
}

func TestClaudeApplicationRejectionForceRefreshAndRestart(t *testing.T) {
	for _, tc := range appRejectionCases {
		t.Run(tc.code, func(t *testing.T) {
			dir := t.TempDir()
			token := "claude-app-" + tc.code
			var calls atomic.Int32
			var accept atomic.Bool
			refresher := func(_ context.Context, _ *cliproxyauth.Auth, refreshToken string) (*claude.ClaudeTokenData, error) {
				calls.Add(1)
				if accept.Load() {
					return &claude.ClaudeTokenData{AccessToken: "new-access", RefreshToken: refreshToken, Expire: time.Now().Add(time.Hour).Format(time.RFC3339)}, nil
				}
				return nil, &cliproxyauth.Error{HTTPStatus: tc.status, Message: fmt.Sprintf(`token refresh failed with status %d: {"error":%q}`, tc.status, tc.code)}
			}
			manager := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
			exec := NewClaudeExecutor(&config.Config{})
			exec.oauthTokenRefresher = refresher
			manager.RegisterExecutor(exec)
			auth := executorAuthFixture(t, dir, "claude", token)
			if _, errReg := manager.Register(context.Background(), auth); errReg != nil {
				t.Fatal(errReg)
			}
			assertApplicationRefreshLoop(context.Background(), t, manager, auth.ID, tc.code)
			if calls.Load() != 1 {
				t.Fatalf("provider calls after 3 forced refreshes = %d, want 1", calls.Load())
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("application rejection wrote refresh-state: %v", errStat)
			}
			accept.Store(true)
			m2 := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
			exec2 := NewClaudeExecutor(&config.Config{})
			exec2.oauthTokenRefresher = refresher
			m2.RegisterExecutor(exec2)
			auth2 := executorAuthFixture(t, dir, "claude", token)
			if _, errReg := m2.Register(context.Background(), auth2); errReg != nil {
				t.Fatal(errReg)
			}
			if _, errForce := m2.ForceRefreshAuth(context.Background(), auth2.ID); errForce != nil {
				t.Fatalf("restart force refresh: %v", errForce)
			}
			if calls.Load() != 2 {
				t.Fatalf("restart provider calls = %d, want 2", calls.Load())
			}
		})
	}
}

func TestGoogleUltraApplicationRejectionForceRefreshAndRestart(t *testing.T) {
	for _, tc := range appRejectionCases {
		t.Run(tc.code, func(t *testing.T) {
			dir := t.TempDir()
			token := "ultra-app-" + tc.code
			var calls atomic.Int32
			var accept atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if accept.Load() {
					_, _ = w.Write([]byte(`{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600,"scope":"https://www.googleapis.com/auth/generative-language.peruserquota"}`))
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(fmt.Sprintf(`{"error":%q}`, tc.code)))
			}))
			defer srv.Close()
			manager := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
			exec := NewGoogleUltraExecutor(testGoogleUltraExecutorConfig())
			exec.tokenURL = srv.URL
			manager.RegisterExecutor(exec)
			auth := executorAuthFixture(t, dir, "google-ultra", token)
			if _, errReg := manager.Register(context.Background(), auth); errReg != nil {
				t.Fatal(errReg)
			}
			assertApplicationRefreshLoop(context.Background(), t, manager, auth.ID, tc.code)
			if calls.Load() != 1 {
				t.Fatalf("provider calls after 3 forced refreshes = %d, want 1", calls.Load())
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("application rejection wrote refresh-state: %v", errStat)
			}
			accept.Store(true)
			m2 := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
			exec2 := NewGoogleUltraExecutor(testGoogleUltraExecutorConfig())
			exec2.tokenURL = srv.URL
			m2.RegisterExecutor(exec2)
			auth2 := executorAuthFixture(t, dir, "google-ultra", token)
			if _, errReg := m2.Register(context.Background(), auth2); errReg != nil {
				t.Fatal(errReg)
			}
			if _, errForce := m2.ForceRefreshAuth(context.Background(), auth2.ID); errForce != nil {
				t.Fatalf("restart force refresh: %v", errForce)
			}
			if calls.Load() != 2 {
				t.Fatalf("restart provider calls = %d, want 2", calls.Load())
			}
		})
	}
}

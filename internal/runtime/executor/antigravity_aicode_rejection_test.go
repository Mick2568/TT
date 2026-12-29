package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func aicodeReviewAuth(t *testing.T, dir, id, token string) *cliproxyauth.Auth {
	t.Helper()
	path := filepath.Join(dir, "antigravity.json")
	if err := os.WriteFile(path, []byte(`{"type":"antigravity","refresh_token":"`+token+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return &cliproxyauth.Auth{
		ID:         id,
		Provider:   "antigravity",
		Status:     cliproxyauth.StatusActive,
		Attributes: map[string]string{"path": path, "source": path},
		Metadata: map[string]any{
			"type":          "antigravity",
			"refresh_token": token,
			"access_token":  "still-valid",
			"expired":       time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
}

func TestAICodeExchangeGuardRecordsAndBlocks(t *testing.T) {
	t.Run("recorded_rejection_blocks_before_send", func(t *testing.T) {
		resetAntigravityAICodeCaches()
		t.Cleanup(resetAntigravityAICodeCaches)
		dir := t.TempDir()
		const token = "aicode-pre-recorded"
		auth := aicodeReviewAuth(t, dir, "aicode-pre-recorded", token)
		if err := refreshstate.ForDir(dir).RecordRejected(refreshstate.FamilyGemini, token, "invalid_grant", time.Now()); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"access_token":"x","expires_in":3600,"scope":"https://www.googleapis.com/auth/aicode"}`)), Request: req}, nil
		})
		ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
		exec := NewAntigravityExecutor(&config.Config{})
		for i := 0; i < 3; i++ {
			if _, err := exec.ensureAICodeAccessToken(ctx, auth); err == nil {
				t.Fatal("ensureAICodeAccessToken with recorded rejection returned nil error")
			}
		}
		if calls.Load() != 0 {
			t.Fatalf("token endpoint calls = %d, want 0", calls.Load())
		}
	})

	t.Run("explicit_rejection_records_and_blocks_next_attempt", func(t *testing.T) {
		resetAntigravityAICodeCaches()
		t.Cleanup(resetAntigravityAICodeCaches)
		dir := t.TempDir()
		const token = "aicode-generic-invalid-grant"
		auth := aicodeReviewAuth(t, dir, "aicode-generic-invalid-grant", token)
		var calls atomic.Int32
		rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant","error_description":"Bad Request"}`)), Request: req}, nil
		})
		ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
		exec := NewAntigravityExecutor(&config.Config{})
		var last error
		for i := 0; i < 3; i++ {
			_, last = exec.ensureAICodeAccessToken(ctx, auth)
			if last == nil {
				t.Fatal("ensureAICodeAccessToken returned nil error for invalid_grant")
			}
		}
		if calls.Load() != 1 {
			t.Fatalf("token endpoint calls = %d, want 1", calls.Load())
		}
		res := refreshstate.ForDir(dir).Check(refreshstate.FamilyGemini, token)
		if res.Status != refreshstate.StatusRejected || res.Code != "invalid_grant" {
			t.Fatalf("record = %+v, want rejected invalid_grant", res)
		}
	})
}

func TestAICodeExchangeCallersStopAfterRejection(t *testing.T) {
	t.Run("quota_lookup", func(t *testing.T) {
		resetAntigravityAICodeCaches()
		t.Cleanup(resetAntigravityAICodeCaches)
		dir := t.TempDir()
		const token = "aicode-quota-rejected"
		auth := aicodeReviewAuth(t, dir, "aicode-quota-rejected", token)
		var calls atomic.Int32
		rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant","error_description":"Bad Request"}`)), Request: req}, nil
		})
		ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
		exec := NewAntigravityExecutor(&config.Config{})
		for i := 0; i < 2; i++ {
			if _, _, _, _, err := exec.fetchAntigravityAICodeQuotaStatus(ctx, auth, cliproxyauth.AntigravityModelSelection{}, false); err == nil {
				t.Fatal("fetchAntigravityAICodeQuotaStatus returned nil error")
			}
		}
		if calls.Load() != 1 {
			t.Fatalf("token endpoint calls = %d, want 1", calls.Load())
		}
		if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyGemini, token); res.Status != refreshstate.StatusRejected {
			t.Fatalf("record = %+v, want rejected", res)
		}
	})

	t.Run("forced_401_refresh", func(t *testing.T) {
		resetAntigravityAICodeCaches()
		t.Cleanup(resetAntigravityAICodeCaches)
		dir := t.TempDir()
		const token = "aicode-401-rejected"
		auth := aicodeReviewAuth(t, dir, "aicode-401-rejected", token)
		var calls atomic.Int32
		rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant","error_description":"Bad Request"}`)), Request: req}, nil
		})
		ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
		exec := NewAntigravityExecutor(&config.Config{})
		for i := 0; i < 2; i++ {
			if _, _, err := exec.forceRefreshAntigravityTokenOn401(ctx, auth, true, "rejected-aicode-access"); err == nil {
				t.Fatal("forceRefreshAntigravityTokenOn401 returned nil error")
			}
		}
		if calls.Load() != 1 {
			t.Fatalf("token endpoint calls = %d, want 1", calls.Load())
		}
		if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyGemini, token); res.Status != refreshstate.StatusRejected {
			t.Fatalf("record = %+v, want rejected", res)
		}
	})
}

func TestAICodeExchangeNonRejectionsDoNotRecord(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		wantScope bool
	}{
		{"scope_missing", http.StatusForbidden, `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}`, true},
		{"in_band_rpc_error", http.StatusOK, `{"error":{"code":500,"message":"backend unavailable"}}`, false},
		{"unreadable_response", http.StatusOK, `not-json`, false},
		{"html_400", http.StatusBadRequest, `<html>blocked</html>`, false},
		{"invalid_request_mentions_invalid_grant", http.StatusBadRequest, `{"error":"invalid_request","error_description":"missing parameter for invalid_grant test"}`, false},
		{"empty_401", http.StatusUnauthorized, ``, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetAntigravityAICodeCaches()
			t.Cleanup(resetAntigravityAICodeCaches)
			dir := t.TempDir()
			token := "aicode-nonreject-" + tc.name
			auth := aicodeReviewAuth(t, dir, "aicode-nonreject-"+tc.name, token)
			rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.body)), Request: req}, nil
			})
			ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
			exec := NewAntigravityExecutor(&config.Config{})
			_, err := exec.exchangeAICodeAccessToken(ctx, auth, token)
			if err == nil {
				t.Fatal("exchangeAICodeAccessToken returned nil error")
			}
			if errors.Is(err, errAICodeScopeMissing) != tc.wantScope {
				t.Fatalf("errAICodeScopeMissing = %v, want %v (err=%v)", errors.Is(err, errAICodeScopeMissing), tc.wantScope, err)
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("non-rejection created .refresh-state: %v", errStat)
			}
			if kind, _ := cliproxyauth.ClassifyRefreshRejection("antigravity", err); kind == cliproxyauth.RefreshRejectionCredential {
				t.Fatalf("non-rejection classified as credential rejection: %v", err)
			}
		})
	}
}

func TestAICodeExchangeApplicationRejectionNotRecorded(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
	}{
		{"invalid_client", http.StatusUnauthorized},
		{"unauthorized_client", http.StatusBadRequest},
	} {
		t.Run(tc.code, func(t *testing.T) {
			resetAntigravityAICodeCaches()
			t.Cleanup(resetAntigravityAICodeCaches)
			dir := t.TempDir()
			token := "aicode-app-" + tc.code
			auth := aicodeReviewAuth(t, dir, "aicode-app-"+tc.code, token)
			rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"` + tc.code + `"}`)), Request: req}, nil
			})
			ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
			exec := NewAntigravityExecutor(&config.Config{})
			_, err := exec.exchangeAICodeAccessToken(ctx, auth, token)
			if err == nil {
				t.Fatal("exchangeAICodeAccessToken returned nil error")
			}
			if kind, _ := cliproxyauth.ClassifyRefreshRejection("antigravity", err); kind != cliproxyauth.RefreshRejectionApplication {
				t.Fatalf("ClassifyRefreshRejection = %d, want application (err=%v)", kind, err)
			}
			if res := cliproxyauth.ResultErrorFromError(err); res == nil || res.Code != tc.code {
				t.Fatalf("ResultErrorFromError = %+v, want application code %s", res, tc.code)
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("application rejection created .refresh-state: %v", errStat)
			}
		})
	}
}

func TestAICodeRejectionBecomesSignInRequiredAndBlocksRestart(t *testing.T) {
	resetAntigravityAICodeCaches()
	t.Cleanup(resetAntigravityAICodeCaches)
	dir := t.TempDir()
	const token = "aicode-manager-rejected"
	const modelID = "gemini-3-pro-preview"
	path := filepath.Join(dir, "antigravity.json")
	if err := os.WriteFile(path, []byte(`{"type":"antigravity","refresh_token":"`+token+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var tokenCalls atomic.Int32
	rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		var body []byte
		if req.Body != nil {
			body, _ = io.ReadAll(req.Body)
		}
		if strings.Contains(string(body), "grant_type=refresh_token") {
			tokenCalls.Add(1)
			return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant","error_description":"Bad Request"}`)), Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})
	oldDefault := http.DefaultTransport
	http.DefaultTransport = rt
	defer func() { http.DefaultTransport = oldDefault }()
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
	auth := &cliproxyauth.Auth{
		ID: "aicode-manager-rejected", Provider: "antigravity", Status: cliproxyauth.StatusActive,
		Attributes: map[string]string{"path": path, "source": path},
		Metadata: map[string]any{
			"type": "antigravity", "refresh_token": token, "access_token": "still-valid",
			"project_id": "project-1", "auth_mode": "business_licensed_enterprise",
			"expired": time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
	registry.GetGlobalRegistry().RegisterClient(auth.ID, "antigravity", []*registry.ModelInfo{{ID: modelID}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	m := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
	m.RegisterExecutor(NewAntigravityExecutor(&config.Config{Antigravity: config.AntigravityConfig{AICodeEndpointMode: "v1alpha"}}))
	if _, errReg := m.Register(context.Background(), auth); errReg != nil {
		t.Fatal(errReg)
	}
	payload := []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`)
	_, errExec := m.Execute(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: modelID, Payload: payload}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatGemini})
	if errExec == nil {
		t.Fatal("Execute with rejected AICode grant returned nil error")
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("token endpoint calls = %d, want 1", tokenCalls.Load())
	}
	if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyGemini, token); res.Status != refreshstate.StatusRejected {
		t.Fatalf("record = %+v, want rejected", res)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || !cur.RequiresSignIn || cur.RejectedRefreshToken != token {
		t.Fatalf("account state after AICode rejection = %+v", cur)
	}
	state := cur.RenewalStateAt(time.Now())
	if state != cliproxyauth.RenewalStateSignInRequired && state != cliproxyauth.RenewalStateExpiredSignInRequired {
		t.Fatalf("renewal state = %q, want sign-in required", state)
	}

	m2 := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
	m2.RegisterExecutor(NewAntigravityExecutor(&config.Config{Antigravity: config.AntigravityConfig{AICodeEndpointMode: "v1alpha"}}))
	if _, errReg := m2.Register(ctx, auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	cur2, _ := m2.GetByID(auth.ID)
	if cur2 == nil || !cur2.RequiresSignIn {
		t.Fatalf("restart did not keep sign-in state: %+v", cur2)
	}
	if _, errForce := m2.ForceRefreshAuth(ctx, auth.ID); errForce == nil {
		t.Fatal("restart force refresh with recorded AICode rejection returned nil error")
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("token endpoint calls after restart = %d, want 1", tokenCalls.Load())
	}
}

func TestAntigravityApplicationRejectionThroughModel401KeepsCodeAndRestarts(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
	}{
		{"invalid_client", http.StatusUnauthorized},
		{"unauthorized_client", http.StatusBadRequest},
	} {
		t.Run(tc.code, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "antigravity.json")
			if err := os.WriteFile(path, []byte(`{"type":"antigravity"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			const modelID = "gemini-3-pro-preview"
			authID := "app-model-401-" + tc.code
			token := "app-model-401-rt-" + tc.code
			var tokenCalls, modelCalls atomic.Int32
			accepting := atomic.Bool{}
			rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				var body []byte
				if req.Body != nil {
					body, _ = io.ReadAll(req.Body)
				}
				if strings.Contains(string(body), "grant_type=refresh_token") {
					tokenCalls.Add(1)
					if accepting.Load() {
						return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`)), Request: req}, nil
					}
					return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"` + tc.code + `","error_description":"Unauthorized"}`)), Request: req}, nil
				}
				if strings.Contains(req.URL.Path, "enerateContent") {
					modelCalls.Add(1)
					return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":{"code":401,"status":"UNAUTHENTICATED","message":"bad token"}}`)), Request: req}, nil
				}
				return &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
			})
			oldBase, oldDefault := antigravityBaseTransport, http.DefaultTransport
			antigravityBaseTransport, http.DefaultTransport = &http.Transport{Proxy: nil, DialContext: nil}, rt
			defer func() { antigravityBaseTransport, http.DefaultTransport = oldBase, oldDefault }()
			ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
			auth := &cliproxyauth.Auth{
				ID: authID, Provider: "antigravity", Status: cliproxyauth.StatusActive,
				Attributes: map[string]string{"path": path, "source": path},
				Metadata: map[string]any{
					"type": "antigravity", "refresh_token": token, "access_token": "still-valid",
					"project_id": "project-1", "auth_mode": "business_licensed_enterprise",
					"expired": time.Now().Add(time.Hour).Format(time.RFC3339),
				},
			}
			registry.GetGlobalRegistry().RegisterClient(authID, "antigravity", []*registry.ModelInfo{{ID: modelID}})
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })
			m := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
			m.RegisterExecutor(NewAntigravityExecutor(&config.Config{}))
			if _, errReg := m.Register(context.Background(), auth); errReg != nil {
				t.Fatal(errReg)
			}
			payload := []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`)
			req := cliproxyexecutor.Request{Model: modelID, Payload: payload}
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatGemini, OriginalRequest: payload}
			_, errExec := m.Execute(ctx, []string{"antigravity"}, req, opts)
			if errExec == nil {
				t.Fatal("model 401 after application rejection returned nil error")
			}
			if tokenCalls.Load() != 1 || modelCalls.Load() != 1 {
				t.Fatalf("calls token=%d model=%d, want 1/1", tokenCalls.Load(), modelCalls.Load())
			}
			cur, _ := m.GetByID(authID)
			if cur == nil || cur.RefreshError == nil || cur.RefreshError.Code != tc.code {
				t.Fatalf("RefreshError = %+v, want application code %s", cur.RefreshError, tc.code)
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("application rejection created .refresh-state: %v", errStat)
			}
			m2 := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
			m2.RegisterExecutor(NewAntigravityExecutor(&config.Config{}))
			if _, errReg := m2.Register(context.Background(), auth.Clone()); errReg != nil {
				t.Fatal(errReg)
			}
			accepting.Store(true)
			if _, errForce := m2.ForceRefreshAuth(ctx, authID); errForce != nil {
				t.Fatalf("restart refresh after application rejection: %v", errForce)
			}
			if tokenCalls.Load() != 2 {
				t.Fatalf("restart token calls = %d, want 2", tokenCalls.Load())
			}
		})
	}
}

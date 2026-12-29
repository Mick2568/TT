package management

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type rejMgmtExecutor struct {
	id           string
	mu           sync.Mutex
	refreshCalls int
}

func (e *rejMgmtExecutor) Identifier() string { return e.id }
func (e *rejMgmtExecutor) Execute(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *rejMgmtExecutor) ExecuteStream(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, nil
}
func (e *rejMgmtExecutor) Refresh(context.Context, *coreauth.Auth) (*coreauth.Auth, error) {
	e.mu.Lock()
	e.refreshCalls++
	e.mu.Unlock()
	return nil, errors.New("executor refresh should not be called")
}
func (e *rejMgmtExecutor) CountTokens(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *rejMgmtExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}
func (e *rejMgmtExecutor) Calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.refreshCalls
}

func rejMgmtFingerprint(family, token string) string {
	return refreshstate.Fingerprint(family, token)
}

func seedMgmtRecord(t *testing.T, dir, provider, token string) string {
	t.Helper()
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok {
		t.Fatalf("no family for %s", provider)
	}
	if err := refreshstate.ForDir(dir).RecordRejected(family, token, "invalid_grant", time.Now()); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, ".refresh-state", rejMgmtFingerprint(family, token))
}

func TestManagementForceRefreshRoutesBlockRecordedRejection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	const token = "mgmt-force-token"
	authPath := filepath.Join(dir, "antigravity.json")
	if err := os.WriteFile(authPath, []byte(`{"type":"antigravity","refresh_token":"`+token+`","access_token":"old","expired":"2000-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	seedMgmtRecord(t, dir, "antigravity", token)
	manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
	exec := &rejMgmtExecutor{id: "antigravity"}
	manager.RegisterExecutor(exec)
	auth := &coreauth.Auth{
		ID:         "antigravity.json",
		FileName:   "antigravity.json",
		Provider:   "antigravity",
		Status:     coreauth.StatusActive,
		Attributes: map[string]string{"path": authPath, "source": authPath},
		Metadata: map[string]any{
			"type":          "antigravity",
			"access_token":  "old",
			"refresh_token": token,
			"expired":       "2000-01-01T00:00:00Z",
		},
	}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: dir}, manager)
	for _, v8 := range []bool{false, true} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/auth-files/refresh?name=antigravity.json", nil)
		if v8 {
			c.Set(ConfigV8ContextKey, true)
		}
		h.RefreshAuthFiles(c)
		if rec.Code == http.StatusOK {
			t.Fatalf("v8=%v force refresh with recorded rejection returned 200: %s", v8, rec.Body.String())
		}
	}
	if exec.Calls() != 0 {
		t.Fatalf("executor refresh calls = %d, want 0", exec.Calls())
	}
}

func TestManagementAntigravityTokenRefreshUsesSharedGuard(t *testing.T) {
	dir := t.TempDir()
	const token = "mgmt-token-refresh"
	authPath := filepath.Join(dir, "antigravity.json")
	if err := os.WriteFile(authPath, []byte(`{"type":"antigravity","refresh_token":"`+token+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	seedMgmtRecord(t, dir, "antigravity", token)
	var serverCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		serverCalls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new","expires_in":3600}`))
	}))
	defer srv.Close()
	prevURL := antigravityOAuthTokenURL
	antigravityOAuthTokenURL = srv.URL
	defer func() { antigravityOAuthTokenURL = prevURL }()

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: dir}, nil)
	auth := &coreauth.Auth{
		ID:         "antigravity.json",
		Provider:   "antigravity",
		Attributes: map[string]string{"path": authPath, "source": authPath},
		Metadata: map[string]any{
			"type":          "antigravity",
			"refresh_token": token,
			"expired":       "2000-01-01T00:00:00Z",
		},
	}
	for _, allowUnified := range []bool{false, true} {
		if _, err := h.refreshAntigravityOAuthAccessTokenWithOptions(context.Background(), auth, "", allowUnified); err == nil {
			t.Fatalf("allowUnified=%v refresh with recorded rejection returned nil error", allowUnified)
		}
		if _, err := h.resolveTokenForAuth(context.Background(), auth, ""); err == nil {
			t.Fatal("resolveTokenForAuth with recorded rejection returned nil error")
		}
	}
	if serverCalls != 0 {
		t.Fatalf("fake token service calls = %d, want 0", serverCalls)
	}
}

func TestLoginSaveClearsRecordButUploadDoesNotAndDeleteClears(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Run("login_save_clears_same_token", func(t *testing.T) {
		dir := t.TempDir()
		const token = "login-same-token"
		recordPath := seedMgmtRecord(t, dir, "claude", token)
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: dir}, nil)
		store := sdkAuth.NewFileTokenStore()
		store.SetBaseDir(dir)
		h.tokenStore = store
		record := &coreauth.Auth{
			ID:       "claude.json",
			FileName: "claude.json",
			Provider: "claude",
			Metadata: map[string]any{
				"type":          "claude",
				"access_token":  "fresh-access",
				"refresh_token": token,
				"expired":       time.Now().Add(time.Hour).Format(time.RFC3339),
			},
		}
		if _, err := h.saveTokenRecord(context.Background(), record); err != nil {
			t.Fatalf("saveTokenRecord error: %v", err)
		}
		if _, errStat := os.Stat(recordPath); !os.IsNotExist(errStat) {
			t.Fatalf("login save did not clear record, stat err = %v", errStat)
		}
	})

	t.Run("upload_old_file_keeps_record", func(t *testing.T) {
		dir := t.TempDir()
		const token = "upload-old-token"
		recordPath := seedMgmtRecord(t, dir, "claude", token)
		manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: dir}, manager)
		store := sdkAuth.NewFileTokenStore()
		store.SetBaseDir(dir)
		h.tokenStore = store
		payload := `{"type":"claude","access_token":"old-access","refresh_token":"` + token + `","expired":"2000-01-01T00:00:00Z"}`
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/auth-files?name=claude.json", strings.NewReader(payload))
		c.Request.Header.Set("Content-Type", "application/json")
		h.UploadAuthFile(c)
		if rec.Code != http.StatusOK {
			t.Fatalf("upload status = %d body=%s", rec.Code, rec.Body.String())
		}
		if _, errStat := os.Stat(recordPath); errStat != nil {
			t.Fatalf("upload cleared rejection record: %v", errStat)
		}
		cur, ok := manager.GetByID("claude.json")
		if !ok || cur == nil || !cur.RequiresSignIn {
			t.Fatalf("uploaded old file did not keep rejection state: %+v", cur)
		}
	})

	t.Run("delete_clears_record", func(t *testing.T) {
		for _, tc := range []struct {
			name, provider, token, fileName string
		}{
			{"claude", "claude", "delete-claude-token", "claude-delete.json"},
			{"antigravity", "antigravity", "delete-gemini-token", "antigravity-delete.json"},
			{"google-ultra", "google-ultra", "delete-google-ultra-token", "google-ultra-delete.json"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				recordPath := seedMgmtRecord(t, dir, tc.provider, tc.token)
				path := filepath.Join(dir, tc.fileName)
				content := `{"type":"` + tc.provider + `","access_token":"a","refresh_token":"` + tc.token + `"}`
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				h := newDeleteTestHandler(dir)
				rec := runDeleteAuthFile(h, "/v0/management/auth-files?name="+tc.fileName)
				if rec.Code != http.StatusOK {
					t.Fatalf("delete status = %d body=%s", rec.Code, rec.Body.String())
				}
				if _, errStat := os.Stat(recordPath); !os.IsNotExist(errStat) {
					t.Fatalf("delete did not clear record, stat err = %v", errStat)
				}
			})
		}
	})
}

func TestManagementV8EntryShowsSignInForRecordedRejection(t *testing.T) {
	dir := t.TempDir()
	const token = "v8-display-token"
	authPath := filepath.Join(dir, "google-ultra.json")
	if err := os.WriteFile(authPath, []byte(`{"type":"google-ultra","refresh_token":"`+token+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	seedMgmtRecord(t, dir, "google-ultra", token)
	manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
	auth := &coreauth.Auth{
		ID:         "google-ultra.json",
		FileName:   "google-ultra.json",
		Provider:   "google-ultra",
		Status:     coreauth.StatusActive,
		Attributes: map[string]string{"path": authPath, "source": authPath},
		Metadata: map[string]any{
			"type":          "google-ultra",
			"refresh_token": token,
			"expired":       "2000-01-01T00:00:00Z",
			"dpop":          map[string]any{},
		},
	}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: dir}, manager)
	cur, _ := manager.GetByID(auth.ID)
	entry := h.buildAuthFileEntry(cur, authFileQuotaContext{v8: true})
	if entry["requires_sign_in"] != true || entry["next_action"] != "sign_in" {
		t.Fatalf("v8 entry = %#v, want requires_sign_in and sign_in action", entry)
	}
	if entry["renewal_state"] != coreauth.RenewalStateExpiredSignInRequired {
		t.Fatalf("renewal_state = %v, want %s", entry["renewal_state"], coreauth.RenewalStateExpiredSignInRequired)
	}
}

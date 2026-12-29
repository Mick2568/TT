package management

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/pluginhost"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func listManagementJSONFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			out = append(out, entry.Name())
		}
	}
	return out
}

func managementClaudeRecord(id, org, acct, token string) *coreauth.Auth {
	return &coreauth.Auth{
		ID: id, FileName: id, Provider: "claude",
		Metadata: map[string]any{
			"type": "claude", "email": id + "@example.test",
			"organization_uuid": org, "account_uuid": acct,
			"access_token": token, "refresh_token": "refresh-" + token,
			"expired": "2099-01-01T00:00:00Z",
		},
	}
}

func newLimitUploadHandler(t *testing.T, cfg *config.Config) (*Handler, *sdkAuth.FileTokenStore) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	store := sdkAuth.NewFileTokenStore()
	store.SetBaseDir(cfg.AuthDir)
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(cfg, manager)
	h.tokenStore = store
	return h, store
}

func seedManagementLogin(t *testing.T, store *sdkAuth.FileTokenStore, record *coreauth.Auth) {
	t.Helper()
	if _, err := store.Save(context.Background(), record); err != nil {
		t.Fatalf("seed login: %v", err)
	}
}

func TestManagementLoginSaveRejectsSecondAccountAndAllowsSame(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir, ClaudeAccountLimit: 1}
	h, store := newLimitUploadHandler(t, cfg)
	seedManagementLogin(t, store, managementClaudeRecord("claude-a.json", "org-1", "acct-1", "old"))

	if _, err := h.saveTokenRecord(context.Background(), managementClaudeRecord("claude-b.json", "org-2", "acct-2", "new")); !coreauth.IsAccountLimitExceededError(err) {
		t.Fatalf("management second account save error = %v, want account limit error", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "claude-b.json")); !os.IsNotExist(err) {
		t.Fatalf("rejected management login wrote a new file (err=%v)", err)
	}
	if files := listManagementJSONFiles(t, dir); len(files) != 1 || files[0] != "claude-a.json" {
		t.Fatalf("files after rejected management login = %v", files)
	}
	if _, err := h.saveTokenRecord(context.Background(), managementClaudeRecord("claude-a.json", "org-1", "acct-1", "relogin")); err != nil {
		t.Fatalf("same account management relogin rejected: %v", err)
	}
}

func TestUploadAuthFileRejectsSecondAccountOnV0AndV8(t *testing.T) {
	for _, tc := range []struct {
		name   string
		upload func(*Handler, *httptest.ResponseRecorder, string, string)
	}{
		{
			name: "v0",
			upload: func(h *Handler, rec *httptest.ResponseRecorder, name, body string) {
				req := httptest.NewRequest(http.MethodPost, "/v0/management/auth-files?name="+name, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				ctx, _ := gin.CreateTestContext(rec)
				ctx.Request = req
				h.UploadAuthFile(ctx)
			},
		},
		{
			name: "v8",
			upload: func(h *Handler, rec *httptest.ResponseRecorder, name, body string) {
				req := httptest.NewRequest(http.MethodPost, "/v8/management/credentials?name="+name, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				ctx, _ := gin.CreateTestContext(rec)
				ctx.Request = req
				h.UploadAuthFileV8(ctx)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &config.Config{AuthDir: dir, ClaudeAccountLimit: 1}
			h, store := newLimitUploadHandler(t, cfg)
			seedManagementLogin(t, store, managementClaudeRecord("claude-a.json", "org-1", "acct-1", "old"))
			before, _ := os.ReadFile(filepath.Join(dir, "claude-a.json"))

			rec := httptest.NewRecorder()
			tc.upload(h, rec, "claude-b.json", `{"type":"claude","email":"b@example.test","organization_uuid":"org-2","account_uuid":"acct-2","access_token":"new"}`)
			if rec.Code == http.StatusOK {
				t.Fatalf("upload status = 200, want rejection; body=%s", rec.Body.String())
			}
			if !strings.Contains(strings.ToLower(rec.Body.String()), "remove") {
				t.Fatalf("upload rejection body = %s, want remove instruction", rec.Body.String())
			}
			if _, err := os.Stat(filepath.Join(dir, "claude-b.json")); !os.IsNotExist(err) {
				t.Fatalf("rejected upload wrote claude-b.json (err=%v)", err)
			}
			after, _ := os.ReadFile(filepath.Join(dir, "claude-a.json"))
			if string(before) != string(after) {
				t.Fatal("rejected upload modified the original file")
			}
			// Same account replacement is still allowed.
			rec = httptest.NewRecorder()
			tc.upload(h, rec, "claude-a.json", `{"type":"claude","email":"a@example.test","organization_uuid":"org-1","account_uuid":"acct-1","access_token":"relogin"}`)
			if rec.Code != http.StatusOK {
				t.Fatalf("same account upload status = %d, body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestUploadAuthFilesMultiStopsAtLimit(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir, GPTAccountLimit: 1}
	h, _ := newLimitUploadHandler(t, cfg)
	claims := `{"https://api.openai.com/auth":{"chatgpt_account_id":"ws-1","chatgpt_user_id":"user-1"}}`
	encode := func(s string) string {
		var out strings.Builder
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		for i := 0; i < len(s); i += 3 {
			chunk := []byte(s[i:min(i+3, len(s))])
			var vals [3]byte
			copy(vals[:], chunk)
			n := uint32(vals[0])<<16 | uint32(vals[1])<<8 | uint32(vals[2])
			limit := 4
			if len(chunk) == 2 {
				limit = 3
			} else if len(chunk) == 1 {
				limit = 2
			}
			for j := 0; j < limit; j++ {
				out.WriteByte(alphabet[(n>>uint(18-6*j))&63])
			}
		}
		return out.String()
	}
	idToken := "e30." + encode(claims) + ".sig"
	fileA := `{"type":"codex","email":"a@example.test","account_id":"ws-1","id_token":"` + idToken + `","access_token":"a"}`
	fileB := `{"type":"codex","email":"b@example.test","account_id":"ws-2","id_token":"` + idToken + `","access_token":"b"}`
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, item := range []struct{ name, content string }{{"codex-a.json", fileA}, {"codex-b.json", fileB}} {
		part, err := writer.CreateFormFile("file", item.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = part.Write([]byte(item.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v0/management/auth-files", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = req
	h.UploadAuthFile(ctx)
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("multi upload status = %d, want 207 partial; body=%s", rec.Code, rec.Body.String())
	}
	files := listManagementJSONFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("multi upload files = %v, want exactly one new file", files)
	}
}

func vertexServiceAccountJSON(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
	raw, err := json.Marshal(map[string]any{
		"type": "service_account", "project_id": "proj-1",
		"client_email": "svc@example.test", "private_key": string(pemBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestVertexImportRejectsSecondAccountOnV0AndV8(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(*Handler, *httptest.ResponseRecorder, []byte)
	}{
		{
			name: "v0",
			call: func(h *Handler, rec *httptest.ResponseRecorder, sa []byte) {
				ctx, _ := gin.CreateTestContext(rec)
				req := multipartVertexRequest(t, "/v0/management/vertex/import", sa)
				ctx.Request = req
				h.ImportVertexCredential(ctx)
			},
		},
		{
			name: "v8",
			call: func(h *Handler, rec *httptest.ResponseRecorder, sa []byte) {
				ctx, _ := gin.CreateTestContext(rec)
				req := multipartVertexRequest(t, "/v8/management/oauth/import?provider=vertex", sa)
				ctx.Request = req
				h.ImportOAuthV8(ctx)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &config.Config{AuthDir: dir, GeminiAccountLimit: 1}
			h, store := newLimitUploadHandler(t, cfg)
			existing := &coreauth.Auth{
				ID: "vertex-existing.json", FileName: "vertex-existing.json", Provider: "vertex",
				Metadata: map[string]any{"type": "vertex", "email": "existing@example.test", "project_id": "old-proj"},
			}
			seedManagementLogin(t, store, existing)
			rec := httptest.NewRecorder()
			tc.call(h, rec, []byte(vertexServiceAccountJSON(t)))
			if rec.Code == http.StatusOK {
				t.Fatalf("vertex import status = 200, want rejection; body=%s", rec.Body.String())
			}
			if _, err := os.Stat(filepath.Join(dir, "vertex-proj-1.json")); !os.IsNotExist(err) {
				t.Fatalf("rejected vertex import wrote new file (err=%v)", err)
			}
		})
	}
}

func multipartVertexRequest(t *testing.T, target string, sa []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "service-account.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = part.Write(sa); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req
}

func TestConfigV8AccountLimitChangeAndKeyAdditionGuard(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "config.yaml")
	raw := "config-version: 8\nauth-dir: " + dir + "\naccount-limits:\n  claude: 0\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(context.Background(), managementClaudeRecord("claude-existing.json", "org-1", "acct-1", "old")); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	h := NewHandler(cfg, path, manager)
	reloads := make(chan *config.Config, 4)
	h.SetConfigReloadHook(func(_ context.Context, next *config.Config) { reloads <- next })
	router := gin.New()
	router.PATCH("/v8/management/config", func(c *gin.Context) {
		c.Set(ConfigV8ContextKey, true)
		h.ConfigV8(c)
	})
	router.PATCH("/v8/management/config/*path", func(c *gin.Context) {
		c.Set(ConfigV8ContextKey, true)
		h.ConfigV8(c)
	})
	patch := func(target, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPatch, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := patch("/v8/management/config", `{"account-limits":{"claude":1}}`); rec.Code != http.StatusOK {
		t.Fatalf("limit change status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := h.configSnapshot().ClaudeAccountLimit; got != 1 {
		t.Fatalf("handler claude limit = %d, want 1", got)
	}
	select {
	case next := <-reloads:
		if next.ClaudeAccountLimit != 1 {
			t.Fatalf("reload hook limit = %d, want 1", next.ClaudeAccountLimit)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reload hook did not receive limit change")
	}
	body := `[{"name":"g1","base-url":"https://a.example","keys":[{"api-key":"new-key"}]}]`
	rec := patch("/v8/management/config/api-keys/claude", body)
	if rec.Code != http.StatusConflict {
		t.Fatalf("adding key at limit status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	saved, _ := os.ReadFile(path)
	if strings.Contains(string(saved), "new-key") {
		t.Fatalf("rejected key reached config file: %s", saved)
	}
}

func TestManagementAddKeyBlockedAtLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("claude-account-limit: 1\ngpt-account-limit: 1\ngemini-account-limit: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	manager := coreauth.NewManager(nil, nil, nil)
	gin.SetMode(gin.TestMode)
	h := NewHandler(cfg, path, manager)
	router := gin.New()
	router.PUT("/v0/management/claude-api-key", h.PutClaudeKeys)
	router.PUT("/v0/management/codex-api-key", h.PutCodexKeys)
	router.PUT("/v0/management/gemini-api-key", h.PutGeminiKeys)

	put := func(target, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := put("/v0/management/claude-api-key", `[{"api-key":"k1","base-url":"https://a.example"}]`); rec.Code != http.StatusOK {
		t.Fatalf("first claude key status = %d body=%s", rec.Code, rec.Body.String())
	}
	rec := put("/v0/management/claude-api-key", `[{"api-key":"k1","base-url":"https://a.example"},{"api-key":"k2","base-url":"https://a.example"}]`)
	if rec.Code == http.StatusOK {
		t.Fatalf("second claude key accepted at limit; body=%s", rec.Body.String())
	}
	if !strings.Contains(strings.ToLower(rec.Body.String()), "remove") {
		t.Fatalf("rejection body = %s, want remove instruction", rec.Body.String())
	}
	if got := len(h.configSnapshot().ClaudeKey); got != 1 {
		t.Fatalf("claude keys after rejection = %d, want 1", got)
	}
	saved, _ := os.ReadFile(path)
	if strings.Contains(string(saved), "k2") {
		t.Fatalf("rejected key reached config file: %s", saved)
	}
}

// A plugin login finished through management goes through the same save.
func TestPluginOAuthLoginRejectsSecondAccount(t *testing.T) {
	dir := t.TempDir()
	h, store := newLimitUploadHandler(t, &config.Config{AuthDir: dir, ClaudeAccountLimit: 1})
	seedManagementLogin(t, store, managementClaudeRecord("claude-a.json", "org-1", "acct-1", "old"))
	login := func(file, account string) error {
		return h.savePluginLoginRecords(context.Background(), pluginLoginPollAuths(pluginhost.New(), pluginapi.AuthLoginPollResponse{
			Status: pluginapi.AuthLoginStatusSuccess,
			Auths: []pluginapi.AuthData{{Provider: "claude", ID: file, FileName: file,
				StorageJSON: []byte(`{"type":"claude","organization_uuid":"org-1","account_uuid":"` + account + `","access_token":"new"}`)}},
		}))
	}
	if err := login("claude-b.json", "acct-2"); !coreauth.IsAccountLimitExceededError(err) {
		t.Fatalf("second account error = %v, want account limit error", err)
	}
	if files := listManagementJSONFiles(t, dir); len(files) != 1 || files[0] != "claude-a.json" {
		t.Fatalf("files after rejected plugin login = %v", files)
	}
	if err := login("claude-a.json", "acct-1"); err != nil {
		t.Fatalf("same account rejected: %v", err)
	}
}

// Every management route that can put one more API key into the config file.
func TestConfigKeyRoutesRejectSecondAccount(t *testing.T) {
	const one = `[{"api-key":"k1","base-url":"https://a.example"}]`
	const two = `[{"api-key":"k1","base-url":"https://a.example"},{"api-key":"k2","base-url":"https://a.example"}]`
	limits := "claude-account-limit: 1\ngpt-account-limit: 1\ngemini-account-limit: 1\n"
	yamlWith := func(keys string) string { return limits + "claude-api-key: " + keys + "\n" }
	for name, tc := range map[string]struct {
		handler     func(*Handler) gin.HandlerFunc
		first, next string
	}{
		"claude":       {func(h *Handler) gin.HandlerFunc { return h.PutClaudeKeys }, one, two},
		"codex":        {func(h *Handler) gin.HandlerFunc { return h.PutCodexKeys }, one, two},
		"gemini":       {func(h *Handler) gin.HandlerFunc { return h.PutGeminiKeys }, one, two},
		"interactions": {func(h *Handler) gin.HandlerFunc { return h.PutInteractionsKeys }, one, two},
		"vertex":       {func(h *Handler) gin.HandlerFunc { return h.PutVertexCompatKeys }, one, two},
		"config.yaml":  {func(h *Handler) gin.HandlerFunc { return h.PutConfigYAML }, yamlWith(one), yamlWith(two)},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(limits), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			gin.SetMode(gin.TestMode)
			router := gin.New()
			router.PUT("/keys", tc.handler(NewHandler(cfg, path, coreauth.NewManager(nil, nil, nil))))
			put := func(body string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/keys", strings.NewReader(body)))
				return rec
			}
			if rec := put(tc.first); rec.Code != http.StatusOK {
				t.Fatalf("first key status = %d body=%s", rec.Code, rec.Body.String())
			}
			if rec := put(tc.next); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), coreauth.AccountLimitExceededCode) {
				t.Fatalf("second key status = %d body=%s, want 409", rec.Code, rec.Body.String())
			}
			if saved, _ := os.ReadFile(path); !strings.Contains(string(saved), "k1") || strings.Contains(string(saved), "k2") {
				t.Fatalf("config after rejection: %s", saved)
			}
		})
	}
}

package management

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
	codexauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func testCodexGrantKey(clientID, token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(clientID+"\x00"+token)))
}

func writeTestCodexReceipt(t *testing.T, authDir, clientID, token, nextToken string) string {
	t.Helper()
	key := testCodexGrantKey(clientID, token)
	keyDir := filepath.Join(authDir, ".codex-refresh", key)
	if errMkdir := os.MkdirAll(keyDir, 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	payload := fmt.Sprintf(`{"value":{"access_token":"access-%s","refresh_token":%q,"expired":"2099-01-01T00:00:00Z"}}`, token, nextToken)
	if errWrite := os.WriteFile(filepath.Join(keyDir, "receipt"), []byte(payload), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return key
}

func writeTestAuthFile(t *testing.T, authDir, name, content string) string {
	t.Helper()
	path := filepath.Join(authDir, name)
	if errWrite := os.WriteFile(path, []byte(content), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return path
}

func newDeleteTestHandler(authDir string) *Handler {
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	h.tokenStore = &memoryAuthStore{}
	return h
}

func runDeleteAuthFile(h *Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, target, nil)
	h.DeleteAuthFile(ctx)
	return rec
}

func assertCodexReceiptRevoked(t *testing.T, authDir, key string) {
	t.Helper()
	data, errRead := os.ReadFile(filepath.Join(authDir, ".codex-refresh", key, "receipt"))
	if errRead != nil {
		t.Fatalf("read receipt %s: %v", key, errRead)
	}
	if string(data) != `{"rejected":"invalid_grant"}` {
		t.Fatalf("receipt %s = %q, want revoked marker", key, string(data))
	}
}

type testCodexProviderTransport struct {
	target *url.URL
}

func (tr testCodexProviderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = tr.target.Scheme
	clone.URL.Host = tr.target.Host
	clone.Host = tr.target.Host
	return http.DefaultTransport.RoundTrip(clone)
}

func newTestCodexAuth(t *testing.T, authDir string, server *httptest.Server) *codexauth.CodexAuth {
	t.Helper()
	target, errParse := url.Parse(server.URL)
	if errParse != nil {
		t.Fatal(errParse)
	}
	svc := codexauth.NewCodexAuth(&config.Config{AuthDir: authDir})
	svc.SetHTTPClient(&http.Client{Transport: testCodexProviderTransport{target: target}})
	return svc
}

func diskContainsBytes(t *testing.T, root string, needle []byte) []string {
	t.Helper()
	var hits []string
	errWalk := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		data, errRead := os.ReadFile(path)
		if errRead != nil {
			return errRead
		}
		if bytes.Contains(data, needle) {
			hits = append(hits, path)
		}
		return nil
	})
	if errWalk != nil {
		t.Fatal(errWalk)
	}
	return hits
}

func TestDeleteAuthFileRoutesRevokeCodexRefreshReceipts(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")

	t.Run("single", func(t *testing.T) {
		authDir := t.TempDir()
		k1 := writeTestCodexReceipt(t, authDir, codexauth.ClientID, "v1", "v2")
		k2 := writeTestCodexReceipt(t, authDir, codexauth.ClientID, "v2", "v3")
		loginPath := writeTestAuthFile(t, authDir, "codex-single.json", `{"type":"codex","refresh_token":"v3"}`)
		h := newDeleteTestHandler(authDir)
		rec := runDeleteAuthFile(h, "/v0/management/auth-files?name="+url.QueryEscape("codex-single.json"))
		if rec.Code != http.StatusOK {
			t.Fatalf("single delete status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if _, errStat := os.Stat(loginPath); !os.IsNotExist(errStat) {
			t.Fatalf("login file should be deleted, stat err = %v", errStat)
		}
		assertCodexReceiptRevoked(t, authDir, k1)
		assertCodexReceiptRevoked(t, authDir, k2)
		if _, errStat := os.Stat(filepath.Join(authDir, ".codex-refresh", testCodexGrantKey(codexauth.ClientID, "v3"))); !os.IsNotExist(errStat) {
			t.Fatalf("latest unused token must not get a receipt directory, stat err = %v", errStat)
		}
	})

	t.Run("batch", func(t *testing.T) {
		authDir := t.TempDir()
		a1 := writeTestCodexReceipt(t, authDir, codexauth.ClientID, "a-v1", "a-v2")
		a2 := writeTestCodexReceipt(t, authDir, codexauth.ClientID, "a-v2", "a-v3")
		b1 := writeTestCodexReceipt(t, authDir, codexauth.ClientID, "b-v1", "b-v2")
		writeTestAuthFile(t, authDir, "codex-a.json", `{"type":"codex","refresh_token":"a-v3"}`)
		writeTestAuthFile(t, authDir, "codex-b.json", `{"type":"codex","refresh_token":"b-v2"}`)
		h := newDeleteTestHandler(authDir)
		target := "/v0/management/auth-files?name=" + url.QueryEscape("codex-a.json") + "&name=" + url.QueryEscape("codex-b.json")
		rec := runDeleteAuthFile(h, target)
		if rec.Code != http.StatusOK {
			t.Fatalf("batch delete status = %d, body = %s", rec.Code, rec.Body.String())
		}
		for _, name := range []string{"codex-a.json", "codex-b.json"} {
			if _, errStat := os.Stat(filepath.Join(authDir, name)); !os.IsNotExist(errStat) {
				t.Fatalf("batch file %s should be deleted, stat err = %v", name, errStat)
			}
		}
		for _, key := range []string{a1, a2, b1} {
			assertCodexReceiptRevoked(t, authDir, key)
		}
	})

	t.Run("all", func(t *testing.T) {
		authDir := t.TempDir()
		k1 := writeTestCodexReceipt(t, authDir, codexauth.ClientID, "v1", "v2")
		writeTestAuthFile(t, authDir, "codex-all.json", `{"type":"codex","refresh_token":"v2"}`)
		writeTestAuthFile(t, authDir, "claude-all.json", `{"type":"claude","refresh_token":"claude-token"}`)
		h := newDeleteTestHandler(authDir)
		rec := runDeleteAuthFile(h, "/v0/management/auth-files?all=true")
		if rec.Code != http.StatusOK {
			t.Fatalf("delete all status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if _, errStat := os.Stat(filepath.Join(authDir, "codex-all.json")); !os.IsNotExist(errStat) {
			t.Fatalf("codex file should be deleted, stat err = %v", errStat)
		}
		assertCodexReceiptRevoked(t, authDir, k1)
	})
}

func TestDeleteAuthFileReceiptCleanupFailureKeepsLoginFile(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")

	writeBrokenJournal := func(t *testing.T, authDir string) string {
		t.Helper()
		keyDir := filepath.Join(authDir, ".codex-refresh", strings.Repeat("a", 64))
		// A directory in place of the receipt cannot be read or replaced.
		if errMkdir := os.MkdirAll(filepath.Join(keyDir, "receipt"), 0o700); errMkdir != nil {
			t.Fatal(errMkdir)
		}
		return keyDir
	}

	t.Run("single returns 500 and keeps login file", func(t *testing.T) {
		authDir := t.TempDir()
		loginPath := writeTestAuthFile(t, authDir, "codex-fail.json", `{"type":"codex","refresh_token":"secret-token-v2"}`)
		brokenDir := writeBrokenJournal(t, authDir)
		h := newDeleteTestHandler(authDir)
		rec := runDeleteAuthFile(h, "/v0/management/auth-files?name="+url.QueryEscape("codex-fail.json"))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("cleanup failure status = %d, want 500, body = %s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, "credential copies") {
			t.Fatalf("error body must mention credential copies, got %s", body)
		}
		if strings.Contains(body, "secret-token-v2") || strings.Contains(body, testCodexGrantKey(codexauth.ClientID, "secret-token-v2")) {
			t.Fatalf("error body leaked token or full key: %s", body)
		}
		if _, errStat := os.Stat(loginPath); errStat != nil {
			t.Fatalf("login file must remain after cleanup failure: %v", errStat)
		}
		if errRemove := os.RemoveAll(brokenDir); errRemove != nil {
			t.Fatal(errRemove)
		}
		retry := runDeleteAuthFile(h, "/v0/management/auth-files?name="+url.QueryEscape("codex-fail.json"))
		if retry.Code != http.StatusOK {
			t.Fatalf("retry delete status = %d, body = %s", retry.Code, retry.Body.String())
		}
		if _, errStat := os.Stat(loginPath); !os.IsNotExist(errStat) {
			t.Fatalf("login file should be deleted on retry, stat err = %v", errStat)
		}
	})

	t.Run("batch returns 207 failed and keeps login files", func(t *testing.T) {
		authDir := t.TempDir()
		pathA := writeTestAuthFile(t, authDir, "codex-a.json", `{"type":"codex","refresh_token":"a-token"}`)
		pathB := writeTestAuthFile(t, authDir, "codex-b.json", `{"type":"codex","refresh_token":"b-token"}`)
		writeBrokenJournal(t, authDir)
		h := newDeleteTestHandler(authDir)
		target := "/v0/management/auth-files?name=" + url.QueryEscape("codex-a.json") + "&name=" + url.QueryEscape("codex-b.json")
		rec := runDeleteAuthFile(h, target)
		if rec.Code != http.StatusMultiStatus {
			t.Fatalf("batch cleanup failure status = %d, want 207, body = %s", rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &payload); errUnmarshal != nil {
			t.Fatalf("decode batch failure payload: %v", errUnmarshal)
		}
		failed, _ := payload["failed"].([]any)
		if len(failed) != 2 {
			t.Fatalf("batch failed list = %#v, want 2 entries", payload["failed"])
		}
		for _, path := range []string{pathA, pathB} {
			if _, errStat := os.Stat(path); errStat != nil {
				t.Fatalf("login file %s must remain after cleanup failure: %v", filepath.Base(path), errStat)
			}
		}
	})

	t.Run("all returns 500 and keeps login file", func(t *testing.T) {
		authDir := t.TempDir()
		loginPath := writeTestAuthFile(t, authDir, "codex-all-fail.json", `{"type":"codex","refresh_token":"all-token"}`)
		writeBrokenJournal(t, authDir)
		h := newDeleteTestHandler(authDir)
		rec := runDeleteAuthFile(h, "/v0/management/auth-files?all=true")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("delete all cleanup failure status = %d, want 500, body = %s", rec.Code, rec.Body.String())
		}
		if _, errStat := os.Stat(loginPath); errStat != nil {
			t.Fatalf("login file must remain after all cleanup failure: %v", errStat)
		}
	})
}

func TestDeleteAuthFileNonCodexAndInvalidFilesKeepOriginalBehavior(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	authDir := t.TempDir()
	receiptKey := writeTestCodexReceipt(t, authDir, codexauth.ClientID, "target-v1", "target-v2")
	receiptPath := filepath.Join(authDir, ".codex-refresh", receiptKey, "receipt")
	receiptBefore, errRead := os.ReadFile(receiptPath)
	if errRead != nil {
		t.Fatal(errRead)
	}
	writeTestAuthFile(t, authDir, "claude.json", `{"type":"claude","refresh_token":"target-v1"}`)
	writeTestAuthFile(t, authDir, "broken.json", `{not-json`)
	writeTestAuthFile(t, authDir, "no-token.json", `{"type":"codex","email":"user@example.com"}`)
	h := newDeleteTestHandler(authDir)
	for _, name := range []string{"claude.json", "broken.json", "no-token.json"} {
		rec := runDeleteAuthFile(h, "/v0/management/auth-files?name="+url.QueryEscape(name))
		if rec.Code != http.StatusOK {
			t.Fatalf("delete %s status = %d, body = %s", name, rec.Code, rec.Body.String())
		}
		if _, errStat := os.Stat(filepath.Join(authDir, name)); !os.IsNotExist(errStat) {
			t.Fatalf("file %s should be deleted, stat err = %v", name, errStat)
		}
	}
	receiptAfter, errRead := os.ReadFile(receiptPath)
	if errRead != nil {
		t.Fatal(errRead)
	}
	if !bytes.Equal(receiptBefore, receiptAfter) {
		t.Fatalf("non-codex delete touched codex receipt: before=%q after=%q", receiptBefore, receiptAfter)
	}
}

func TestDeleteAuthFileThenOldLoginFileRefreshIsRejectedWithoutProviderCall(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	authDir := t.TempDir()
	var providerCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"access-v2","refresh_token":"token-v2","expires_in":3600}`)
	}))
	defer server.Close()
	svc := newTestCodexAuth(t, authDir, server)
	ctx := baseauth.WithSkipRefreshReadiness(context.Background())
	tokens, errRefresh := svc.RefreshTokens(ctx, "token-v1")
	if errRefresh != nil || tokens == nil || tokens.RefreshToken != "token-v2" {
		t.Fatalf("initial refresh v1->v2: tokens=%+v err=%v", tokens, errRefresh)
	}
	if providerCalls.Load() != 1 {
		t.Fatalf("initial provider calls = %d, want 1", providerCalls.Load())
	}
	oldLogin := `{"type":"codex","email":"old@example.com","refresh_token":"token-v1","access_token":"access-v1"}`
	latestLogin := `{"type":"codex","email":"old@example.com","refresh_token":"token-v2","access_token":"access-v2"}`
	loginPath := writeTestAuthFile(t, authDir, "codex-old.json", latestLogin)
	h := newDeleteTestHandler(authDir)
	rec := runDeleteAuthFile(h, "/v0/management/auth-files?name="+url.QueryEscape("codex-old.json"))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if _, errStat := os.Stat(loginPath); !os.IsNotExist(errStat) {
		t.Fatalf("login file should be deleted, stat err = %v", errStat)
	}
	if errWrite := os.WriteFile(loginPath, []byte(oldLogin), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	providerCalls.Store(0)
	_, errOld := svc.RefreshTokens(ctx, "token-v1")
	if errOld == nil {
		t.Fatal("old login file refresh must be rejected after delete")
	}
	if !strings.Contains(errOld.Error(), "invalid_grant") {
		t.Fatalf("old login refresh error = %v, want invalid_grant rejection", errOld)
	}
	if providerCalls.Load() != 0 {
		t.Fatalf("provider calls after revoked refresh = %d, want 0", providerCalls.Load())
	}
	for _, needle := range [][]byte{[]byte("token-v2"), []byte("access-v2")} {
		if hits := diskContainsBytes(t, authDir, needle); len(hits) > 0 {
			t.Fatalf("disk still contains %q at %v", needle, hits)
		}
	}
	keyV1 := testCodexGrantKey(codexauth.ClientID, "token-v1")
	assertCodexReceiptRevoked(t, authDir, keyV1)
	if _, errStat := os.Stat(filepath.Join(authDir, ".codex-refresh", testCodexGrantKey(codexauth.ClientID, "token-v2"))); !os.IsNotExist(errStat) {
		t.Fatalf("newest unused token must not get a receipt directory, stat err = %v", errStat)
	}
}

func TestDeleteAndReuploadLatestLoginFileCanStillRefreshCredentials(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	authDir := t.TempDir()
	var providerCalls atomic.Int32
	var lastGrant atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		if errParse := r.ParseForm(); errParse != nil {
			t.Errorf("parse provider form: %v", errParse)
		}
		grant := r.PostForm.Get("refresh_token")
		lastGrant.Store(grant)
		w.Header().Set("Content-Type", "application/json")
		switch grant {
		case "token-v1":
			_, _ = io.WriteString(w, `{"access_token":"access-v2","refresh_token":"token-v2","expires_in":3600}`)
		case "token-v2":
			_, _ = io.WriteString(w, `{"access_token":"access-v3","refresh_token":"token-v3","expires_in":3600}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		}
	}))
	defer server.Close()
	svc := newTestCodexAuth(t, authDir, server)
	ctx := baseauth.WithSkipRefreshReadiness(context.Background())
	if _, errRefresh := svc.RefreshTokens(ctx, "token-v1"); errRefresh != nil {
		t.Fatalf("initial refresh: %v", errRefresh)
	}
	latestLogin := []byte(`{"type":"codex","email":"latest@example.com","refresh_token":"token-v2","access_token":"access-v2"}`)
	loginPath := writeTestAuthFile(t, authDir, "codex-latest.json", string(latestLogin))
	h := newDeleteTestHandler(authDir)
	rec := runDeleteAuthFile(h, "/v0/management/auth-files?name="+url.QueryEscape("codex-latest.json"))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if _, errStat := os.Stat(loginPath); !os.IsNotExist(errStat) {
		t.Fatalf("login file should be deleted, stat err = %v", errStat)
	}
	if _, errStat := os.Stat(filepath.Join(authDir, ".codex-refresh", testCodexGrantKey(codexauth.ClientID, "token-v2"))); !os.IsNotExist(errStat) {
		t.Fatalf("deleting must not create receipt directory for latest unused token, stat err = %v", errStat)
	}
	uploadRec := httptest.NewRecorder()
	uploadCtx, _ := gin.CreateTestContext(uploadRec)
	uploadCtx.Request = httptest.NewRequest(http.MethodPost, "/v0/management/auth-files?name="+url.QueryEscape("codex-latest.json"), bytes.NewReader(latestLogin))
	uploadCtx.Request.Header.Set("Content-Type", "application/json")
	h.UploadAuthFile(uploadCtx)
	if uploadRec.Code != http.StatusOK {
		t.Fatalf("reupload latest login status = %d, body = %s", uploadRec.Code, uploadRec.Body.String())
	}
	if _, errStat := os.Stat(loginPath); errStat != nil {
		t.Fatalf("reuploaded login file should exist: %v", errStat)
	}
	providerCalls.Store(0)
	tokens, errRefresh := svc.RefreshTokens(ctx, "token-v2")
	if errRefresh != nil || tokens == nil || tokens.RefreshToken != "token-v3" {
		t.Fatalf("refresh with reuploaded latest login: tokens=%+v err=%v", tokens, errRefresh)
	}
	if providerCalls.Load() != 1 || lastGrant.Load() != "token-v2" {
		t.Fatalf("provider calls=%d grant=%v, want 1 token-v2", providerCalls.Load(), lastGrant.Load())
	}
	if _, errStat := os.Stat(filepath.Join(authDir, ".codex-refresh", testCodexGrantKey(codexauth.ClientID, "token-v2"), "receipt")); errStat != nil {
		t.Fatalf("expected new receipt for reuploaded latest token: %v", errStat)
	}
}

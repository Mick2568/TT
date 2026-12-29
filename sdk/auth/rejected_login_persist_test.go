package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/googleultra"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func rejFingerprint(family, token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(family+"\x00"+token)))
}

type rejMode struct {
	status int
	body   string
	err    error
}

type rejFakeService struct {
	mu      sync.Mutex
	flavor  string
	calls   int
	request rejMode
}

func (s *rejFakeService) set(mode rejMode) {
	s.mu.Lock()
	s.request = mode
	s.mu.Unlock()
}

func (s *rejFakeService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *rejFakeService) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet && strings.Contains(req.URL.Path, "profile") {
		return rejHTTPResponse(req, http.StatusOK, `{"account":{"uuid":"acc-123","email":"user@example.com"},"organization":{"uuid":"org-1"}}`), nil
	}
	s.mu.Lock()
	s.calls++
	mode := s.request
	s.mu.Unlock()
	if mode.err != nil {
		return nil, mode.err
	}
	status := mode.status
	if status == 0 {
		status = http.StatusOK
	}
	body := mode.body
	if status == http.StatusOK && body == "" {
		switch s.flavor {
		case "claude":
			body = `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600,"account":{"uuid":"acc-123","email_address":"user@example.com"}}`
		case "antigravity":
			body = `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600,"token_type":"Bearer"}`
		case "google-ultra":
			body = `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600,"token_type":"Bearer","scope":"https://www.googleapis.com/auth/generative-language.peruserquota"}`
		}
	}
	return rejHTTPResponse(req, status, body), nil
}

func rejHTTPResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func rejTestConfig() *internalconfig.Config {
	return &internalconfig.Config{
		GoogleUltra: internalconfig.GoogleUltraConfig{
			ClientID:      "test-google-ultra-client-id",
			ClientSecret:  "test-google-ultra-client-secret",
			ClientVersion: "test-client/1.0",
		},
	}
}

func rejTestAuth(t *testing.T, dir, provider, token string, expired bool) *coreauth.Auth {
	t.Helper()
	expiry := time.Now().Add(time.Hour)
	if expired {
		expiry = time.Now().Add(-time.Hour)
	}
	metadata := map[string]any{
		"type":          provider,
		"access_token":  "old-access-token",
		"refresh_token": token,
		"expired":       expiry.Format(time.RFC3339),
	}
	if provider == "google-ultra" {
		_, jwk, errKey := googleultra.GenerateDPoPKey()
		if errKey != nil {
			t.Fatalf("GenerateDPoPKey: %v", errKey)
		}
		metadata["dpop"] = googleultra.DPoPToMetadataMap(&googleultra.DPoPConfig{JWK: jwk})
	}
	path := filepath.Join(dir, provider+".json")
	raw, errMarshal := json.Marshal(metadata)
	if errMarshal != nil {
		t.Fatalf("marshal auth fixture: %v", errMarshal)
	}
	if errWrite := os.WriteFile(path, raw, 0o600); errWrite != nil {
		t.Fatalf("write auth fixture: %v", errWrite)
	}
	return &coreauth.Auth{
		ID:         filepath.Base(path),
		Provider:   provider,
		FileName:   filepath.Base(path),
		Status:     coreauth.StatusActive,
		Attributes: map[string]string{"path": path, "source": path},
		Metadata:   metadata,
	}
}

func TestRejectedRefreshRecordsAndBlocksAllProviders(t *testing.T) {
	for _, tc := range []struct {
		provider string
		family   string
	}{
		{"claude", "claude"},
		{"antigravity", "gemini"},
		{"google-ultra", "gemini"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			dir := t.TempDir()
			token := "rejected-" + tc.provider + "-refresh-token"
			svc := &rejFakeService{flavor: tc.provider, request: rejMode{status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"Bad Request"}`}}
			client := &http.Client{Transport: svc}

			_, errFirst := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, tc.provider, token, true), client)
			if errFirst == nil {
				t.Fatal("first rejected refresh returned nil error")
			}
			if got := svc.count(); got != 1 {
				t.Fatalf("provider calls after rejection = %d, want 1", got)
			}
			if !coreauth.IsTerminalCredentialRefresh(rejTestAuth(t, dir, tc.provider, token, true), errFirst) {
				t.Fatalf("rejected refresh was not classified as terminal: %v", errFirst)
			}

			recordPath := filepath.Join(dir, ".refresh-state", rejFingerprint(tc.family, token))
			raw, errRead := os.ReadFile(recordPath)
			if errRead != nil {
				t.Fatalf("read refresh record %s: %v", recordPath, errRead)
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state", rejFingerprint(tc.family, token)+".json")); !os.IsNotExist(errStat) {
				t.Fatalf("record must not use a .json extension, stat err = %v", errStat)
			}
			text := string(raw)
			for _, forbidden := range []string{token, "old-access-token", "user@example.com", "acc-123"} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("record %q leaked %q", text, forbidden)
				}
			}
			doc := ojson.ParseBytes(raw)
			if doc.Get("state").String() != "rejected" || doc.Get("code").String() != "invalid_grant" || doc.Get("at").String() == "" {
				t.Fatalf("record = %s, want rejected/invalid_grant/at", raw)
			}
			entries, errDir := os.ReadDir(filepath.Join(dir, ".refresh-state"))
			if errDir != nil || len(entries) != 1 || entries[0].IsDir() {
				t.Fatalf("refresh-state entries = %v, err = %v", entries, errDir)
			}
			if got := entries[0].Name(); len(got) != 64 || strings.Contains(got, ".") {
				t.Fatalf("record file name = %q, want 64-char hex without extension", got)
			}

			svc.set(rejMode{status: http.StatusOK})
			_, errSecond := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, tc.provider, token, true), client)
			if errSecond == nil {
				t.Fatal("second refresh with recorded rejection returned nil error")
			}
			if got := svc.count(); got != 1 {
				t.Fatalf("provider calls after recorded rejection = %d, want 1", got)
			}
		})
	}
}

func TestStructured401InvalidGrantRecordsAndBlocks(t *testing.T) {
	for _, tc := range []struct {
		provider string
		family   string
	}{
		{"claude", "claude"},
		{"antigravity", "gemini"},
		{"google-ultra", "gemini"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			dir := t.TempDir()
			token := "structured-401-" + tc.provider
			svc := &rejFakeService{flavor: tc.provider, request: rejMode{status: http.StatusUnauthorized, body: `{"error":"invalid_grant"}`}}
			client := &http.Client{Transport: svc}
			_, errFirst := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, tc.provider, token, true), client)
			if errFirst == nil || svc.count() != 1 {
				t.Fatalf("first 401 structured rejection = err %v calls %d", errFirst, svc.count())
			}
			if res := refreshstate.ForDir(dir).Check(tc.family, token); res.Status != refreshstate.StatusRejected || res.Code != "invalid_grant" {
				t.Fatalf("record after 401 structured rejection = %+v", res)
			}
			svc.set(rejMode{status: http.StatusOK})
			_, errSecond := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, tc.provider, token, true), client)
			if errSecond == nil || svc.count() != 1 {
				t.Fatalf("second refresh = err %v calls %d, want blocked", errSecond, svc.count())
			}
		})
	}
}

func TestManagerLoginClearsRefreshStateRecord(t *testing.T) {
	for _, tc := range []struct {
		provider string
		family   string
		metadata map[string]any
	}{
		{
			provider: "claude",
			family:   refreshstate.FamilyClaude,
			metadata: map[string]any{"type": "claude", "access_token": "fresh", "refresh_token": "same-login-token", "expired": time.Now().Add(time.Hour).Format(time.RFC3339)},
		},
		{
			provider: "antigravity",
			family:   refreshstate.FamilyGemini,
			metadata: map[string]any{
				"type": "antigravity", "access_token": "fresh", "refresh_token": "same-login-token", antigravity.LoginAccountBindingKey: "binding-1",
				"expired": time.Now().Add(time.Hour).Format(time.RFC3339),
			},
		},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			dir := t.TempDir()
			const token = "same-login-token"
			if err := refreshstate.ForDir(dir).RecordRejected(tc.family, token, "invalid_grant", time.Now()); err != nil {
				t.Fatal(err)
			}
			recordPath := filepath.Join(dir, ".refresh-state", rejFingerprint(tc.family, token))
			if _, errStat := os.Stat(recordPath); errStat != nil {
				t.Fatalf("seed record missing: %v", errStat)
			}
			store := NewFileTokenStore()
			store.SetBaseDir(dir)
			record := &coreauth.Auth{ID: tc.provider + ".json", FileName: tc.provider + ".json", Provider: tc.provider, Metadata: tc.metadata}
			mgr := NewManager(store, &dummyAuthenticator{provider: tc.provider, record: record})
			if _, _, errLogin := mgr.Login(context.Background(), tc.provider, &internalconfig.Config{AuthDir: dir}, nil); errLogin != nil {
				t.Fatalf("Login error: %v", errLogin)
			}
			if _, errStat := os.Stat(recordPath); !os.IsNotExist(errStat) {
				t.Fatalf("login did not clear record, stat err = %v", errStat)
			}
		})
	}
}

func TestUnreadableRecordBlocksWithoutSendingOrRecording(t *testing.T) {
	dir := t.TempDir()
	const token = "unreadable-token"
	svc := &rejFakeService{flavor: "claude", request: rejMode{status: http.StatusOK}}
	client := &http.Client{Transport: svc}
	restore := refreshstate.SetHooksForTest(refreshstate.Hooks{
		Read: func(string) ([]byte, error) {
			return nil, errors.New("simulated read failure")
		},
	})
	_, err := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, "claude", token, true), client)
	restore()
	if err == nil {
		t.Fatal("unreadable refresh state allowed refresh")
	}
	if svc.count() != 0 {
		t.Fatalf("provider calls with unreadable state = %d, want 0", svc.count())
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
		t.Fatalf("unreadable state created .refresh-state, stat err = %v", errStat)
	}
	res, errRecover := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, "claude", token, true), client)
	if errRecover != nil || !res.Acquired {
		t.Fatalf("refresh after readable state = (%+v, %v), want acquired", res, errRecover)
	}
	if svc.count() != 1 {
		t.Fatalf("provider calls after readable state = %d, want 1", svc.count())
	}
}

func TestRejectedRefreshWithoutFolderUsesMemoryOnly(t *testing.T) {
	const token = "memory-only-rejected-token"
	makeAuth := func() *coreauth.Auth {
		return &coreauth.Auth{
			ID:       "memory-only-" + t.Name(),
			Provider: "claude",
			Metadata: map[string]any{
				"type":          "claude",
				"access_token":  "old-access",
				"refresh_token": token,
				"expired":       time.Now().Add(-time.Hour).Format(time.RFC3339),
			},
		}
	}
	svc := &rejFakeService{flavor: "claude", request: rejMode{status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`}}
	client := &http.Client{Transport: svc}
	_, err := RefreshCredential(context.Background(), rejTestConfig(), makeAuth(), client)
	if err == nil || svc.count() != 1 {
		t.Fatalf("first memory-only rejection = err %v calls %d", err, svc.count())
	}
	svc.set(rejMode{status: http.StatusOK})
	_, err = RefreshCredential(context.Background(), rejTestConfig(), makeAuth(), client)
	if err == nil || svc.count() != 1 {
		t.Fatalf("second memory-only rejection = err %v calls %d, want blocked", err, svc.count())
	}
	clearCredentialRefreshStateAfterLogin(makeAuth())
	res, err := RefreshCredential(context.Background(), rejTestConfig(), makeAuth(), client)
	if err != nil || !res.Acquired || svc.count() != 2 {
		t.Fatalf("after clearing memory rejection = (%+v, %v) calls %d", res, err, svc.count())
	}
}

func TestNonRejectionResponsesDoNotRecordAndRecover(t *testing.T) {
	cases := []struct {
		name string
		mode rejMode
	}{
		{"transport_error", rejMode{err: errors.New("dial tcp 127.0.0.1:1: connect: connection refused")}},
		{"canceled", rejMode{err: context.Canceled}},
		{"timeout_408_invalid_grant_body", rejMode{status: http.StatusRequestTimeout, body: `{"error":"invalid_grant"}`}},
		{"rate_429_invalid_grant_body", rejMode{status: http.StatusTooManyRequests, body: `{"error":"invalid_grant"}`}},
		{"server_500_invalid_grant_body", rejMode{status: http.StatusInternalServerError, body: `{"error":"invalid_grant"}`}},
		{"html_401_block", rejMode{status: http.StatusUnauthorized, body: `<html><body>login to wifi</body></html>`}},
		{"empty_401", rejMode{status: http.StatusUnauthorized, body: ``}},
		{"plain_text_401", rejMode{status: http.StatusUnauthorized, body: `proxy authentication required`}},
		{"invalid_request_400_mentions_invalid_grant", rejMode{status: http.StatusBadRequest, body: `{"error":"invalid_request","error_description":"missing parameter for invalid_grant test"}`}},
		{"html_400_mentions_invalid_grant", rejMode{status: http.StatusBadRequest, body: `<html>invalid_grant</html>`}},
		{"html_403_block", rejMode{status: http.StatusForbidden, body: `<html><body>Access blocked invalid_grant</body></html>`}},
		{"unreadable_400", rejMode{status: http.StatusBadRequest, body: `not a structured oauth answer`}},
		{"account_on_hold", rejMode{status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"account_on_hold","error_uri":"https://claude.ai/restricted?ref=1"}`}},
		{"tos_violation", rejMode{status: http.StatusForbidden, body: `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"blocked","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION"}]}}`}},
		{"invalid_client", rejMode{status: http.StatusBadRequest, body: `{"error":"invalid_client"}`}},
		{"invalid_client_401", rejMode{status: http.StatusUnauthorized, body: `{"error":"invalid_client"}`}},
		{"unauthorized_client", rejMode{status: http.StatusBadRequest, body: `{"error":"unauthorized_client"}`}},
		{"unauthorized_client_401", rejMode{status: http.StatusUnauthorized, body: `{"error":"unauthorized_client"}`}},
	}
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		for _, tc := range cases {
			t.Run(provider+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				token := "transient-" + provider + "-" + tc.name
				svc := &rejFakeService{flavor: provider, request: tc.mode}
				client := &http.Client{Transport: svc}
				_, err := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, provider, token, true), client)
				if err == nil {
					t.Fatal("failing refresh returned nil error")
				}
				if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
					t.Fatalf("non-rejection response created .refresh-state, stat err = %v", errStat)
				}

				svc.set(rejMode{status: http.StatusOK})
				callsBefore := svc.count()
				recoveryToken := token
				if provider == "claude" && tc.name == "rate_429_invalid_grant_body" {
					// Claude keeps a process-local 5s 429 block per token; use a fresh
					// token to verify no rejection record was written.
					recoveryToken = token + "-recovery"
				}
				res, errRecover := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, provider, recoveryToken, true), client)
				if errRecover != nil || !res.Acquired || res.Auth == nil {
					t.Fatalf("recovery refresh = (%+v, %v), want acquired", res, errRecover)
				}
				if got := svc.count(); got != callsBefore+1 {
					t.Fatalf("recovery provider calls = %d, want %d", got, callsBefore+1)
				}
				family, _ := refreshstate.FamilyForProvider(provider)
				rotated := refreshstate.ForDir(dir).Check(family, recoveryToken)
				wantNext := refreshstate.Fingerprint(family, "new-refresh")
				if rotated.Status != refreshstate.StatusRotated || rotated.Next != wantNext {
					t.Fatalf("successful refresh state = %+v, want rotated next=%s (old token replaced)", rotated, wantNext)
				}
			})
		}
	}
}

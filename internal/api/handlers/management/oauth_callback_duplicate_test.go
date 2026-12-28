package management

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func assertNoOAuthCallbackFiles(t *testing.T, authDir string) {
	t.Helper()
	entries, errRead := os.ReadDir(authDir)
	if errRead != nil {
		t.Fatalf("read auth dir: %v", errRead)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".oauth-") {
			t.Fatalf("unexpected leftover callback file %q", entry.Name())
		}
	}
}

func waitForNoOAuthCallbackFiles(t *testing.T, authDir string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, errRead := os.ReadDir(authDir)
		if errRead != nil {
			t.Fatalf("read auth dir: %v", errRead)
		}
		leftover := ""
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".oauth-") {
				leftover = entry.Name()
				break
			}
		}
		if leftover == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected leftover callback file %q", leftover)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOAuthCallbackSecondDeliveryAfterWaiterReadIsIgnored(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()
	state := "duplicate-second-delivery-state"
	RegisterOAuthSession(state, "anthropic")
	t.Cleanup(func() { CompleteOAuthSession(state) })

	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.POST("/oauth-callback", handler.PostOAuthCallback)
	postCallback := func(code string) int {
		body := fmt.Sprintf(`{"provider":"anthropic","code":%q,"state":%q}`, code, state)
		req := httptest.NewRequest(http.MethodPost, "/oauth-callback", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := postCallback("first-code"); code != http.StatusOK {
		t.Fatalf("first callback status = %d, want %d", code, http.StatusOK)
	}
	firstPath := filepath.Join(authDir, ".oauth-anthropic-"+state+".oauth")
	data, errRead := os.ReadFile(firstPath)
	if errRead != nil {
		t.Fatalf("read first callback file: %v", errRead)
	}
	var firstPayload oauthCallbackFilePayload
	if errDecode := json.Unmarshal(data, &firstPayload); errDecode != nil {
		t.Fatalf("decode first callback payload: %v", errDecode)
	}
	if firstPayload.Code != "first-code" || firstPayload.State != state {
		t.Fatalf("unexpected first callback payload: %+v", firstPayload)
	}
	// Simulate the waiter consuming the callback file before login completes.
	if errRemove := os.Remove(firstPath); errRemove != nil {
		t.Fatalf("remove first callback file: %v", errRemove)
	}
	if !IsOAuthSessionPending(state, "anthropic") {
		t.Fatal("session should still be pending after the waiter read the first file")
	}

	if code := postCallback("second-code"); code != http.StatusOK {
		t.Fatalf("second callback status = %d, want %d", code, http.StatusOK)
	}
	assertNoOAuthCallbackFiles(t, authDir)
}

func TestOAuthCallbackConcurrentDeliveryWritesSingleCode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	codes := []string{"concurrent-code-a", "concurrent-code-b"}
	for round := 0; round < 20; round++ {
		state := fmt.Sprintf("duplicate-concurrent-state-%d", round)
		authDir := t.TempDir()
		RegisterOAuthSession(state, "codex")

		type result struct {
			path string
			err  error
		}
		results := make([]result, len(codes))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, code := range codes {
			wg.Add(1)
			go func(i int, code string) {
				defer wg.Done()
				<-start
				path, errWrite := WriteOAuthCallbackFileForPendingSession(authDir, "codex", state, code, "")
				results[i] = result{path: path, err: errWrite}
			}(i, code)
		}
		close(start)
		wg.Wait()

		winnerCode := ""
		for i, res := range results {
			if res.err != nil {
				t.Fatalf("round %d callback %d error: %v", round, i, res.err)
			}
			if res.path == "" {
				continue
			}
			if winnerCode != "" {
				t.Fatalf("round %d both callbacks wrote callback files", round)
			}
			winnerCode = codes[i]
		}
		if winnerCode == "" {
			t.Fatalf("round %d no callback wrote a file", round)
		}

		callbackPath := filepath.Join(authDir, ".oauth-codex-"+state+".oauth")
		data, errRead := os.ReadFile(callbackPath)
		if errRead != nil {
			CompleteOAuthSession(state)
			t.Fatalf("round %d read callback file: %v", round, errRead)
		}
		var payload oauthCallbackFilePayload
		if errDecode := json.Unmarshal(data, &payload); errDecode != nil {
			CompleteOAuthSession(state)
			t.Fatalf("round %d decode callback payload: %v", round, errDecode)
		}
		if payload.Code != winnerCode || payload.State != state {
			CompleteOAuthSession(state)
			t.Fatalf("round %d payload = %+v, want code %q state %q", round, payload, winnerCode, state)
		}
		entries, errDir := os.ReadDir(authDir)
		if errDir != nil {
			CompleteOAuthSession(state)
			t.Fatalf("round %d read auth dir: %v", round, errDir)
		}
		for _, entry := range entries {
			if entry.Name() != filepath.Base(callbackPath) {
				CompleteOAuthSession(state)
				t.Fatalf("round %d unexpected leftover file %q", round, entry.Name())
			}
		}
		CompleteOAuthSession(state)
	}
}

func TestOAuthCallbackRetryAfterFirstWriteFailure(t *testing.T) {
	gin.SetMode(gin.TestMode)
	baseDir := t.TempDir()
	authDir := filepath.Join(baseDir, "auths")
	if errWrite := os.WriteFile(authDir, []byte("block auth dir"), 0o600); errWrite != nil {
		t.Fatalf("create blocking file: %v", errWrite)
	}
	state := "duplicate-retry-after-write-failure-state"
	RegisterOAuthSession(state, "devin")
	t.Cleanup(func() { CompleteOAuthSession(state) })

	if _, errWrite := WriteOAuthCallbackFileForPendingSession(authDir, "devin", state, "failed-code", ""); errWrite == nil {
		t.Fatal("expected first callback write to fail when auth dir is a file")
	}
	if !IsOAuthSessionPending(state, "devin") {
		t.Fatal("session should stay pending after a failed callback write")
	}
	if errRemove := os.Remove(authDir); errRemove != nil {
		t.Fatalf("remove blocking file: %v", errRemove)
	}

	path, errWrite := WriteOAuthCallbackFileForPendingSession(authDir, "devin", state, "retry-code", "")
	if errWrite != nil {
		t.Fatalf("retry callback write failed: %v", errWrite)
	}
	data, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatalf("read retry callback file: %v", errRead)
	}
	var payload oauthCallbackFilePayload
	if errDecode := json.Unmarshal(data, &payload); errDecode != nil {
		t.Fatalf("decode retry callback payload: %v", errDecode)
	}
	if payload.Code != "retry-code" || payload.State != state {
		t.Fatalf("unexpected retry callback payload: %+v", payload)
	}
}

func TestOAuthCallbackAfterTerminalStateKeepsResponse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name       string
		provider   string
		state      string
		finish     func(string)
		wantStatus int
		wantError  string
	}{
		{
			name:       "completed",
			provider:   "antigravity",
			state:      "duplicate-terminal-completed-state",
			finish:     func(state string) { CompleteOAuthSession(state) },
			wantStatus: http.StatusConflict,
			wantError:  "oauth flow is already completed",
		},
		{
			name:       "cancelled",
			provider:   "antigravity",
			state:      "duplicate-terminal-cancelled-state",
			finish:     func(state string) { CancelOAuthSession(state) },
			wantStatus: http.StatusNotFound,
			wantError:  "unknown or expired state",
		},
		{
			name:     "timed out",
			provider: "anthropic",
			state:    "duplicate-terminal-timeout-state",
			finish: func(state string) {
				SetOAuthSessionError(state, "Timeout waiting for OAuth callback")
			},
			wantStatus: http.StatusConflict,
			wantError:  "Timeout waiting for OAuth callback",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authDir := t.TempDir()
			RegisterOAuthSession(tc.state, tc.provider)
			tc.finish(tc.state)
			handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
			router := gin.New()
			router.POST("/oauth-callback", handler.PostOAuthCallback)
			body := fmt.Sprintf(`{"provider":%q,"code":"late-code","state":%q}`, tc.provider, tc.state)
			req := httptest.NewRequest(http.MethodPost, "/oauth-callback", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			var resp struct {
				Status string `json:"status"`
				Error  string `json:"error"`
			}
			if errDecode := json.Unmarshal(rec.Body.Bytes(), &resp); errDecode != nil {
				t.Fatalf("decode response: %v", errDecode)
			}
			if resp.Status != "error" || resp.Error != tc.wantError {
				t.Fatalf("response = %+v, want status error and error %q", resp, tc.wantError)
			}
			assertNoOAuthCallbackFiles(t, authDir)
		})
	}
}

func TestOAuthCallbackFirstErrorDeliveryEndsLogin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()
	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir, Port: 8317}, nil)
	originalFactory := newDevinOAuthService
	newDevinOAuthService = func(*config.Config) devinOAuthService { return &fakeDevinOAuthService{} }
	t.Cleanup(func() { newDevinOAuthService = originalFactory })

	router := gin.New()
	router.GET("/devin-auth-url", handler.RequestDevinToken)
	router.POST("/oauth-callback", handler.PostOAuthCallback)

	startRec := httptest.NewRecorder()
	router.ServeHTTP(startRec, httptest.NewRequest(http.MethodGet, "/devin-auth-url", nil))
	if startRec.Code != http.StatusOK {
		t.Fatalf("start status = %d: %s", startRec.Code, startRec.Body.String())
	}
	var start struct {
		State string `json:"state"`
	}
	if errDecode := json.Unmarshal(startRec.Body.Bytes(), &start); errDecode != nil || start.State == "" {
		t.Fatalf("decode start response: %v body=%s", errDecode, startRec.Body.String())
	}
	t.Cleanup(func() { CancelOAuthSession(start.State) })

	body := fmt.Sprintf(`{"provider":"devin","error":"access_denied","state":%q}`, start.State)
	cbReq := httptest.NewRequest(http.MethodPost, "/oauth-callback", strings.NewReader(body))
	cbReq.Header.Set("Content-Type", "application/json")
	cbRec := httptest.NewRecorder()
	router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("error callback status = %d: %s", cbRec.Code, cbRec.Body.String())
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, status, ok := GetOAuthSession(start.State)
		if ok && status == "Devin authorization denied" {
			break
		}
		if ok && status != "" {
			t.Fatalf("unexpected session error %q", status)
		}
		if time.Now().After(deadline) {
			t.Fatalf("error callback did not end login, status=%q ok=%v", status, ok)
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitForNoOAuthCallbackFiles(t, authDir)
}

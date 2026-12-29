package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

type providerHealthProxyFunc func(context.Context, string) bool

func (f providerHealthProxyFunc) Check(ctx context.Context, address string) bool {
	return f(ctx, address)
}

type providerHealthSpyLogger struct {
	calls atomic.Int32
}

func (l *providerHealthSpyLogger) LogRequest(string, string, map[string][]string, []byte, int, map[string][]string, []byte, []byte, []byte, []byte, []byte, []*interfaces.ErrorMessage, string, time.Time, time.Time) error {
	l.calls.Add(1)
	return nil
}

func (l *providerHealthSpyLogger) LogStreamingRequest(string, string, map[string][]string, []byte, string) (logging.StreamingLogWriter, error) {
	l.calls.Add(1)
	return nil, nil
}

func (l *providerHealthSpyLogger) IsEnabled() bool { return true }

type providerHealthUsageCapture struct {
	count atomic.Int32
}

func (c *providerHealthUsageCapture) HandleUsage(context.Context, coreusage.Record) {
	c.count.Add(1)
}

func clearProviderHealthEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(key, "")
	}
}

func providerHealthConfig(keys ...string) *config.Config {
	return &config.Config{
		SDKConfig: config.SDKConfig{APIKeys: keys},
		Debug:     true,
	}
}

func providerHealthAuth(id, provider string, now time.Time) *auth.Auth {
	return &auth.Auth{
		ID:       id,
		Provider: provider,
		Status:   auth.StatusActive,
		Metadata: map[string]any{
			"access_token":  "access-" + id,
			"refresh_token": "refresh-" + id,
			"email":         id + "@example.test",
			"expired":       now.Add(time.Hour).UTC().Format(time.RFC3339),
		},
	}
}

func registerProviderHealthAuth(t *testing.T, m *auth.Manager, a *auth.Auth) {
	t.Helper()
	if _, errRegister := m.Register(context.Background(), a); errRegister != nil {
		t.Fatalf("register %s: %v", a.ID, errRegister)
	}
}

func newProviderHealthServer(t *testing.T, cfg *config.Config, m *auth.Manager, opts ...ServerOption) *Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	if cfg == nil {
		cfg = providerHealthConfig("test-key")
	}
	if cfg.AuthDir == "" {
		cfg.AuthDir = t.TempDir()
	}
	cfg.LoggingToFile = false
	cfg.UsageStatisticsEnabled = false
	if m == nil {
		m = auth.NewManager(nil, nil, nil)
	}
	m.SetConfig(cfg)
	return NewServer(cfg, m, access.NewManager(), filepath.Join(cfg.AuthDir, "config.yaml"), opts...)
}

func requestProviderHealth(t *testing.T, server *Server, method, providerName, key string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(method, "/tt/health/"+providerName, nil)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	server.engine.ServeHTTP(recorder, req)
	return recorder
}

func decodeProviderHealth(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body map[string]any
	if errUnmarshal := json.Unmarshal(recorder.Body.Bytes(), &body); errUnmarshal != nil {
		t.Fatalf("decode body %q: %v", recorder.Body.String(), errUnmarshal)
	}
	if len(body) != 4 {
		t.Fatalf("body fields = %v, want exactly 4", body)
	}
	for _, key := range []string{"provider", "healthy", "reason", "record_not_saved"} {
		if _, ok := body[key]; !ok {
			t.Fatalf("body missing %q: %v", key, body)
		}
	}
	return body
}

func assertProviderHealth(t *testing.T, recorder *httptest.ResponseRecorder, status int, providerName string, healthy bool, reason string, recordNotSaved bool) {
	t.Helper()
	if recorder.Code != status {
		t.Fatalf("status = %d, want %d; body=%s", recorder.Code, status, recorder.Body.String())
	}
	body := decodeProviderHealth(t, recorder)
	if body["provider"] != providerName || body["healthy"] != healthy || body["reason"] != reason || body["record_not_saved"] != recordNotSaved {
		t.Fatalf("body = %v, want provider=%s healthy=%v reason=%q record_not_saved=%v", body, providerName, healthy, reason, recordNotSaved)
	}
}

func connectedHealthPipe() net.Conn {
	client, server := net.Pipe()
	_ = server.Close()
	return client
}

func TestProviderHealthAuthAndUnknownProvider(t *testing.T) {
	now := time.Now().UTC()
	server := newProviderHealthServer(t, providerHealthConfig("test-key"), nil)
	registerProviderHealthAuth(t, server.handlers.AuthManager, providerHealthAuth("claude-a", "claude", now))
	if rr := requestProviderHealth(t, server, http.MethodGet, "claude", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing key status = %d, want 401", rr.Code)
	}
	if rr := requestProviderHealth(t, server, http.MethodGet, "claude", "wrong-key"); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key status = %d, want 401", rr.Code)
	}
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if rr := requestProviderHealth(t, server, method, "unknown", "test-key"); rr.Code != http.StatusNotFound {
			t.Fatalf("%s unknown status = %d, want 404", method, rr.Code)
		} else if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s unknown Cache-Control = %q, want no-store", method, got)
		} else if method == http.MethodHead && rr.Body.Len() != 0 {
			t.Fatalf("HEAD unknown body = %q, want empty", rr.Body.String())
		}
	}
	if rr := requestProviderHealth(t, server, http.MethodGet, "unknown", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unknown without key status = %d, want 401 before 404", rr.Code)
	}
	if rr := requestProviderHealth(t, server, http.MethodGet, "CLAUDE", "test-key"); rr.Code != http.StatusNotFound {
		t.Fatalf("uppercase provider status = %d, want 404", rr.Code)
	}
	rrHead := requestProviderHealth(t, server, http.MethodHead, "claude", "test-key")
	if rrHead.Code != http.StatusOK || rrHead.Body.Len() != 0 {
		t.Fatalf("HEAD healthy = (%d, %q), want (200, empty)", rrHead.Code, rrHead.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, "/tt/health/claude", nil)
	req.Header.Set("X-Api-Key", "test-key")
	rrKey := httptest.NewRecorder()
	server.engine.ServeHTTP(rrKey, req)
	if rrKey.Code != http.StatusOK {
		t.Fatalf("X-Api-Key status = %d, want 200", rrKey.Code)
	}
}

func TestProviderHealthNoConfiguredKeysAlwaysUnauthorized(t *testing.T) {
	clearProviderHealthEnv(t)
	server := newProviderHealthServer(t, providerHealthConfig(), nil)
	for _, key := range []string{"", "anything"} {
		for _, providerName := range []string{"claude", "unknown"} {
			rr := requestProviderHealth(t, server, http.MethodGet, providerName, key)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("no-key server %s with header %q status = %d, want 401", providerName, key, rr.Code)
			}
			if rr.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", rr.Header().Get("Cache-Control"))
			}
		}
	}
}

type providerHealthReasonCase struct {
	name     string
	provider string
	setup    func(t *testing.T, cfg *config.Config, m *auth.Manager, now time.Time) *Server
	reason   string
}

func runProviderHealthReasonCases(t *testing.T, cases []providerHealthReasonCase) {
	t.Helper()
	now := time.Now().UTC()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearProviderHealthEnv(t)
			cfg := providerHealthConfig("test-key")
			m := auth.NewManager(nil, nil, nil)
			server := tc.setup(t, cfg, m, now)
			rr := requestProviderHealth(t, server, http.MethodGet, tc.provider, "test-key")
			assertProviderHealth(t, rr, http.StatusServiceUnavailable, tc.provider, false, tc.reason, false)
			head := requestProviderHealth(t, server, http.MethodHead, tc.provider, "test-key")
			if head.Code != http.StatusServiceUnavailable || head.Body.Len() != 0 {
				t.Fatalf("HEAD unhealthy = (%d, %q), want (503, empty)", head.Code, head.Body.String())
			}
		})
	}
}

func TestProviderHealthReasonsOverHTTP(t *testing.T) {
	runProviderHealthReasonCases(t, []providerHealthReasonCase{
		{
			name: "no_account", provider: "claude", reason: auth.HealthReasonNoAccount,
			setup: func(t *testing.T, cfg *config.Config, m *auth.Manager, _ time.Time) *Server {
				return newProviderHealthServer(t, cfg, m)
			},
		},
		{
			name: "credential_save_failed", provider: "gpt", reason: auth.HealthReasonCredentialSaveFailed,
			setup: func(t *testing.T, cfg *config.Config, m *auth.Manager, now time.Time) *Server {
				a := providerHealthAuth("save", "codex", now)
				a.CredentialSaveFailed = true
				registerProviderHealthAuth(t, m, a)
				return newProviderHealthServer(t, cfg, m)
			},
		},
		{
			name: "login_required", provider: "gemini", reason: auth.HealthReasonLoginRequired,
			setup: func(t *testing.T, cfg *config.Config, m *auth.Manager, now time.Time) *Server {
				a := providerHealthAuth("login", "antigravity", now)
				a.RequiresSignIn = true
				a.RefreshError = &auth.Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: http.StatusBadRequest}
				a.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
				registerProviderHealthAuth(t, m, a)
				return newProviderHealthServer(t, cfg, m)
			},
		},
		{
			name: "oauth_client_rejected", provider: "claude", reason: auth.HealthReasonOAuthClientRejected,
			setup: func(t *testing.T, cfg *config.Config, m *auth.Manager, now time.Time) *Server {
				a := providerHealthAuth("app", "claude", now)
				a.RequiresSignIn = true
				a.RefreshError = &auth.Error{Code: "unauthorized_client", Message: "unauthorized_client", HTTPStatus: http.StatusUnauthorized}
				a.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
				registerProviderHealthAuth(t, m, a)
				return newProviderHealthServer(t, cfg, m)
			},
		},
	})
}

func TestProviderHealthDisabledAndProxyReasonsOverHTTP(t *testing.T) {
	runProviderHealthReasonCases(t, []providerHealthReasonCase{
		{
			name: "account_disabled", provider: "claude", reason: auth.HealthReasonAccountDisabled,
			setup: func(t *testing.T, cfg *config.Config, m *auth.Manager, now time.Time) *Server {
				a := providerHealthAuth("disabled", "claude", now)
				a.Disabled = true
				a.Status = auth.StatusDisabled
				registerProviderHealthAuth(t, m, a)
				return newProviderHealthServer(t, cfg, m)
			},
		},
		{
			name: "proxy_not_configured", provider: "claude", reason: auth.HealthReasonProxyNotConfigured,
			setup: func(t *testing.T, cfg *config.Config, m *auth.Manager, now time.Time) *Server {
				proxyutil.SetRequireProxy(true)
				t.Cleanup(func() { proxyutil.SetRequireProxy(false) })
				registerProviderHealthAuth(t, m, providerHealthAuth("proxy-missing", "claude", now))
				return newProviderHealthServer(t, cfg, m)
			},
		},
		{
			name: "proxy_unreachable", provider: "claude", reason: auth.HealthReasonProxyUnreachable,
			setup: func(t *testing.T, cfg *config.Config, m *auth.Manager, now time.Time) *Server {
				a := providerHealthAuth("proxy-down", "claude", now)
				a.ProxyURL = "http://proxy-secret.example:18080"
				registerProviderHealthAuth(t, m, a)
				server := newProviderHealthServer(t, cfg, m)
				server.healthProxyChecker = providerHealthProxyFunc(func(context.Context, string) bool { return false })
				return server
			},
		},
	})
}

func TestProviderHealthOneUnhealthyFamilyDoesNotAffectOthers(t *testing.T) {
	now := time.Now().UTC()
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	registerProviderHealthAuth(t, m, providerHealthAuth("claude-ok", "claude", now))
	bad := providerHealthAuth("gpt-bad", "codex", now)
	bad.RequiresSignIn = true
	bad.RefreshError = &auth.Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: http.StatusBadRequest}
	bad.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
	registerProviderHealthAuth(t, m, bad)
	registerProviderHealthAuth(t, m, providerHealthAuth("gemini-ok", "vertex", now))
	server := newProviderHealthServer(t, cfg, m)
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "gpt", "test-key"), http.StatusServiceUnavailable, "gpt", false, auth.HealthReasonLoginRequired, false)
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "gemini", "test-key"), http.StatusOK, "gemini", true, "", false)
}

func TestProviderHealthRecordNotSavedOverHTTP(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	restore := refreshstate.SetHooksForTest(refreshstate.Hooks{
		Write: func(string, []byte, os.FileMode) error { return errors.New("disk full") },
		Wait:  func(context.Context, time.Duration) bool { return false },
	})
	defer restore()
	if errRecord := refreshstate.ForDir(dir).RecordRejected(refreshstate.FamilyClaude, "rt-pending", "invalid_grant", now); errRecord == nil {
		t.Fatal("RecordRejected succeeded with failing write hook")
	}
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	a := providerHealthAuth("pending", "claude", now)
	a.Attributes = map[string]string{auth.AttributePath: filepath.Join(dir, "claude-pending.json")}
	a.Metadata["refresh_token"] = "rt-pending"
	a.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
	registerProviderHealthAuth(t, m, a)
	server := newProviderHealthServer(t, cfg, m)
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusServiceUnavailable, "claude", false, auth.HealthReasonLoginRequired, true)
}

func TestProviderHealthProxyEnvironmentAndRetry(t *testing.T) {
	now := time.Now().UTC()
	t.Run("environment_proxy", func(t *testing.T) {
		clearProviderHealthEnv(t)
		t.Setenv("HTTPS_PROXY", "http://env-proxy.example:8080")
		t.Setenv("https_proxy", "http://env-proxy.example:8080")
		var mu sync.Mutex
		var dialed []string
		checker := proxyutil.NewProxyHealthChecker(proxyutil.ProxyHealthCheckerOptions{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, addr)
				mu.Unlock()
				return connectedHealthPipe(), nil
			},
		})
		cfg := providerHealthConfig("test-key")
		m := auth.NewManager(nil, nil, nil)
		registerProviderHealthAuth(t, m, providerHealthAuth("env", "antigravity", now))
		server := newProviderHealthServer(t, cfg, m)
		server.healthProxyChecker = checker
		assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "gemini", "test-key"), http.StatusOK, "gemini", true, "", false)
		mu.Lock()
		defer mu.Unlock()
		if len(dialed) != 1 || dialed[0] != "env-proxy.example:8080" {
			t.Fatalf("dialed = %v, want env-proxy.example:8080", dialed)
		}
	})
	t.Run("first_failure_then_success", func(t *testing.T) {
		var dials atomic.Int32
		checker := proxyutil.NewProxyHealthChecker(proxyutil.ProxyHealthCheckerOptions{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return nil, errors.New("first attempt failed")
				}
				return connectedHealthPipe(), nil
			},
		})
		cfg := providerHealthConfig("test-key")
		m := auth.NewManager(nil, nil, nil)
		a := providerHealthAuth("retry", "claude", now)
		a.ProxyURL = "http://proxy.example:18080"
		registerProviderHealthAuth(t, m, a)
		server := newProviderHealthServer(t, cfg, m)
		server.healthProxyChecker = checker
		assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)
		if got := dials.Load(); got != 2 {
			t.Fatalf("dial attempts = %d, want 2", got)
		}
		assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)
		if got := dials.Load(); got != 2 {
			t.Fatalf("dial attempts after cache = %d, want 2", got)
		}
	})
}

func TestProviderHealthProxyAcceptsWithoutResponse(t *testing.T) {
	now := time.Now().UTC()
	listener, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatalf("listen: %v", errListen)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, errAccept := listener.Accept()
		if errAccept == nil {
			accepted <- conn
		}
	}()
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	a := providerHealthAuth("silent", "claude", now)
	a.ProxyURL = "http://" + listener.Addr().String()
	registerProviderHealthAuth(t, m, a)
	server := newProviderHealthServer(t, cfg, m)
	start := time.Now()
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("elapsed = %s, want quick TCP-only check", elapsed)
	}
	select {
	case conn := <-accepted:
		_ = conn.Close()
	case <-time.After(time.Second):
		t.Fatal("proxy did not accept TCP connection")
	}
}

func TestProviderHealthProxyTimeoutWithinDeadline(t *testing.T) {
	now := time.Now().UTC()
	var dials atomic.Int32
	checker := proxyutil.NewProxyHealthChecker(proxyutil.ProxyHealthCheckerOptions{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dials.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	a := providerHealthAuth("timeout", "claude", now)
	a.ProxyURL = "http://proxy-timeout.example:18080"
	registerProviderHealthAuth(t, m, a)
	server := newProviderHealthServer(t, cfg, m)
	server.healthProxyChecker = checker
	start := time.Now()
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusServiceUnavailable, "claude", false, auth.HealthReasonProxyUnreachable, false)
	if elapsed := time.Since(start); elapsed > 4500*time.Millisecond {
		t.Fatalf("elapsed = %s, want within 4.5s", elapsed)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dial attempts = %d, want 2", got)
	}
}

func TestProviderHealthConcurrentQueriesDialProxyOnce(t *testing.T) {
	now := time.Now().UTC()
	var dials atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	checker := proxyutil.NewProxyHealthChecker(proxyutil.ProxyHealthCheckerOptions{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return connectedHealthPipe(), nil
		},
	})
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	a := providerHealthAuth("concurrent", "claude", now)
	a.ProxyURL = "http://proxy-20.example:18080"
	registerProviderHealthAuth(t, m, a)
	server := newProviderHealthServer(t, cfg, m)
	server.healthProxyChecker = checker
	var wg sync.WaitGroup
	results := make(chan int, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- requestProviderHealth(t, server, http.MethodGet, "claude", "test-key").Code
		}()
	}
	<-started
	close(release)
	wg.Wait()
	close(results)
	for code := range results {
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dial attempts = %d, want 1", got)
	}
}

func TestProviderHealthNoUsageNoRequestLogAndChangeLog(t *testing.T) {
	now := time.Now().UTC()
	spy := &providerHealthSpyLogger{}
	cfg := providerHealthConfig("test-key")
	cfg.RequestLog = true
	m := auth.NewManager(nil, nil, nil)
	a := providerHealthAuth("secret-account", "claude", now)
	a.FileName = "claude-secret-file.json"
	a.Metadata["email"] = "secret-user@example.test"
	a.Metadata["access_token"] = "secret-access-token"
	a.Metadata["refresh_token"] = "secret-refresh-token"
	a.ProxyURL = "http://proxy-secret.example:18080"
	registerProviderHealthAuth(t, m, a)
	server := newProviderHealthServer(t, cfg, m, WithRequestLoggerFactory(func(*config.Config, string) logging.RequestLogger { return spy }))
	var proxyOK atomic.Bool
	proxyOK.Store(true)
	server.healthProxyChecker = providerHealthProxyFunc(func(context.Context, string) bool { return proxyOK.Load() })
	logger := log.StandardLogger()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	previousLevel := logger.GetLevel()
	hook := test.NewLocal(logger)
	logger.SetLevel(log.InfoLevel)
	t.Cleanup(func() { logger.ReplaceHooks(previousHooks); logger.SetLevel(previousLevel) })

	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)
	requestProviderHealth(t, server, http.MethodHead, "claude", "test-key")
	if countProviderHealthLogs(hook) != 0 {
		t.Fatalf("healthy queries logged %d change lines, want 0", countProviderHealthLogs(hook))
	}
	proxyOK.Store(false)
	rr := requestProviderHealth(t, server, http.MethodGet, "claude", "test-key")
	assertProviderHealth(t, rr, http.StatusServiceUnavailable, "claude", false, auth.HealthReasonProxyUnreachable, false)
	requestProviderHealth(t, server, http.MethodGet, "claude", "test-key")
	if count := countProviderHealthLogs(hook); count != 1 {
		t.Fatalf("change log lines = %d, want 1", count)
	}
	proxyOK.Store(true)
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)
	if count := countProviderHealthLogs(hook); count != 2 {
		t.Fatalf("change log lines after recovery = %d, want 2", count)
	}
	if got := spy.calls.Load(); got != 0 {
		t.Fatalf("request logger calls = %d, want 0", got)
	}
	entries := hook.AllEntries()
	text := formatProviderHealthLogEntries(entries)
	for _, secret := range []string{"secret-user@example.test", "secret-access-token", "secret-refresh-token", "claude-secret-file.json", "proxy-secret.example:18080", "secret-account"} {
		if strings.Contains(text, secret) || strings.Contains(rr.Body.String(), secret) {
			t.Fatalf("health response/log leaked %q", secret)
		}
	}
	if !strings.Contains(text, "claude") || !strings.Contains(text, auth.HealthReasonProxyUnreachable) {
		t.Fatalf("change log missing provider/reason: %q", text)
	}
	if strings.Contains(text, `"/tt/health`) {
		t.Fatalf("health request was logged by access logger: %q", text)
	}
}

// A caller that leaves while the proxy is being checked must not be recorded as
// an unreachable proxy.
func TestProviderHealthAbandonedQueryRecordsNothing(t *testing.T) {
	m := auth.NewManager(nil, nil, nil)
	a := providerHealthAuth("abandoned", "claude", time.Now())
	a.ProxyURL = "http://127.0.0.1:18080"
	registerProviderHealthAuth(t, m, a)
	server := newProviderHealthServer(t, nil, m)
	server.healthProxyChecker = providerHealthProxyFunc(func(ctx context.Context, _ string) bool { return ctx.Err() == nil })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "/tt/health/claude", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer test-key")
	server.engine.ServeHTTP(httptest.NewRecorder(), req)
	if state, seen := server.healthLogSeen["claude"]; seen {
		t.Fatalf("abandoned query recorded %+v", state)
	}
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)
}

// The Claude and GPT transports never read HTTPS_PROXY, so with require-proxy it
// does not count as a configured proxy for them.
func TestProviderHealthEnvironmentProxyMatchesTransports(t *testing.T) {
	// Direct transports are shared by the whole process once built, so another test
	// that used one would decide this result. Start from a fresh process.
	if os.Getenv("TT_TEST_FRESH_PROCESS") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), "TT_TEST_FRESH_PROCESS=1")
		if out, errRun := cmd.CombinedOutput(); errRun != nil {
			t.Fatalf("%v\n%s", errRun, out)
		}
		return
	}
	clearProviderHealthEnv(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	proxyutil.SetRequireProxy(true)
	t.Cleanup(func() { proxyutil.SetRequireProxy(false) })
	for _, tc := range []struct{ provider, family, url string }{
		{"claude", "claude", "https://api.anthropic.com/v1/messages"},
		{"codex", "gpt", "https://chatgpt.com/backend-api/codex/responses"},
	} {
		cfg := providerHealthConfig("test-key")
		m := auth.NewManager(nil, nil, nil)
		a := providerHealthAuth("transport-"+tc.provider, tc.provider, time.Now())
		registerProviderHealthAuth(t, m, a)
		server := newProviderHealthServer(t, cfg, m)
		assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, tc.family, "test-key"), http.StatusServiceUnavailable, tc.family, false, auth.HealthReasonProxyNotConfigured, false)
		req, errReq := http.NewRequest(http.MethodPost, tc.url, nil)
		if errReq != nil {
			t.Fatal(errReq)
		}
		if _, errDo := helps.NewUtlsHTTPClient(context.Background(), cfg, a, time.Second).Do(req); errDo == nil || !strings.Contains(errDo.Error(), proxyutil.ErrProxyRequired.Error()) {
			t.Fatalf("%s request = %v, want blocked by require-proxy", tc.provider, errDo)
		}
	}
}

func TestProviderHealthBlockedInExampleKeySafeMode(t *testing.T) {
	m := auth.NewManager(nil, nil, nil)
	registerProviderHealthAuth(t, m, providerHealthAuth("safe-mode", "claude", time.Now()))
	server := newProviderHealthServer(t, providerHealthConfig("your-api-key-1"), m, WithExampleAPIKeySafeMode())
	if rec := requestProviderHealth(t, server, http.MethodGet, "claude", "your-api-key-1"); rec.Code != http.StatusForbidden {
		t.Fatalf("health in safe mode = %d, want the same 403 as requests", rec.Code)
	}
}

func countProviderHealthLogs(hook *test.Hook) int {
	count := 0
	for _, entry := range hook.AllEntries() {
		message := fmt.Sprint(entry.Message, entry.Data)
		if strings.Contains(message, "provider health changed") {
			count++
		}
	}
	return count
}

func formatProviderHealthLogEntries(entries []*log.Entry) string {
	var builder strings.Builder
	for _, entry := range entries {
		builder.WriteString(entry.Message)
		builder.WriteString(" ")
		fmt.Fprint(&builder, entry.Data)
		builder.WriteString("\n")
	}
	return builder.String()
}

func TestProviderHealthNeverContactsUpstreamsOrUsage(t *testing.T) {
	now := time.Now().UTC()
	var providerHits, authHits atomic.Int32
	providerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		providerHits.Add(1)
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(providerSrv.Close)
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		authHits.Add(1)
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(authSrv.Close)
	capture := &providerHealthUsageCapture{}
	coreusage.RegisterNamedPlugin("provider-health-test", capture)
	t.Cleanup(func() { coreusage.RegisterNamedPlugin("provider-health-test", noopProviderHealthUsage{}) })
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	for _, providerName := range []string{"claude", "codex", "gemini"} {
		a := providerHealthAuth("active-"+providerName, providerName, now)
		if a.Attributes == nil {
			a.Attributes = map[string]string{}
		}
		a.Attributes["base_url"] = providerSrv.URL
		registerProviderHealthAuth(t, m, a)
	}
	server := newProviderHealthServer(t, cfg, m)
	for _, providerName := range []string{"claude", "gpt", "gemini"} {
		assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, providerName, "test-key"), http.StatusOK, providerName, true, "", false)
	}
	if providerHits.Load() != 0 || authHits.Load() != 0 {
		t.Fatalf("upstream hits provider=%d auth=%d, want 0/0", providerHits.Load(), authHits.Load())
	}
	if capture.count.Load() != 0 {
		t.Fatalf("usage records = %d, want 0", capture.count.Load())
	}
}

type noopProviderHealthUsage struct{}

func (noopProviderHealthUsage) HandleUsage(context.Context, coreusage.Record) {}

func TestProviderHealthSameFamilyGoodAndBadAccountIs200(t *testing.T) {
	now := time.Now().UTC()
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	bad := providerHealthAuth("bad", "claude", now)
	bad.RequiresSignIn = true
	bad.RefreshError = &auth.Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: http.StatusBadRequest}
	bad.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
	registerProviderHealthAuth(t, m, bad)
	registerProviderHealthAuth(t, m, providerHealthAuth("good", "claude", now))
	server := newProviderHealthServer(t, cfg, m)
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusOK, "claude", true, "", false)
}

func TestProviderHealthReasonPriorityOverHTTP(t *testing.T) {
	now := time.Now().UTC()
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	save := providerHealthAuth("save", "claude", now)
	save.CredentialSaveFailed = true
	registerProviderHealthAuth(t, m, save)
	login := providerHealthAuth("login", "claude", now)
	login.RequiresSignIn = true
	login.RefreshError = &auth.Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: http.StatusBadRequest}
	login.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
	registerProviderHealthAuth(t, m, login)
	server := newProviderHealthServer(t, cfg, m)
	assertProviderHealth(t, requestProviderHealth(t, server, http.MethodGet, "claude", "test-key"), http.StatusServiceUnavailable, "claude", false, auth.HealthReasonCredentialSaveFailed, false)
}

func TestProviderHealthQuotaAndTransientStayHealthyForFiveMinutes(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	cfg := providerHealthConfig("test-key")
	m := auth.NewManager(nil, nil, nil)
	quota := providerHealthAuth("quota", "claude", now)
	quota.Quota = auth.QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: now.Add(time.Hour)}
	registerProviderHealthAuth(t, m, quota)
	rate := providerHealthAuth("rate", "claude", now)
	rate.Unavailable = true
	rate.NextRetryAfter = now.Add(time.Hour)
	rate.LastError = &auth.Error{Code: "rate_limit_exceeded", Message: "429", HTTPStatus: http.StatusTooManyRequests, Retryable: true}
	registerProviderHealthAuth(t, m, rate)
	transient := providerHealthAuth("transient", "claude", now)
	transient.Metadata["expired"] = now.Add(-time.Minute).UTC().Format(time.RFC3339)
	transient.RefreshError = &auth.Error{Code: "refresh_failed", Message: "temporary outage", HTTPStatus: http.StatusServiceUnavailable, Retryable: true}
	registerProviderHealthAuth(t, m, transient)
	server := newProviderHealthServer(t, cfg, m)
	server.healthNow = func() time.Time { return now }
	first := requestProviderHealth(t, server, http.MethodGet, "claude", "test-key")
	assertProviderHealth(t, first, http.StatusOK, "claude", true, "", false)
	now = now.Add(5 * time.Minute)
	second := requestProviderHealth(t, server, http.MethodGet, "claude", "test-key")
	assertProviderHealth(t, second, http.StatusOK, "claude", true, "", false)
	if first.Body.String() != second.Body.String() {
		t.Fatalf("body changed over 5 minutes: %q vs %q", first.Body.String(), second.Body.String())
	}
}

func TestProviderHealthLeavesHealthzUnchanged(t *testing.T) {
	server := newProviderHealthServer(t, providerHealthConfig("test-key"), nil)
	beforeGet := httptest.NewRecorder()
	server.engine.ServeHTTP(beforeGet, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	beforeHead := httptest.NewRecorder()
	server.engine.ServeHTTP(beforeHead, httptest.NewRequest(http.MethodHead, "/healthz", nil))
	requestProviderHealth(t, server, http.MethodGet, "claude", "test-key")
	afterGet := httptest.NewRecorder()
	server.engine.ServeHTTP(afterGet, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	afterHead := httptest.NewRecorder()
	server.engine.ServeHTTP(afterHead, httptest.NewRequest(http.MethodHead, "/healthz", nil))
	if beforeGet.Code != http.StatusOK || beforeGet.Body.String() != `{"status":"ok"}` {
		t.Fatalf("GET /healthz before = (%d, %q)", beforeGet.Code, beforeGet.Body.String())
	}
	if afterGet.Code != beforeGet.Code || afterGet.Body.String() != beforeGet.Body.String() {
		t.Fatalf("GET /healthz after = (%d, %q), want unchanged", afterGet.Code, afterGet.Body.String())
	}
	if beforeHead.Code != http.StatusOK || beforeHead.Body.Len() != 0 || afterHead.Code != beforeHead.Code || afterHead.Body.Len() != 0 {
		t.Fatalf("HEAD /healthz changed: before=(%d,%q) after=(%d,%q)", beforeHead.Code, beforeHead.Body.String(), afterHead.Code, afterHead.Body.String())
	}
}

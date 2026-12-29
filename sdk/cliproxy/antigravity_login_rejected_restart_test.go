package cliproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/googleultra"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

const loginRejectedWireCode = "upstream_authentication_required"

type fakeAuthUpstream struct {
	mu              sync.Mutex
	tokenCalls      int
	tokenStatus     int
	tokenBody       string
	catalogModels   []string
	catalogStatus   int
	catalogCalls    int
	catalogAuth     []string
	catalogGate     chan struct{} // when set, catalog replies wait until it closes
	generationCalls int
	inferenceAuth   []string
}

func newFakeAuthUpstream() *fakeAuthUpstream {
	return &fakeAuthUpstream{
		tokenStatus:   http.StatusBadRequest,
		tokenBody:     `{"error":"invalid_grant","error_description":"Bad Request"}`,
		catalogModels: []string{"gemini-3-flash"},
		catalogStatus: http.StatusOK,
	}
}

func (f *fakeAuthUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/token", "/v1/oauth/token", "/oauth/token", "/api/accounts/oauth/token":
		f.serveToken(w)
	case "/v1internal:fetchAvailableModels":
		f.serveAntigravityCatalog(w, r)
	case "/v1internal:generateContent":
		f.serveAntigravityGeneration(w, r, false)
	case "/v1internal:streamGenerateContent":
		f.serveAntigravityGeneration(w, r, true)
	case "/v1internal:countTokens":
		writeTestJSON(w, http.StatusOK, `{"totalTokens":1}`)
	default:
		writeTestJSON(w, http.StatusNotFound, `{"error":"not found"}`)
	}
}

func (f *fakeAuthUpstream) serveToken(w http.ResponseWriter) {
	f.mu.Lock()
	f.tokenCalls++
	status, body := f.tokenStatus, f.tokenBody
	f.mu.Unlock()
	writeTestJSON(w, status, body)
}

func (f *fakeAuthUpstream) serveAntigravityCatalog(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.catalogCalls++
	f.catalogAuth = append(f.catalogAuth, r.Header.Get("Authorization"))
	gate := f.catalogGate
	f.mu.Unlock()
	if gate != nil {
		<-gate
	}
	f.mu.Lock()
	status := f.catalogStatus
	models := append([]string(nil), f.catalogModels...)
	f.mu.Unlock()
	if status != http.StatusOK {
		writeTestJSON(w, status, `{"error":{"code":500,"message":"catalog unavailable"}}`)
		return
	}
	entries := make(map[string]any, len(models))
	for _, id := range models {
		entries[id] = map[string]any{"displayName": id, "maxTokens": 1048576, "maxOutputTokens": 65536}
	}
	raw, _ := json.Marshal(map[string]any{"models": entries})
	writeTestJSON(w, http.StatusOK, string(raw))
}

func (f *fakeAuthUpstream) serveAntigravityGeneration(w http.ResponseWriter, r *http.Request, stream bool) {
	f.mu.Lock()
	f.generationCalls++
	f.inferenceAuth = append(f.inferenceAuth, r.Header.Get("Authorization"))
	f.mu.Unlock()
	payload := `{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2}}}`
	if !stream {
		writeTestJSON(w, http.StatusOK, payload)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(w, "data: "+payload+"\n\n")
}

func (f *fakeAuthUpstream) tokenCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenCalls
}

func (f *fakeAuthUpstream) inferenceCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.generationCalls
}

func writeTestJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func newLoopbackRedirectTransport(target *url.URL) *http.Transport {
	targetAddr := target.Host
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err == nil && isLoopbackHost(host) {
			return dialer.DialContext(ctx, network, addr)
		}
		return dialer.DialContext(ctx, network, targetAddr)
	}
	return &http.Transport{
		DialContext:       dial,
		DialTLSContext:    dial,
		ForceAttemptHTTP2: false,
		IdleConnTimeout:   30 * time.Second,
	}
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.Trim(host, "[]")) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

type realServiceHarness struct {
	t        *testing.T
	backend  *fakeAuthUpstream
	svc      *Service
	baseURL  string
	client   *http.Client
	authDir  string
	authIDs  []string
	cancel   context.CancelFunc
	done     chan error
	stopOnce sync.Once
}

func prepareHarnessAuth(t *testing.T, files map[string]map[string]any, seed func(string)) (string, []string) {
	t.Helper()
	resetAntigravityCapabilityCache()
	registry.SetLocalModelCatalogs(true)
	authDir := t.TempDir()
	ids := make([]string, 0, len(files))
	for name, metadata := range files {
		writeAuthMetadata(t, authDir, name, metadata)
		ids = append(ids, name)
	}
	slices.Sort(ids)
	if seed != nil {
		seed(authDir)
	}
	return authDir, ids
}

func installHarnessTransport(t *testing.T, backend *fakeAuthUpstream) <-chan string {
	t.Helper()
	backendServer := httptest.NewServer(backend)
	t.Setenv("ANTIGRAVITY_MODEL_ENDPOINT_URL", backendServer.URL)
	target, err := url.Parse(backendServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	baseTransport := newLoopbackRedirectTransport(target)
	previousTransport := http.DefaultTransport
	http.DefaultTransport = baseTransport
	previousHook := modelRegistrationTaskPostRunHook
	registered := make(chan string, 32)
	modelRegistrationTaskPostRunHook = func(authID string) {
		select {
		case registered <- authID:
		default:
		}
		if previousHook != nil {
			previousHook(authID)
		}
	}
	t.Cleanup(func() {
		http.DefaultTransport = previousTransport
		modelRegistrationTaskPostRunHook = previousHook
		registry.SetLocalModelCatalogs(false)
		baseTransport.CloseIdleConnections()
		backendServer.Close()
	})
	return registered
}

func startRealService(t *testing.T, backend *fakeAuthUpstream, files map[string]map[string]any, configure func(*config.Config), seed func(string)) *realServiceHarness {
	t.Helper()
	if backend == nil {
		backend = newFakeAuthUpstream()
	}
	authDir, ids := prepareHarnessAuth(t, files, seed)
	registered := installHarnessTransport(t, backend)
	port := freeLocalPort(t)
	cfg := &config.Config{
		Host:    "127.0.0.1",
		Port:    port,
		AuthDir: authDir,
		GoogleUltra: config.GoogleUltraConfig{
			ClientID:      "test-google-ultra-client-id",
			ClientSecret:  "test-google-ultra-client-secret",
			ClientVersion: "test-client/1.0",
		},
	}
	if configure != nil {
		configure(cfg)
	}
	cfgPath := filepath.Join(authDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := NewBuilder().WithConfig(cfg).WithConfigPath(cfgPath).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	h := &realServiceHarness{
		t:       t,
		backend: backend,
		svc:     svc,
		baseURL: fmt.Sprintf("http://127.0.0.1:%d", port),
		authDir: authDir,
		authIDs: ids,
	}
	h.client = &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second}
	t.Cleanup(h.stop)
	t.Cleanup(func() { h.client.CloseIdleConnections() })
	runCtx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan error, 1)
	go func() { h.done <- svc.Run(runCtx) }()
	h.waitForPort()
	h.waitForInitialRegistration(registered)
	return h
}

func (h *realServiceHarness) stop() {
	h.stopOnce.Do(func() {
		if h.cancel != nil {
			h.cancel()
		}
		if h.done != nil {
			select {
			case err := <-h.done:
				if err != nil && !errors.Is(err, context.Canceled) {
					h.t.Errorf("service.Run error: %v", err)
				}
			case <-time.After(10 * time.Second):
				h.t.Errorf("timed out waiting for service.Run to stop")
			}
		}
		// Catalog persistence outlives Run and still writes to the temporary login directory.
		h.waitForCatalogWork()
		for _, id := range h.authIDs {
			registry.GetGlobalRegistry().UnregisterClient(id)
		}
		resetAntigravityCapabilityCache()
	})
}

func (h *realServiceHarness) waitForPort() {
	h.t.Helper()
	hostPort := strings.TrimPrefix(h.baseURL, "http://")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", hostPort, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for service port %s", hostPort)
}

func (h *realServiceHarness) waitForInitialRegistration(registered <-chan string) {
	h.t.Helper()
	if len(h.authIDs) == 0 {
		return
	}
	pending := make(map[string]bool, len(h.authIDs))
	for _, id := range h.authIDs {
		pending[id] = true
	}
	deadline := time.After(10 * time.Second)
	for len(pending) > 0 {
		select {
		case id := <-registered:
			delete(pending, id)
		case err := <-h.done:
			h.t.Fatalf("service exited before model registration: %v", err)
		case <-deadline:
			h.t.Fatalf("timed out waiting for model registration of %v", pending)
		}
	}
}

// waitForCatalogWork waits until no catalog refresh or persistence is active.
// WaitAntigravityProbes must not run while the service can still queue work.
func (h *realServiceHarness) waitForCatalogWork() {
	h.t.Helper()
	h.waitFor("catalog work to finish", func() bool {
		h.svc.antigravityProbeMu.Lock()
		defer h.svc.antigravityProbeMu.Unlock()
		return len(h.svc.antigravityRefreshPending) == 0 && len(h.svc.antigravityPersistPending) == 0
	})
}

func (h *realServiceHarness) waitFor(desc string, fn func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for %s", desc)
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func writeAuthMetadata(t *testing.T, dir, name string, metadata map[string]any) {
	t.Helper()
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func authMetadata(t *testing.T, provider, token string, expired bool) map[string]any {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	if expired {
		expires = time.Now().Add(-time.Hour)
	}
	metadata := map[string]any{
		"type":          provider,
		"access_token":  "access-" + token,
		"refresh_token": token,
		"expired":       expires.UTC().Format(time.RFC3339),
	}
	if provider == "antigravity" {
		metadata["project_id"] = "test-project"
	}
	if provider == "google-ultra" {
		_, jwk, err := googleultra.GenerateDPoPKey()
		if err != nil {
			t.Fatal(err)
		}
		metadata["dpop"] = googleultra.DPoPToMetadataMap(&googleultra.DPoPConfig{JWK: jwk})
	}
	return metadata
}

func seedRejectedLogin(t *testing.T, dir, provider, token string) {
	t.Helper()
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok {
		t.Fatalf("no refresh family for %s", provider)
	}
	if err := refreshstate.ForDir(dir).RecordRejected(family, token, "invalid_grant", time.Now()); err != nil {
		t.Fatal(err)
	}
}

type apiReply struct {
	status  int
	code    string
	message string
	body    string
}

func (h *realServiceHarness) post(path, body string) apiReply {
	h.t.Helper()
	resp, err := h.client.Post(h.baseURL+path, "application/json", strings.NewReader(body))
	if err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("read POST %s: %v", path, err)
	}
	return apiReply{
		status:  resp.StatusCode,
		code:    ojson.GetBytesNoCopy(raw, "error.code").String(),
		message: ojson.GetBytesNoCopy(raw, "error.message").String(),
		body:    string(raw),
	}
}

func (h *realServiceHarness) chat(model string) apiReply {
	h.t.Helper()
	return h.post("/v1/chat/completions", fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}]}`, model))
}

func (h *realServiceHarness) modelIDs() []string {
	h.t.Helper()
	resp, err := h.client.Get(h.baseURL + "/v1/models")
	if err != nil {
		h.t.Fatalf("GET /v1/models: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("read /v1/models: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("GET /v1/models status=%d body=%s", resp.StatusCode, raw)
	}
	root := ojson.ParseBytes(raw)
	ids := make([]string, 0)
	for _, item := range root.Get("data").Array() {
		if id := strings.TrimSpace(item.Get("id").String()); id != "" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

type interfaceCase struct {
	name string
	path string
	body string
}

func loginRequiredCases(model string) []interfaceCase {
	cases := make([]interfaceCase, 0, 10)
	for _, stream := range []bool{false, true} {
		mode := "nonstream"
		if stream {
			mode = "stream"
		}
		geminiPath := "/v1beta/models/" + model + ":generateContent"
		if stream {
			geminiPath = "/v1beta/models/" + model + ":streamGenerateContent?alt=sse"
		}
		cases = append(cases,
			interfaceCase{"claude_messages_" + mode, "/v1/messages", fmt.Sprintf(`{"model":%q,"max_tokens":8,"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, model, stream)},
			interfaceCase{"openai_chat_" + mode, "/v1/chat/completions", fmt.Sprintf(`{"model":%q,"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, model, stream)},
			interfaceCase{"openai_responses_" + mode, "/v1/responses", fmt.Sprintf(`{"model":%q,"stream":%t,"input":"hi"}`, model, stream)},
			interfaceCase{"gemini_" + mode, geminiPath, `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`},
		)
	}
	cases = append(cases,
		interfaceCase{"claude_count_tokens", "/v1/messages/count_tokens", fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}]}`, model)},
		interfaceCase{"gemini_count_tokens", "/v1beta/models/" + model + ":countTokens", `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`},
	)
	return cases
}

func (h *realServiceHarness) assertAllInterfaces(t *testing.T, model string, wantStatus int, wantCode string) {
	t.Helper()
	for _, tc := range loginRequiredCases(model) {
		reply := h.post(tc.path, tc.body)
		if reply.status != wantStatus || (wantCode != "" && reply.code != wantCode) {
			t.Errorf("%s: status=%d code=%q message=%q, want %d/%q body=%s", tc.name, reply.status, reply.code, reply.message, wantStatus, wantCode, reply.body)
			continue
		}
		if wantCode == loginRejectedWireCode && !strings.Contains(reply.message, "auth_unavailable: no auth available") {
			t.Errorf("%s: message=%q, want auth_unavailable explanation", tc.name, reply.message)
		}
	}
}

func waitForProviderSignInRequired(h *realServiceHarness, provider string) {
	h.t.Helper()
	h.waitFor(provider+" refresh rejected", func() bool {
		for _, auth := range h.svc.coreManager.List() {
			if auth != nil && strings.EqualFold(auth.Provider, provider) && auth.RequiresSignIn && auth.RefreshError != nil {
				return true
			}
		}
		return false
	})
}

func TestAntigravityRestartWithRecordedRejectionReturnsLoginRequiredOnAllInterfaces(t *testing.T) {
	const token = "recorded-rejected-token"
	files := map[string]map[string]any{
		"antigravity.json": authMetadata(t, "antigravity", token, true),
	}
	h := startRealService(t, nil, files, nil, func(dir string) {
		seedRejectedLogin(t, dir, "antigravity", token)
	})
	before := h.modelIDs()
	h.assertAllInterfaces(t, "gemini-3-flash", http.StatusServiceUnavailable, loginRejectedWireCode)
	if got := h.backend.tokenCount(); got != 0 {
		t.Fatalf("auth service calls = %d, want 0", got)
	}
	after := h.modelIDs()
	if !slices.Equal(before, after) {
		t.Fatalf("/v1/models changed: before=%v after=%v", before, after)
	}
}

// Requests insist on a refresh for the last five minutes of the access token, so
// a refused login is reported there and not only once the token has expired.
func TestAntigravityRefusedLoginInsideRefreshWindowReturnsLoginRequiredOnAllInterfaces(t *testing.T) {
	const token = "refused-window-refresh"
	metadata := authMetadata(t, "antigravity", token, false)
	metadata["expired"] = time.Now().Add(3 * time.Minute).UTC().Format(time.RFC3339)
	h := startRealService(t, nil, map[string]map[string]any{"antigravity.json": metadata}, nil,
		func(dir string) { seedRejectedLogin(t, dir, "antigravity", token) })
	h.assertAllInterfaces(t, "gemini-3-flash", http.StatusServiceUnavailable, loginRejectedWireCode)
	if h.backend.tokenCount() != 0 || h.backend.inferenceCallCount() != 0 {
		t.Fatalf("refused login reached the provider: refreshes=%d requests=%d", h.backend.tokenCount(), h.backend.inferenceCallCount())
	}
}

func TestAntigravityFirstRejectedRefreshAfterRestartReturnsLoginRequired(t *testing.T) {
	const token = "first-refresh-rejected-token"
	files := map[string]map[string]any{
		"antigravity.json": authMetadata(t, "antigravity", token, true),
	}
	h := startRealService(t, nil, files, nil, nil)
	waitForProviderSignInRequired(h, "antigravity")
	callsBefore := h.backend.tokenCount()
	if callsBefore == 0 {
		t.Fatal("startup never attempted the expired Antigravity refresh")
	}
	h.assertAllInterfaces(t, "gemini-3-flash", http.StatusServiceUnavailable, loginRejectedWireCode)
	if got := h.backend.tokenCount(); got != callsBefore {
		t.Fatalf("requests retried the rejected refresh: calls %d -> %d", callsBefore, got)
	}
}

type loginScenario struct {
	backend   *fakeAuthUpstream
	files     map[string]map[string]any
	configure func(*config.Config)
	seed      func(string)
	wait      func(*realServiceHarness)
}

func runChatScenario(t *testing.T, sc loginScenario, model string) apiReply {
	t.Helper()
	h := startRealService(t, sc.backend, sc.files, sc.configure, sc.seed)
	if sc.wait != nil {
		sc.wait(h)
	}
	return h.chat(model)
}

func TestAntigravityLoginRequiredDoesNotApplyOutsideRejectedLoginPool(t *testing.T) {
	for _, model := range []string{"gpt-typo-model", "gemini-3-flsh", "gemini-does-not-exist"} {
		t.Run("typo_"+model, func(t *testing.T) {
			const token = "typo-rejected-token"
			reply := runChatScenario(t, loginScenario{
				files: map[string]map[string]any{"antigravity.json": authMetadata(t, "antigravity", token, true)},
				seed:  func(dir string) { seedRejectedLogin(t, dir, "antigravity", token) },
			}, model)
			if reply.status != http.StatusBadRequest || reply.code == loginRejectedWireCode {
				t.Fatalf("status=%d code=%q, want plain 400", reply.status, reply.code)
			}
		})
	}
	t.Run("no_antigravity_account", func(t *testing.T) {
		reply := runChatScenario(t, loginScenario{files: map[string]map[string]any{}}, "gemini-3-flash")
		if reply.status != http.StatusBadRequest {
			t.Fatalf("status=%d code=%q, want 400", reply.status, reply.code)
		}
	})
	t.Run("disabled_antigravity_account", func(t *testing.T) {
		const token = "disabled-rejected-token"
		metadata := authMetadata(t, "antigravity", token, true)
		metadata["disabled"] = true
		reply := runChatScenario(t, loginScenario{
			files: map[string]map[string]any{"antigravity.json": metadata},
			seed:  func(dir string) { seedRejectedLogin(t, dir, "antigravity", token) },
		}, "gemini-3-flash")
		if reply.status != http.StatusBadRequest {
			t.Fatalf("status=%d code=%q, want 400", reply.status, reply.code)
		}
	})
	t.Run("transient_catalog_unavailable", func(t *testing.T) {
		backend := newFakeAuthUpstream()
		backend.catalogStatus = http.StatusInternalServerError
		reply := runChatScenario(t, loginScenario{
			backend: backend,
			files:   map[string]map[string]any{"antigravity.json": authMetadata(t, "antigravity", "transient-token", false)},
		}, "gemini-3-flash")
		if reply.status != http.StatusBadRequest {
			t.Fatalf("status=%d code=%q, want 400", reply.status, reply.code)
		}
	})
	t.Run("application_rejected", func(t *testing.T) {
		backend := newFakeAuthUpstream()
		backend.tokenStatus = http.StatusBadRequest
		backend.tokenBody = `{"error":"invalid_client"}`
		h := startRealService(t, backend, map[string]map[string]any{
			"antigravity.json": authMetadata(t, "antigravity", "invalid-client-token", true),
		}, nil, nil)
		h.waitFor("auth service rejection", func() bool { return backend.tokenCount() > 0 })
		reply := h.chat("gemini-3-flash")
		if reply.status != http.StatusBadRequest {
			t.Fatalf("status=%d code=%q, want 400", reply.status, reply.code)
		}
	})
	t.Run("other_account_without_catalog", func(t *testing.T) {
		const rejectedToken = "mixed-rejected-token"
		backend := newFakeAuthUpstream()
		backend.catalogStatus = http.StatusInternalServerError
		h := startRealService(t, backend, map[string]map[string]any{
			"rejected.json": authMetadata(t, "antigravity", rejectedToken, true),
			"healthy.json":  authMetadata(t, "antigravity", "mixed-healthy-token", false),
		}, nil, func(dir string) {
			seedRejectedLogin(t, dir, "antigravity", rejectedToken)
		})
		reply := h.chat("gemini-3-flash")
		if reply.status != http.StatusBadRequest {
			t.Fatalf("status=%d code=%q, want 400", reply.status, reply.code)
		}
	})
	t.Run("other_healthy_antigravity_account", func(t *testing.T) {
		const rejectedToken = "pool-rejected-token"
		backend := newFakeAuthUpstream()
		backend.catalogModels = []string{"gemini-3.8-flash-high"}
		h := startRealService(t, backend, map[string]map[string]any{
			"rejected.json": authMetadata(t, "antigravity", rejectedToken, true),
			"healthy.json":  authMetadata(t, "antigravity", "healthy-token", false),
		}, nil, func(dir string) {
			seedRejectedLogin(t, dir, "antigravity", rejectedToken)
		})
		h.waitFor("healthy account catalog registered", func() bool {
			return registry.GetGlobalRegistry().ClientSupportsModel("healthy.json", "gemini-3.8-flash-high")
		})
		reply := h.chat("gemini-3-flash")
		if reply.status != http.StatusBadRequest {
			t.Fatalf("status=%d code=%q, want 400", reply.status, reply.code)
		}
	})
}

func TestAntigravityLoginRequiredModelMatchingAndExclusions(t *testing.T) {
	t.Run("prefix_alias_and_suffix_match", func(t *testing.T) {
		const token = "matching-rejected-token"
		metadata := authMetadata(t, "antigravity", token, true)
		metadata["prefix"] = "agy"
		metadata["model_aliases"] = []map[string]any{{"name": "gemini-3-flash", "alias": "my-gem"}}
		h := startRealService(t, nil, map[string]map[string]any{"antigravity.json": metadata}, nil, func(dir string) {
			seedRejectedLogin(t, dir, "antigravity", token)
		})
		h.waitFor("account aliases loaded", func() bool { return h.chat("agy/my-gem(high)").status == http.StatusServiceUnavailable })
		for _, model := range []string{"agy/gemini-3-flash(high)", "agy/my-gem(high)", "claude-opus-4-6-thinking"} {
			reply := h.chat(model)
			if reply.status != http.StatusServiceUnavailable || reply.code != loginRejectedWireCode {
				t.Errorf("%s: status=%d code=%q, want 503/%s", model, reply.status, reply.code, loginRejectedWireCode)
			}
		}
	})
	t.Run("global_alias_match", func(t *testing.T) {
		const token = "global-alias-token"
		h := startRealService(t, nil, map[string]map[string]any{
			"antigravity.json": authMetadata(t, "antigravity", token, true),
		}, func(cfg *config.Config) {
			cfg.OAuthModelAlias = map[string][]config.OAuthModelAlias{
				"antigravity": {{Name: "gemini-3-flash", Alias: "gemini-chaos"}},
			}
		}, func(dir string) { seedRejectedLogin(t, dir, "antigravity", token) })
		h.assertAllInterfaces(t, "gemini-chaos", http.StatusServiceUnavailable, loginRejectedWireCode)
		if reply := h.chat("gemini-unconfigured"); reply.status != http.StatusBadRequest {
			t.Fatalf("unknown name status=%d code=%q, want 400", reply.status, reply.code)
		}
	})
	t.Run("global_exclusion_stays_400", func(t *testing.T) {
		const token = "global-excluded-token"
		reply := runChatScenario(t, loginScenario{
			files: map[string]map[string]any{"antigravity.json": authMetadata(t, "antigravity", token, true)},
			configure: func(cfg *config.Config) {
				cfg.OAuthExcludedModels = map[string][]string{"antigravity": {"gemini-3-flash"}}
			},
			seed: func(dir string) { seedRejectedLogin(t, dir, "antigravity", token) },
		}, "gemini-3-flash(high)")
		if reply.status != http.StatusBadRequest {
			t.Fatalf("status=%d code=%q, want 400", reply.status, reply.code)
		}
	})
	t.Run("account_exclusion_stays_400", func(t *testing.T) {
		const token = "account-excluded-token"
		metadata := authMetadata(t, "antigravity", token, true)
		metadata["excluded_models"] = []string{"gemini-3-flash"}
		h := startRealService(t, nil, map[string]map[string]any{"antigravity.json": metadata}, nil, func(dir string) {
			seedRejectedLogin(t, dir, "antigravity", token)
		})
		h.waitFor("account exclusions loaded", func() bool {
			auth, ok := h.svc.coreManager.GetByID("antigravity.json")
			return ok && auth.Attributes["excluded_models"] != ""
		})
		excluded := h.chat("gemini-3-flash")
		if excluded.status != http.StatusBadRequest {
			t.Fatalf("excluded model status=%d code=%q, want 400", excluded.status, excluded.code)
		}
		allowed := h.chat("gemini-4-neon")
		if allowed.status != http.StatusServiceUnavailable || allowed.code != loginRejectedWireCode {
			t.Fatalf("unexcluded model status=%d code=%q, want 503/%s", allowed.status, allowed.code, loginRejectedWireCode)
		}
	})
}

func TestOtherOAuthProvidersKeepLoginRequiredAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name      string
		provider  string
		model     string
		useRecord bool
	}{
		{"claude_recorded_rejection", "claude", "claude-sonnet-4-6", true},
		{"codex_first_refresh_rejected", "codex", "gpt-6-astra", false},
		{"google-ultra_recorded_rejection", "google-ultra", "gemini-4-neon", true},
		{"google-ultra_first_refresh_rejected", "google-ultra", "gemini-4-neon", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const token = "restart-rejected-refresh"
			var seed func(string)
			if tc.useRecord {
				seed = func(dir string) { seedRejectedLogin(t, dir, tc.provider, token) }
			}
			h := startRealService(t, nil, map[string]map[string]any{
				tc.provider + ".json": authMetadata(t, tc.provider, token, true),
			}, nil, seed)
			if !tc.useRecord {
				waitForProviderSignInRequired(h, tc.provider)
				if h.backend.tokenCount() == 0 {
					t.Fatal("startup never attempted the expired provider refresh")
				}
			}
			callsBefore := h.backend.tokenCount()
			h.assertAllInterfaces(t, tc.model, http.StatusServiceUnavailable, loginRejectedWireCode)
			if !tc.useRecord && h.backend.tokenCount() != callsBefore {
				t.Fatalf("requests retried the rejected refresh: calls %d -> %d", callsBefore, h.backend.tokenCount())
			}
			if tc.useRecord && h.backend.tokenCount() != 0 {
				t.Fatalf("recorded rejection still called auth service %d times", h.backend.tokenCount())
			}
		})
	}
}

func TestAntigravityReloginRestoresServiceWithoutRestart(t *testing.T) {
	const oldToken = "relogin-old-token"
	const newToken = "relogin-new-token"
	backend := newFakeAuthUpstream()
	backend.catalogModels = []string{"gemini-3-flash"}
	files := map[string]map[string]any{
		"antigravity.json": authMetadata(t, "antigravity", oldToken, true),
	}
	h := startRealService(t, backend, files, nil, func(dir string) {
		seedRejectedLogin(t, dir, "antigravity", oldToken)
	})
	before := h.chat("gemini-3-flash")
	if before.status != http.StatusServiceUnavailable || before.code != loginRejectedWireCode {
		t.Fatalf("before relogin status=%d code=%q, want 503/%s", before.status, before.code, loginRejectedWireCode)
	}
	fresh := authMetadata(t, "antigravity", newToken, false)
	fresh["access_token"] = "fresh-access-token"
	writeAuthMetadata(t, h.authDir, "antigravity.json", fresh)
	h.waitFor("relogin catalog republished", func() bool {
		return registry.GetGlobalRegistry().ClientSupportsModel("antigravity.json", "gemini-3-flash")
	})
	h.waitFor("models endpoint lists restored model", func() bool {
		return slices.Contains(h.modelIDs(), "gemini-3-flash")
	})
	after := h.chat("gemini-3-flash")
	if after.status != http.StatusOK {
		t.Fatalf("after relogin status=%d body=%s, want 200", after.status, after.body)
	}
	if backend.inferenceCallCount() == 0 {
		t.Fatal("relogin request never reached the fake upstream")
	}
}

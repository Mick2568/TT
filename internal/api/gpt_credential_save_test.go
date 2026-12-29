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
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const gptSaveModel = "gpt-save-test"

type gptTokenTransport struct {
	next   http.RoundTripper
	sent   atomic.Int32
	answer func(*http.Request) (*http.Response, error)
}

func (g *gptTokenTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "auth.openai.com" {
		return g.next.RoundTrip(r)
	}
	g.sent.Add(1)
	if g.answer != nil {
		return g.answer(r)
	}
	reply := `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(reply))}, nil
}

// gptSaveLab runs the real server, GPT executor and file store on one login
// folder. Only the token endpoint and the model upstream are local stand-ins.
type gptSaveLab struct {
	dir       string
	server    *Server
	manager   *auth.Manager
	tokens    *gptTokenTransport
	upstream  string
	inference atomic.Int32
	lastKey   atomic.Value
	refuse    atomic.Bool
}

func newGPTSaveLab(t *testing.T) *gptSaveLab {
	t.Helper()
	clearProviderHealthEnv(t)
	lab := &gptSaveLab{dir: t.TempDir(), tokens: &gptTokenTransport{next: http.DefaultTransport}}
	previous := http.DefaultTransport
	http.DefaultTransport = lab.tokens
	t.Cleanup(func() { http.DefaultTransport = previous })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lab.inference.Add(1)
		lab.lastKey.Store(r.Header.Get("Authorization"))
		if lab.refuse.Load() {
			http.Error(w, `{"error":{"message":"token refused","code":"invalid_token"}}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"type":"response.created","response":{"id":"r1","object":"response","created_at":1,"model":"`+gptSaveModel+`","status":"in_progress","output":[]}}`+"\n\n"+
			`data: {"type":"response.output_item.done","output_index":0,"item":{"id":"m1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok"}]}}`+"\n\n"+
			`data: {"type":"response.completed","response":{"id":"r1","object":"response","created_at":1,"model":"`+gptSaveModel+`","status":"completed","output":[{"id":"m1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}`+"\n\n")
	}))
	t.Cleanup(upstream.Close)
	lab.upstream = upstream.URL
	cfg := providerHealthConfig("test-key")
	cfg.AuthDir = lab.dir
	store := sdkauth.NewFileTokenStore()
	store.SetBaseDir(lab.dir)
	lab.manager = auth.NewManager(store, nil, nil)
	lab.manager.RegisterExecutor(executor.NewCodexExecutor(cfg))
	t.Cleanup(lab.manager.StopAutoRefresh)
	lab.server = newProviderHealthServer(t, cfg, lab.manager)
	return lab
}

func (l *gptSaveLab) addLogin(t *testing.T, name string, expiry time.Time) string {
	t.Helper()
	path := filepath.Join(l.dir, name)
	raw := fmt.Sprintf(`{"type":"codex","email":%q,"account_id":%q,"access_token":%q,"refresh_token":%q,"expired":%q}`,
		name+"@example.test", "acc-"+name, "access-"+name, "refresh-"+name, expiry.UTC().Format(time.RFC3339))
	if errWrite := os.WriteFile(path, []byte(raw), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	login := &auth.Auth{ID: name, FileName: name, Provider: "codex", Status: auth.StatusActive,
		Attributes: map[string]string{auth.AttributePath: path, auth.AttributeSource: path, "base_url": l.upstream},
		Metadata: map[string]any{"type": "codex", "email": name + "@example.test", "account_id": "acc-" + name, "access_token": "access-" + name,
			"refresh_token": "refresh-" + name, "expired": expiry.UTC().Format(time.RFC3339)}}
	if _, errRegister := l.manager.Register(auth.WithSkipPersist(context.Background()), login); errRegister != nil {
		t.Fatal(errRegister)
	}
	registry.GetGlobalRegistry().RegisterClient(name, "codex", []*registry.ModelInfo{{ID: gptSaveModel}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(name) })
	l.manager.RefreshSchedulerEntry(name)
	return path
}

func (l *gptSaveLab) forceRefresh(name string) error {
	_, errRefresh := l.manager.ForceRefreshAuth(baseauth.WithSkipRefreshReadiness(context.Background()), name)
	return errRefresh
}

// ask sends one request per interface and mode and returns "status code" pairs.
func (l *gptSaveLab) ask(t *testing.T) map[string]string {
	t.Helper()
	replies := make(map[string]string)
	for _, path := range []string{"/v1/messages", "/v1/chat/completions", "/v1/responses"} {
		for _, stream := range []bool{false, true} {
			body := fmt.Sprintf(`{"model":%q,"max_tokens":8,"stream":%t,"input":"hi","messages":[{"role":"user","content":"hi"}]}`, gptSaveModel, stream)
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer test-key")
			rec := httptest.NewRecorder()
			l.server.engine.ServeHTTP(rec, req)
			if strings.Contains(rec.Body.String(), l.dir) || strings.Contains(rec.Body.String(), "@example.test") {
				t.Errorf("%s stream=%t leaked a local path or account: %s", path, stream, rec.Body.String())
			}
			replies[fmt.Sprintf("%s stream=%t", path, stream)] = strings.TrimSpace(fmt.Sprintf("%d %s", rec.Code, ojson.GetBytes(rec.Body.Bytes(), "error.code").String()))
		}
	}
	return replies
}

func (l *gptSaveLab) wantReplies(t *testing.T, want string) {
	t.Helper()
	for name, got := range l.ask(t) {
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func (l *gptSaveLab) wantHealth(t *testing.T, status int, reason string) {
	t.Helper()
	rec := requestProviderHealth(t, l.server, http.MethodGet, "gpt", "test-key")
	if got := decodeProviderHealth(t, rec); rec.Code != status || got["reason"] != reason {
		t.Errorf("health = %d %v, want %d %q", rec.Code, got, status, reason)
	}
}

// A login folder that refuses writes stops an expired GPT login before anything
// is sent, whether the lock file or the refresh claim is what cannot be written.
func TestGPTExpiredLoginStopsWhileFolderUnwritable(t *testing.T) {
	for _, blocked := range []string{"lock", "claim"} {
		t.Run(blocked, func(t *testing.T) {
			lab := newGPTSaveLab(t)
			path := lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
			if blocked == "claim" {
				if errWrite := os.WriteFile(path+".lock", nil, 0o600); errWrite != nil {
					t.Fatal(errWrite)
				}
			}
			denyFolderWrites(t, lab.dir)
			if errRefresh := lab.forceRefresh("expired.json"); !auth.IsCredentialSaveFailedError(errRefresh) {
				t.Errorf("forced refresh = %v, want credential_save_failed", errRefresh)
			}
			lab.wantReplies(t, "503 credential_save_failed")
			lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
			if sent, served := lab.tokens.sent.Load(), lab.inference.Load(); sent != 0 || served != 0 {
				t.Errorf("token requests = %d, model requests = %d, want none", sent, served)
			}
			if login, _ := lab.manager.GetByID("expired.json"); login.RequiresSignIn {
				t.Error("an unused login must not ask for a new sign-in")
			}
		})
	}
}

func TestGPTLoginRecoversByItselfAfterFolderIsWritable(t *testing.T) {
	lab := newGPTSaveLab(t)
	lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
	restore := denyFolderWrites(t, lab.dir)
	lab.manager.StartAutoRefresh(baseauth.WithSkipRefreshReadiness(context.Background()), 0)
	stopped := func() bool {
		return requestProviderHealth(t, lab.server, http.MethodGet, "gpt", "test-key").Code == http.StatusServiceUnavailable
	}
	for deadline := time.Now().Add(20 * time.Second); !stopped() && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}
	lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
	restore()
	restored := time.Now()
	for stopped() && time.Since(restored) < 30*time.Second {
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("recovered %s after the folder became writable", time.Since(restored).Round(100*time.Millisecond))
	lab.wantHealth(t, http.StatusOK, "")
	lab.wantReplies(t, "200")
	if sent := lab.tokens.sent.Load(); sent != 1 {
		t.Errorf("token requests = %d, want exactly 1", sent)
	}
	if raw, errRead := os.ReadFile(filepath.Join(lab.dir, "expired.json")); errRead != nil || ojson.GetBytes(raw, "refresh_token").String() != "new-refresh" {
		t.Errorf("saved login = %s, %v, want the new credential", raw, errRead)
	}
}

func TestGPTUnexpiredLoginKeepsServingWhileFolderUnwritable(t *testing.T) {
	lab := newGPTSaveLab(t)
	lab.addLogin(t, "live.json", time.Now().Add(time.Hour))
	denyFolderWrites(t, lab.dir)
	if errRefresh := lab.forceRefresh("live.json"); errRefresh == nil {
		t.Fatal("refresh succeeded without a writable folder")
	}
	lab.wantReplies(t, "200")
	lab.wantHealth(t, http.StatusOK, "")
}

// An unexpired access token the provider answers with 401 is just as unusable.
func TestGPTRefusedAccessTokenStopsWhileFolderUnwritable(t *testing.T) {
	lab := newGPTSaveLab(t)
	lab.addLogin(t, "live.json", time.Now().Add(time.Hour))
	denyFolderWrites(t, lab.dir)
	lab.refuse.Store(true)
	lab.ask(t)
	served := lab.inference.Load()
	lab.wantReplies(t, "503 credential_save_failed")
	lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
	if again := lab.inference.Load() - served; again != 0 {
		t.Errorf("a refused access token was sent %d more times", again)
	}
}

func TestGPTUnwritableFolderStopsOnlyTheExpiredAccount(t *testing.T) {
	lab := newGPTSaveLab(t)
	lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
	lab.addLogin(t, "live.json", time.Now().Add(time.Hour))
	denyFolderWrites(t, lab.dir)
	for range 2 {
		lab.wantReplies(t, "200")
		if key := lab.lastKey.Load(); key != "Bearer access-live.json" {
			t.Errorf("served with %v, want the account that still works", key)
		}
	}
	lab.wantHealth(t, http.StatusOK, "")
	if sent := lab.tokens.sent.Load(); sent != 0 {
		t.Errorf("token requests = %d, want 0", sent)
	}
}

func TestGPTUnreachableTokenEndpointIsNotASaveFailure(t *testing.T) {
	lab := newGPTSaveLab(t)
	lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
	lab.tokens.answer = func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	if errRefresh := lab.forceRefresh("expired.json"); errRefresh == nil || auth.IsCredentialSaveFailedError(errRefresh) {
		t.Errorf("refresh = %v, want an ordinary failure", errRefresh)
	}
	lab.wantHealth(t, http.StatusOK, "")
	for name, got := range lab.ask(t) {
		if strings.Contains(got, "credential_save_failed") {
			t.Errorf("%s = %q, want the ordinary reason", name, got)
		}
	}
}

// An unanswered refresh needs a new sign-in, and a folder that later refuses
// writes must not hide that.
func TestGPTUnknownRefreshOutcomeStaysASignInProblem(t *testing.T) {
	lab := newGPTSaveLab(t)
	lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
	lab.tokens.answer = func(r *http.Request) (*http.Response, error) {
		_, _ = io.Copy(io.Discard, r.Body)
		return nil, io.ErrUnexpectedEOF
	}
	_ = lab.forceRefresh("expired.json")
	lab.wantHealth(t, http.StatusServiceUnavailable, "login_required")
	before := lab.ask(t)
	denyFolderWrites(t, lab.dir)
	_ = lab.forceRefresh("expired.json")
	lab.wantHealth(t, http.StatusServiceUnavailable, "login_required")
	for name, got := range lab.ask(t) {
		if got != before[name] {
			t.Errorf("%s = %q after the folder became unwritable, want %q", name, got, before[name])
		}
	}
	if login, _ := lab.manager.GetByID("expired.json"); !login.RequiresSignIn {
		t.Error("the login no longer asks for a new sign-in")
	}
	if sent := lab.tokens.sent.Load(); sent != 1 {
		t.Errorf("token requests = %d, want 1", sent)
	}
}

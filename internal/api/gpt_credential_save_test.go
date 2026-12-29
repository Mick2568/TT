package api

import (
	"context"
	"crypto/sha256"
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
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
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
	return g.token(r)
}

func (g *gptTokenTransport) token(r *http.Request) (*http.Response, error) {
	g.sent.Add(1)
	if g.answer != nil {
		return g.answer(r)
	}
	return tokenReply(r, http.StatusOK, `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`), nil
}

func tokenReply(r *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

// gptSaveLab runs the real server, GPT executor and file store on one login
// folder. Only the token endpoint and the model upstream are local stand-ins.
type gptSaveLab struct {
	provider  string
	family    string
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
	lab := &gptSaveLab{provider: "codex", family: "gpt", dir: t.TempDir(), tokens: &gptTokenTransport{next: http.DefaultTransport}}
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
	raw := fmt.Sprintf(`{"type":%q,"email":%q,"account_id":%q,"access_token":%q,"refresh_token":%q,"expired":%q}`,
		l.provider, name+"@example.test", "acc-"+name, "access-"+name, "refresh-"+name, expiry.UTC().Format(time.RFC3339))
	if errWrite := os.WriteFile(path, []byte(raw), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	login := &auth.Auth{ID: name, FileName: name, Provider: l.provider, Status: auth.StatusActive,
		Attributes: map[string]string{auth.AttributePath: path, auth.AttributeSource: path, "base_url": l.upstream},
		Metadata: map[string]any{"type": l.provider, "email": name + "@example.test", "account_id": "acc-" + name, "access_token": "access-" + name,
			"refresh_token": "refresh-" + name, "expired": expiry.UTC().Format(time.RFC3339)}}
	if _, errRegister := l.manager.Register(auth.WithSkipPersist(context.Background()), login); errRegister != nil {
		t.Fatal(errRegister)
	}
	registry.GetGlobalRegistry().RegisterClient(name, l.provider, []*registry.ModelInfo{{ID: gptSaveModel}})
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
	rec := requestProviderHealth(t, l.server, http.MethodGet, l.family, "test-key")
	if got := decodeProviderHealth(t, rec); rec.Code != status || got["reason"] != reason {
		t.Errorf("health = %d %v, want %d %q", rec.Code, got, status, reason)
	}
}

func (l *gptSaveLab) startAutoRefresh() {
	l.manager.StartAutoRefresh(baseauth.WithSkipRefreshReadiness(context.Background()), 0)
}

// waitForHealth waits for the background refresh alone to reach this answer.
func (l *gptSaveLab) waitForHealth(t *testing.T, limit time.Duration, status int, reason string) {
	t.Helper()
	start := time.Now()
	for time.Since(start) < limit {
		rec := requestProviderHealth(t, l.server, http.MethodGet, l.family, "test-key")
		if rec.Code == status && decodeProviderHealth(t, rec)["reason"] == reason {
			t.Logf("health became %d %q after %s", status, reason, time.Since(start).Round(100*time.Millisecond))
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	l.wantHealth(t, status, reason)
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
	lab.startAutoRefresh()
	lab.waitForHealth(t, 20*time.Second, http.StatusServiceUnavailable, "credential_save_failed")
	restore()
	lab.waitForHealth(t, 30*time.Second, http.StatusOK, "")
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

// A new credential that arrives but cannot be saved stops the account at once,
// even if the old access token has time left. It is saved later, not requested again.
func TestGPTNewCredentialWaitsUntilItCanBeSaved(t *testing.T) {
	for _, lifetime := range []time.Duration{-time.Hour, time.Hour} {
		t.Run(lifetime.String(), func(t *testing.T) {
			lab := newGPTSaveLab(t)
			path := lab.addLogin(t, "used.json", time.Now().Add(lifetime))
			if errWrite := os.WriteFile(path+".lock", nil, 0o600); errWrite != nil {
				t.Fatal(errWrite)
			}
			if errMkdir := os.Mkdir(filepath.Join(lab.dir, ".codex-refresh"), 0o700); errMkdir != nil {
				t.Fatal(errMkdir)
			}
			restore := denyFolderWrites(t, lab.dir)
			_ = lab.forceRefresh("used.json")
			lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
			lab.wantReplies(t, "503 credential_save_failed")
			_ = lab.forceRefresh("used.json")
			restore()
			lab.waitForHealth(t, 30*time.Second, http.StatusOK, "")
			lab.wantReplies(t, "200")
			if key := lab.lastKey.Load(); key != "Bearer new-access" {
				t.Errorf("served with %v, want the new credential", key)
			}
			if sent := lab.tokens.sent.Load(); sent != 1 {
				t.Errorf("token requests = %d, want exactly 1", sent)
			}
			if raw, errRead := os.ReadFile(path); errRead != nil || ojson.GetBytes(raw, "refresh_token").String() != "new-refresh" {
				t.Errorf("saved login = %s, %v, want the new credential", raw, errRead)
			}
		})
	}
}

// makeLoginsReadOnly makes every login file and lock file read-only as well as the
// folder; the folders inside keep their permissions.
func makeLoginsReadOnly(t *testing.T, dir string) func() {
	t.Helper()
	entries, errRead := os.ReadDir(dir)
	if errRead != nil {
		t.Fatal(errRead)
	}
	var files []string
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			path := filepath.Join(dir, entry.Name())
			files = append(files, path)
			if errChmod := os.Chmod(path, 0o444); errChmod != nil {
				t.Fatal(errChmod)
			}
		}
	}
	restoreFolder := denyFolderWrites(t, dir)
	return func() {
		restoreFolder()
		for _, path := range files {
			if errChmod := os.Chmod(path, 0o600); errChmod != nil {
				t.Error(errChmod)
			}
		}
	}
}

// The logins become read-only before the refresh starts, or after the grant was
// sent and before its answer arrives. The access token has already expired.
func TestGPTLoginsTurnReadOnlyBeforeOrDuringRefresh(t *testing.T) {
	denyFolderWrites(t, t.TempDir()) // skips here, not inside the refresh
	for _, during := range []bool{false, true} {
		t.Run(fmt.Sprintf("during=%t", during), func(t *testing.T) {
			lab := newGPTSaveLab(t)
			path := lab.addLogin(t, "used.json", time.Now().Add(-time.Hour))
			if errWrite := os.WriteFile(path+".lock", nil, 0o600); errWrite != nil {
				t.Fatal(errWrite)
			}
			restore := func() {}
			wantSent := int32(0)
			if during {
				wantSent = 1
				lab.tokens.answer = func(r *http.Request) (*http.Response, error) {
					restore = makeLoginsReadOnly(t, lab.dir)
					return tokenReply(r, http.StatusOK, `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`), nil
				}
			} else {
				restore = makeLoginsReadOnly(t, lab.dir)
			}
			_ = lab.forceRefresh("used.json")
			lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
			lab.wantReplies(t, "503 credential_save_failed")
			if sent := lab.tokens.sent.Load(); sent != wantSent || lab.inference.Load() != 0 {
				t.Errorf("token requests = %d, model requests = %d, want %d and 0", sent, lab.inference.Load(), wantSent)
			}
			restore()
			lab.startAutoRefresh()
			lab.waitForHealth(t, 30*time.Second, http.StatusOK, "")
			lab.wantReplies(t, "200")
			if key := lab.lastKey.Load(); key != "Bearer new-access" {
				t.Errorf("served with %v, want the new credential", key)
			}
			if sent := lab.tokens.sent.Load(); sent != 1 {
				t.Errorf("token requests = %d, want exactly 1", sent)
			}
			if raw, errRead := os.ReadFile(path); errRead != nil || ojson.GetBytes(raw, "refresh_token").String() != "new-refresh" {
				t.Errorf("saved login = %s, %v, want the new credential", raw, errRead)
			}
		})
	}
}

// A login disabled while its new credential is still unsaved stays disabled after
// the save and after a restart, and the new credential is kept.
func TestGPTDisabledWhileSavePendingStaysDisabled(t *testing.T) {
	denyFolderWrites(t, t.TempDir()) // skips here, not inside the refresh
	for _, writable := range []bool{false, true} {
		for _, field := range []string{"", `"disabled":false,`} {
			t.Run(fmt.Sprintf("writable=%t field=%t", writable, field != ""), func(t *testing.T) {
				lab := newGPTSaveLab(t)
				path := lab.addLogin(t, "used.json", time.Now().Add(-time.Hour))
				raw, errRead := os.ReadFile(path)
				if errRead != nil {
					t.Fatal(errRead)
				}
				if errWrite := os.WriteFile(path, append([]byte("{"+field), raw[1:]...), 0o600); errWrite != nil {
					t.Fatal(errWrite)
				}
				restore := func() {}
				lab.tokens.answer = func(r *http.Request) (*http.Response, error) {
					restore = denyFolderWrites(t, lab.dir)
					return tokenReply(r, http.StatusOK, `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`), nil
				}
				_ = lab.forceRefresh("used.json")
				lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
				if writable {
					restore()
				}
				if _, _, errModify := lab.manager.Modify(context.Background(), "used.json", 0, func(current *auth.Auth) error {
					sdkauth.SetCredentialDisabled(current, true)
					return nil
				}); errModify != nil && writable {
					t.Fatal(errModify)
				}
				restore()
				deadline := time.Now().Add(30 * time.Second)
				for ojson.GetBytes(raw, "refresh_token").String() != "new-refresh" {
					if time.Now().After(deadline) {
						t.Fatalf("the new credential was not saved: %s", raw)
					}
					time.Sleep(50 * time.Millisecond)
					raw, _ = os.ReadFile(path)
				}
				if current, _ := lab.manager.GetByID("used.json"); !current.Disabled {
					t.Error("the login was enabled again by the save")
				}
				store := sdkauth.NewFileTokenStore()
				store.SetBaseDir(lab.dir)
				loaded, errList := store.List(context.Background())
				if errList != nil || len(loaded) != 1 || !loaded[0].Disabled {
					t.Errorf("after a restart = %+v, %v, want one disabled login", loaded, errList)
				}
			})
		}
	}
}

// One login can hold two grants. When the active one is unused and its folder
// refuses writes, the other grant's unknown outcome must not be blamed on it.
func TestGPTUnusedGrantIsNotBlamedForTheOtherOne(t *testing.T) {
	lab := newGPTSaveLab(t)
	lab.addLogin(t, "both.json", time.Now().Add(time.Hour))
	login, _ := lab.manager.GetByID("both.json")
	login.Metadata["siwc"] = map[string]any{"access_token": "siwc-access", "refresh_token": "siwc-refresh", "client_id": "siwc-client",
		"expired": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}
	if _, errUpdate := lab.manager.Update(context.Background(), login); errUpdate != nil {
		t.Fatal(errUpdate)
	}
	var outer atomic.Int32
	lab.tokens.answer = func(r *http.Request) (*http.Response, error) {
		if body, _ := io.ReadAll(r.Body); strings.Contains(string(body), "siwc-refresh") {
			return tokenReply(r, http.StatusInternalServerError, "boom"), nil
		}
		lifetime := 3600
		if outer.Add(1) == 1 {
			lifetime = 1
		}
		return tokenReply(r, http.StatusOK, fmt.Sprintf(`{"access_token":"new-access-%d","refresh_token":"new-refresh-%d","expires_in":%d}`, outer.Load(), outer.Load(), lifetime)), nil
	}
	_ = lab.forceRefresh("both.json")
	time.Sleep(1100 * time.Millisecond)
	restoreClaims := denyFolderWrites(t, filepath.Join(lab.dir, ".codex-refresh"))
	_ = lab.forceRefresh("both.json")
	lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
	lab.wantReplies(t, "503 credential_save_failed")
	restoreClaims()
	if login, _ := lab.manager.GetByID("both.json"); time.Until(login.NextRefreshAfter) > 30*time.Second {
		t.Errorf("next attempt at %v, want within 30 seconds", login.NextRefreshAfter)
	}
	_ = lab.forceRefresh("both.json")
	lab.wantHealth(t, http.StatusOK, "")
	if sent := outer.Load(); sent != 2 {
		t.Errorf("outer grant requests = %d, want 2", sent)
	}
	if login, _ := lab.manager.GetByID("both.json"); login.RejectedSIWCRefreshToken != "siwc-refresh" || login.RejectedRefreshToken != "" {
		t.Errorf("rejected grants = %q / %q, want only the other one", login.RejectedRefreshToken, login.RejectedSIWCRefreshToken)
	}
}

// A grant whose earlier outcome is unknown stays a sign-in problem.
func TestGPTLegacyUnknownOutcomeIsNotASaveFailure(t *testing.T) {
	lab := newGPTSaveLab(t)
	lab.addLogin(t, "legacy.json", time.Now().Add(-time.Hour))
	login, _ := lab.manager.GetByID("legacy.json")
	login.Metadata["codex_refresh_outcomes"] = map[string]any{"outer": map[string]any{"stage": "response-read",
		"grant_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(codex.ClientID+"\x00refresh-legacy.json")))}}
	if _, errUpdate := lab.manager.Update(context.Background(), login); errUpdate != nil {
		t.Fatal(errUpdate)
	}
	if errMkdir := os.Mkdir(filepath.Join(lab.dir, ".codex-refresh"), 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	denyFolderWrites(t, filepath.Join(lab.dir, ".codex-refresh"))
	if errRefresh := lab.forceRefresh("legacy.json"); !codex.IsRefreshOutcomeUnknown(errRefresh) {
		t.Errorf("refresh = %v, want an unknown outcome", errRefresh)
	}
	lab.wantHealth(t, http.StatusServiceUnavailable, "login_required")
}

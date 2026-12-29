package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type csfExecutor struct {
	id string
	mu sync.Mutex

	refreshCalls int
	executeCalls int
	lastToken    string
	refresh      func(*Auth) (*Auth, error)
}

func (e *csfExecutor) Identifier() string { return e.id }

func (e *csfExecutor) Execute(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.mu.Lock()
	e.executeCalls++
	token, _ := auth.Metadata["access_token"].(string)
	e.lastToken = token
	e.mu.Unlock()
	return cliproxyexecutor.Response{Payload: []byte(auth.ID + ":" + token)}, nil
}

func (e *csfExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, errors.New("unused")
}

func (e *csfExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	e.mu.Lock()
	e.refreshCalls++
	fn := e.refresh
	e.mu.Unlock()
	if fn != nil {
		return fn(auth.Clone())
	}
	updated := auth.Clone()
	if updated.Metadata == nil {
		updated.Metadata = make(map[string]any)
	}
	updated.Metadata["access_token"] = "new-access-token"
	updated.Metadata["refresh_token"] = "new-refresh-token"
	updated.Metadata["expired"] = time.Now().Add(time.Hour).Format(time.RFC3339)
	return updated, nil
}

func (e *csfExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, errors.New("unused")
}

func (e *csfExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func (e *csfExecutor) RefreshCalls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.refreshCalls
}

func (e *csfExecutor) ExecuteCalls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.executeCalls
}

type csfStore struct {
	mu         sync.Mutex
	dir        string
	items      map[string]*Auth
	broken     bool
	brokenIDs  map[string]bool
	saveCalls  int
	savedAuths []*Auth
}

func newCSFStore(dir string) *csfStore {
	return &csfStore{dir: dir, items: make(map[string]*Auth), brokenIDs: make(map[string]bool)}
}

func (s *csfStore) isBrokenLocked(id string) bool {
	return s.broken || s.brokenIDs[id]
}

func (s *csfStore) List(context.Context) ([]*Auth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Auth, 0, len(s.items))
	for _, item := range s.items {
		if item != nil {
			out = append(out, item.Clone())
		}
	}
	return out, nil
}

func (s *csfStore) Save(ctx context.Context, auth *Auth) (string, error) {
	return s.save(ctx, auth, "")
}

func (s *csfStore) SaveWithExtra(ctx context.Context, auth *Auth, extra string) (string, error) {
	return s.save(ctx, auth, extra)
}

func (s *csfStore) save(_ context.Context, auth *Auth, extra string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if auth == nil {
		return "", errors.New("nil auth")
	}
	if s.isBrokenLocked(auth.ID) {
		return "", errors.New("store unavailable")
	}
	path := ""
	if auth.Attributes != nil {
		path = strings.TrimSpace(auth.Attributes[AttributePath])
	}
	if path == "" {
		path = filepath.Join(s.dir, auth.ID)
	}
	if errMkdir := os.MkdirAll(filepath.Dir(path), 0o700); errMkdir != nil {
		return "", errMkdir
	}
	meta := make(map[string]any, len(auth.Metadata)+1)
	for k, v := range auth.Metadata {
		meta[k] = v
	}
	if extra != "" {
		meta["touch"] = extra
	}
	raw, errMarshal := json.Marshal(meta)
	if errMarshal != nil {
		return "", errMarshal
	}
	if errWrite := misc.WriteFileAtomic(path, raw, 0o600); errWrite != nil {
		return "", errWrite
	}
	s.saveCalls++
	saved := auth.Clone()
	saved.Metadata = meta
	s.savedAuths = append(s.savedAuths, saved)
	s.items[auth.ID] = saved.Clone()
	return path, nil
}

func (s *csfStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, id)
	return nil
}

func (s *csfStore) SaveCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveCalls
}

func (s *csfStore) ForgetItem(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, id)
}

func (s *csfStore) SetItem(auth *Auth) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[auth.ID] = auth.Clone()
}

func csfMetadata(provider, token string, expired bool) map[string]any {
	expiry := time.Now().Add(time.Hour)
	if expired {
		expiry = time.Now().Add(-time.Hour)
	}
	return map[string]any{
		"type":          provider,
		"access_token":  "old-access-token",
		"refresh_token": token,
		"expired":       expiry.Format(time.RFC3339),
	}
}

func csfAuthFile(t *testing.T, dir, provider, fileName, token string, expired bool) *Auth {
	t.Helper()
	path := filepath.Join(dir, fileName)
	meta := csfMetadata(provider, token, expired)
	raw, errMarshal := json.Marshal(meta)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	if errWrite := misc.WriteFileAtomic(path, raw, 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return &Auth{
		ID:         fileName,
		FileName:   fileName,
		Provider:   provider,
		Status:     StatusActive,
		Attributes: map[string]string{AttributePath: path, AttributeSource: path},
		Metadata:   meta,
	}
}

func csfWriteFileMeta(t *testing.T, path string, meta map[string]any) []byte {
	t.Helper()
	raw, errMarshal := json.Marshal(meta)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	if errWrite := misc.WriteFileAtomic(path, raw, 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return raw
}

func csfReadFileMeta(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatal(errRead)
	}
	var meta map[string]any
	if errUnmarshal := json.Unmarshal(raw, &meta); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	return meta
}

func csfRegisterModel(t *testing.T, provider, id, model string) {
	t.Helper()
	registry.GetGlobalRegistry().RegisterClient(id, provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
}

func assertNoRefreshingRecord(t *testing.T, dir string) {
	t.Helper()
	entries, errRead := os.ReadDir(filepath.Join(dir, refreshstate.StateDirName))
	if os.IsNotExist(errRead) {
		return
	}
	if errRead != nil {
		t.Fatalf("read state dir: %v", errRead)
	}
	for _, entry := range entries {
		raw, errReadFile := os.ReadFile(filepath.Join(dir, refreshstate.StateDirName, entry.Name()))
		if errReadFile != nil {
			t.Fatalf("read state record %s: %v", entry.Name(), errReadFile)
		}
		if ojson.GetBytes(raw, "state").String() == refreshstate.StateRefreshing {
			t.Fatalf("leftover refreshing record %s: %s", entry.Name(), raw)
		}
	}
}

func csfWait(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met before timeout")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestCredentialSaveFailureBlocksAllProvidersAndRecovers(t *testing.T) {
	setPersistRetryDelays(t, 2*time.Millisecond, 8*time.Millisecond)
	for _, provider := range []string{"claude", "antigravity", "google-ultra", "codex"} {
		t.Run(provider, func(t *testing.T) {
			dir := t.TempDir()
			store := newCSFStore(dir)
			auth := csfAuthFile(t, dir, provider, provider+".json", "old-refresh-"+provider, false)
			store.SetItem(auth)
			exec := &csfExecutor{id: provider}
			m := NewManager(store, &RoundRobinSelector{}, nil)
			m.RegisterExecutor(exec)
			t.Cleanup(func() {
				store.broken = true
				m.FlushPendingPersists(context.Background())
			})
			if _, errReg := m.Register(WithSkipPersist(context.Background()), auth.Clone()); errReg != nil {
				t.Fatal(errReg)
			}
			model := "csf-model-" + provider
			csfRegisterModel(t, provider, auth.ID, model)
			m.RefreshSchedulerEntry(auth.ID)

			store.broken = true
			if refreshed, errRefresh := m.ForceRefreshAuth(context.Background(), auth.ID); errRefresh != nil || refreshed == nil {
				t.Fatalf("ForceRefreshAuth = (%v, %v), want success", refreshed, errRefresh)
			}
			cur, _ := m.GetByID(auth.ID)
			if cur == nil || !cur.CredentialSaveFailed {
				t.Fatalf("auth after failed credential save = %+v, want CredentialSaveFailed", cur)
			}
			if cur.Metadata["refresh_token"] != "new-refresh-token" || exec.RefreshCalls() != 1 {
				t.Fatalf("memory/refresh state = rt:%v calls:%d", cur.Metadata["refresh_token"], exec.RefreshCalls())
			}

			_, errExec := m.Execute(context.Background(), []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
			if errExec == nil || !IsCredentialSaveFailedError(errExec) || IsTerminalAuthError(errExec) {
				t.Fatalf("Execute error = %v, want non-terminal credential_save_failed", errExec)
			}
			if exec.ExecuteCalls() != 0 {
				t.Fatalf("blocked auth reached executor %d times", exec.ExecuteCalls())
			}
			if _, errForce := m.ForceRefreshAuth(context.Background(), auth.ID); errForce == nil || !IsCredentialSaveFailedError(errForce) {
				t.Fatalf("refresh while save failed = %v, want credential_save_failed", errForce)
			}
			if exec.RefreshCalls() != 1 {
				t.Fatalf("refresh calls during save failure = %d, want 1", exec.RefreshCalls())
			}
			if got := csfReadFileMeta(t, filepath.Join(dir, provider+".json"))["refresh_token"]; got != "old-refresh-"+provider {
				t.Fatalf("file changed while locked: %v", got)
			}

			store.mu.Lock()
			store.broken = false
			store.mu.Unlock()
			csfWait(t, func() bool {
				latest, ok := m.GetByID(auth.ID)
				return ok && latest != nil && !latest.CredentialSaveFailed
			})
			csfWait(t, func() bool {
				return csfReadFileMeta(t, filepath.Join(dir, provider+".json"))["refresh_token"] == "new-refresh-token"
			})
			payload, errOK := m.Execute(context.Background(), []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
			if errOK != nil {
				t.Fatalf("Execute after recovery = %v", errOK)
			}
			if !strings.Contains(string(payload.Payload), "new-access-token") {
				t.Fatalf("recovered Execute used %s, want new-access-token", payload.Payload)
			}
			if exec.RefreshCalls() != 1 {
				t.Fatalf("recovery sent another refresh (%d), want 1", exec.RefreshCalls())
			}
		})
	}
}

func TestCredentialSaveFailureMultiAccountFailover(t *testing.T) {
	dir := t.TempDir()
	store := newCSFStore(dir)
	bad := csfAuthFile(t, dir, "claude", "aa-bad.json", "bad-refresh", false)
	good := csfAuthFile(t, dir, "claude", "bb-good.json", "good-refresh", false)
	store.SetItem(bad)
	store.SetItem(good)
	exec := &csfExecutor{id: "claude"}
	m := NewManager(store, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	t.Cleanup(func() {
		store.broken = true
		m.FlushPendingPersists(context.Background())
	})
	for _, a := range []*Auth{bad, good} {
		if _, errReg := m.Register(WithSkipPersist(context.Background()), a.Clone()); errReg != nil {
			t.Fatal(errReg)
		}
	}
	model := "csf-multi-model"
	csfRegisterModel(t, "claude", bad.ID, model)
	csfRegisterModel(t, "claude", good.ID, model)
	m.RefreshSchedulerEntry(bad.ID)
	m.RefreshSchedulerEntry(good.ID)

	store.mu.Lock()
	store.brokenIDs[bad.ID] = true
	store.mu.Unlock()
	if _, errRefresh := m.ForceRefreshAuth(context.Background(), bad.ID); errRefresh != nil {
		t.Fatalf("ForceRefreshAuth bad = %v", errRefresh)
	}
	curBad, _ := m.GetByID(bad.ID)
	if curBad == nil || !curBad.CredentialSaveFailed {
		t.Fatalf("bad auth not flagged: %+v", curBad)
	}
	curGood, _ := m.GetByID(good.ID)
	blockedGood, reasonGood, nextGood := isAuthBlockedForModelForRequest(nil, curGood, model, time.Now())
	if curGood == nil || curGood.CredentialSaveFailed || blockedGood {
		t.Fatalf("good account state: flag=%v blocked=%v reason=%v next=%v err=%+v", curGood.CredentialSaveFailed, blockedGood, reasonGood, nextGood, curGood.LastError)
	}
	payload, errExec := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
	if errExec != nil {
		t.Fatalf("Execute fallback = %v", errExec)
	}
	if !strings.HasPrefix(string(payload.Payload), good.ID+":") {
		t.Fatalf("Execute payload = %q, want healthy account", payload.Payload)
	}
	if exec.ExecuteCalls() != 1 {
		t.Fatalf("Execute calls = %d, want 1", exec.ExecuteCalls())
	}
}

func TestCredentialSaveFailureOnlyForCredentialLoss(t *testing.T) {
	dir := t.TempDir()
	store := newCSFStore(dir)
	auth := csfAuthFile(t, dir, "claude", "claude.json", "old-refresh", false)
	exec := &csfExecutor{id: "claude"}
	m := NewManager(store, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	t.Cleanup(func() {
		store.broken = true
		m.FlushPendingPersists(context.Background())
	})
	if _, errReg := m.Register(context.Background(), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	model := "csf-loss-model"
	csfRegisterModel(t, "claude", auth.ID, model)
	m.RefreshSchedulerEntry(auth.ID)

	store.broken = true
	cur, _ := m.GetByID(auth.ID)
	cur.Metadata["stats_note"] = "non-credential-data"
	if _, errUpdate := m.Update(context.Background(), cur.Clone()); errUpdate != nil {
		t.Fatalf("Update non-credential data = %v", errUpdate)
	}
	cur, _ = m.GetByID(auth.ID)
	if cur == nil || cur.CredentialSaveFailed {
		t.Fatalf("non-credential save failure flagged credential: %+v", cur)
	}
	if _, errExec := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{}); errExec != nil {
		t.Fatalf("Execute after non-credential save failure = %v", errExec)
	}

	if _, errRefresh := m.ForceRefreshAuth(context.Background(), auth.ID); errRefresh != nil {
		t.Fatalf("ForceRefreshAuth = %v", errRefresh)
	}
	cur, _ = m.GetByID(auth.ID)
	if cur == nil || !cur.CredentialSaveFailed || !m.hasPersistRetry(auth.ID) {
		t.Fatalf("credential loss not flagged/pending: %+v pending=%v", cur, m.hasPersistRetry(auth.ID))
	}
	store.broken = false
	cur.Metadata["stats_note"] = "later-full-save"
	if _, errUpdate := m.Update(context.Background(), cur.Clone()); errUpdate != nil {
		t.Fatalf("Update full save = %v", errUpdate)
	}
	cur, _ = m.GetByID(auth.ID)
	if cur == nil || cur.CredentialSaveFailed {
		t.Fatalf("successful full save did not clear flag: %+v", cur)
	}
	if m.hasPersistRetry(auth.ID) {
		t.Fatal("successful full save did not forget retry")
	}
	if _, errExec := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{}); errExec != nil {
		t.Fatalf("Execute after full save recovery = %v", errExec)
	}
}

func csfManagerWithAuth(t *testing.T, dir, provider, token string, expired bool, exec *csfExecutor) (*Manager, *Auth) {
	t.Helper()
	auth := csfAuthFile(t, dir, provider, provider+".json", token, expired)
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	t.Cleanup(func() { m.FlushPendingPersists(context.Background()) })
	if _, errReg := m.Register(context.Background(), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	return m, auth
}

type restartRefreshCase struct {
	name        string
	provider    string
	seed        func(t *testing.T, dir, token string)
	expired     bool
	wantBlock   bool
	wantRefresh int
}

func seedRefreshingFor(family string) func(*testing.T, string, string) {
	return func(t *testing.T, dir, token string) {
		if err := refreshstate.ForDir(dir).RecordRefreshing(family, token, time.Now()); err != nil {
			t.Fatal(err)
		}
		refreshstate.ForDir(dir).Close() // the earlier process ended mid-refresh
	}
}

func seedRotatedFor(family string) func(*testing.T, string, string) {
	return func(t *testing.T, dir, token string) {
		seedRotated(t, dir, family, token, "rotated-next-"+token)
	}
}

func restartRefreshCases() []restartRefreshCase {
	return []restartRefreshCase{
		{name: "claude_rotated_blocks_even_unexpired", provider: "claude", seed: seedRotatedFor(refreshstate.FamilyClaude), wantBlock: true},
		{name: "antigravity_rotated_blocks_even_unexpired", provider: "antigravity", seed: seedRotatedFor(refreshstate.FamilyGemini), wantBlock: true},
		{name: "google_ultra_rotated_blocks_even_unexpired", provider: "google-ultra", seed: seedRotatedFor(refreshstate.FamilyGemini), wantBlock: true},
		{name: "claude_refreshing_blocks_even_unexpired", provider: "claude", seed: seedRefreshingFor(refreshstate.FamilyClaude), wantBlock: true},
		{name: "antigravity_refreshing_allows_normal_refresh", provider: "antigravity", seed: seedRefreshingFor(refreshstate.FamilyGemini), expired: true, wantRefresh: 1},
		{name: "google_ultra_refreshing_allows_normal_refresh", provider: "google-ultra", seed: seedRefreshingFor(refreshstate.FamilyGemini), expired: true, wantRefresh: 1},
		{name: "claude_unchanged_refresh_recovers", provider: "claude", expired: true, wantRefresh: 1},
		{name: "antigravity_unchanged_refresh_recovers", provider: "antigravity", expired: true, wantRefresh: 1},
	}
}

func TestRestartAfterCredentialSaveFailureUsesRefreshState(t *testing.T) {
	for _, tc := range restartRefreshCases() {
		t.Run(tc.name, func(t *testing.T) { runRestartRefreshCase(t, tc) })
	}
}

func runRestartRefreshCase(t *testing.T, tc restartRefreshCase) {
	t.Helper()
	dir := t.TempDir()
	model := "csf-restart-" + strings.ReplaceAll(tc.name, "_", "-")
	token := "restart-" + tc.name
	if tc.seed != nil {
		tc.seed(t, dir, token)
	}
	exec := &csfExecutor{id: tc.provider}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := csfAuthFile(t, dir, tc.provider, tc.provider+".json", token, tc.expired)
	if _, errReg := m.Register(context.Background(), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	csfRegisterModel(t, tc.provider, auth.ID, model)
	m.RefreshSchedulerEntry(auth.ID)
	cur, _ := m.GetByID(auth.ID)
	if tc.wantBlock {
		assertRestartBlocked(t, m, exec, auth.ID, model, tc.provider)
		return
	}
	if cur == nil || cur.RequiresSignIn || isLoginRejected(cur, time.Now()) {
		t.Fatalf("auth unexpectedly requires sign-in: %+v", cur)
	}
	refreshed, errRefresh := m.ForceRefreshAuth(context.Background(), auth.ID)
	if errRefresh != nil || refreshed == nil || exec.RefreshCalls() != tc.wantRefresh {
		t.Fatalf("ForceRefreshAuth = (%v, %v) calls=%d want=%d", refreshed, errRefresh, exec.RefreshCalls(), tc.wantRefresh)
	}
}

func assertRestartBlocked(t *testing.T, m *Manager, exec *csfExecutor, id, model, provider string) {
	t.Helper()
	cur, _ := m.GetByID(id)
	blocked, _, _ := isAuthBlockedForModelForRequest(nil, cur, "", time.Now())
	if !blocked || !cur.RequiresSignIn || !isLoginRejected(cur, time.Now()) {
		t.Fatalf("restart state blocked=%v signin=%v rejected=%v, want blocked login", blocked, cur.RequiresSignIn, isLoginRejected(cur, time.Now()))
	}
	_, errExec := m.Execute(context.Background(), []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
	if errExec == nil || !IsTerminalAuthError(errExec) {
		t.Fatalf("blocked rotated Execute = %v, want terminal login rejection", errExec)
	}
	if exec.ExecuteCalls() != 0 || exec.RefreshCalls() != 0 {
		t.Fatalf("blocked auth reached provider execute=%d refresh=%d", exec.ExecuteCalls(), exec.RefreshCalls())
	}
	if _, errForce := m.ForceRefreshAuth(context.Background(), id); errForce == nil || exec.RefreshCalls() != 0 {
		t.Fatalf("blocked auth ForceRefreshAuth err=%v refreshCalls=%d", errForce, exec.RefreshCalls())
	}
}

func seedRotated(t *testing.T, dir, family, oldToken, newToken string) {
	t.Helper()
	store := refreshstate.ForDir(dir)
	if err := store.RecordRefreshing(family, oldToken, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordRotated(family, oldToken, refreshstate.Fingerprint(family, newToken), time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRotatedRecordOldFilePutBackRequiresReloginThenRecovers(t *testing.T) {
	dir := t.TempDir()
	const oldToken = "putback-old-token"
	const newToken = "putback-new-token"
	seedRotated(t, dir, refreshstate.FamilyClaude, oldToken, newToken)

	exec := &csfExecutor{id: "claude"}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	oldAuth := csfAuthFile(t, dir, "claude", "claude.json", oldToken, false)
	if _, errReg := m.Register(context.Background(), oldAuth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	model := "csf-putback-model"
	csfRegisterModel(t, "claude", oldAuth.ID, model)
	m.RefreshSchedulerEntry(oldAuth.ID)
	if _, errExec := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{}); errExec == nil {
		t.Fatal("old file after rotation completed a request")
	}
	if exec.ExecuteCalls() != 0 || exec.RefreshCalls() != 0 {
		t.Fatalf("old file reached provider execute=%d refresh=%d", exec.ExecuteCalls(), exec.RefreshCalls())
	}

	relogin := csfAuthFile(t, dir, "claude", "claude.json", newToken, false)
	ClearCredentialRefreshState(relogin)
	if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyClaude, oldToken); res.Status != refreshstate.StatusRotated {
		t.Fatalf("relogin dropped the record of the replaced login: %+v", res)
	}
	m2 := NewManager(nil, &RoundRobinSelector{}, nil)
	m2.RegisterExecutor(exec)
	if _, errReg := m2.Register(context.Background(), relogin.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	csfRegisterModel(t, "claude", relogin.ID, model)
	m2.RefreshSchedulerEntry(relogin.ID)
	if _, errExec := m2.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{}); errExec != nil {
		t.Fatalf("relogin did not recover: %v", errExec)
	}
	if exec.ExecuteCalls() != 1 || exec.RefreshCalls() != 0 {
		t.Fatalf("relogin provider calls execute=%d refresh=%d", exec.ExecuteCalls(), exec.RefreshCalls())
	}
}

func setupCSFPendingRetry(t *testing.T, provider string) (*Manager, *csfStore, *csfExecutor, *Auth, *Auth, string, string) {
	t.Helper()
	setPersistRetryDelays(t, time.Hour, time.Hour)
	dir := t.TempDir()
	store := newCSFStore(dir)
	exec := &csfExecutor{id: provider}
	m := NewManager(store, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := csfAuthFile(t, dir, provider, provider+".json", "old-retry-refresh", false)
	store.SetItem(auth)
	if _, errReg := m.Register(WithSkipPersist(context.Background()), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	t.Cleanup(func() {
		store.broken = true
		m.FlushPendingPersists(context.Background())
	})
	store.broken = true
	if _, errRefresh := m.ForceRefreshAuth(context.Background(), auth.ID); errRefresh != nil {
		t.Fatalf("ForceRefreshAuth = %v", errRefresh)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || !cur.CredentialSaveFailed || !m.hasPersistRetry(auth.ID) {
		t.Fatalf("pending credential save missing: %+v", cur)
	}
	return m, store, exec, auth, cur, dir, filepath.Join(dir, provider+".json")
}

func TestPersistRetryReadsFileContentAndWatcherAndLoadPreserveNewCredential(t *testing.T) {
	for _, mode := range []string{"hot", "load"} {
		for _, change := range []string{"old_rewritten", "other_credential", "deleted"} {
			t.Run(mode+"/"+change, func(t *testing.T) {
				m, store, _, auth, _, dir, path := setupCSFPendingRetry(t, "claude")
				switch change {
				case "old_rewritten":
					runPersistRetryOldRewritten(t, m, store, auth, dir, path, mode)
				case "other_credential":
					runPersistRetryOtherCredential(t, m, store, auth, path, mode)
				case "deleted":
					runPersistRetryDeleted(t, m, store, auth, path, mode)
				}
			})
		}
	}
}

func applyFileEventForRetry(t *testing.T, m *Manager, incoming *Auth, mode string) {
	t.Helper()
	if mode == "load" {
		if errLoad := m.Load(context.Background()); errLoad != nil {
			t.Fatal(errLoad)
		}
		return
	}
	if _, errUpdate := m.Update(WithSkipPersist(context.Background()), incoming.Clone()); errUpdate != nil {
		t.Fatal(errUpdate)
	}
}

func writeIncomingFile(t *testing.T, path string, meta map[string]any) *Auth {
	t.Helper()
	raw := csfWriteFileMeta(t, path, meta)
	incoming := &Auth{
		ID:         filepath.Base(path),
		FileName:   filepath.Base(path),
		Provider:   "claude",
		Status:     StatusActive,
		Attributes: map[string]string{AttributePath: path, AttributeSource: path},
		Metadata:   csfReadFileMeta(t, path),
	}
	incoming.BindFileSnapshot(path, raw)
	return incoming
}

func runPersistRetryOldRewritten(t *testing.T, m *Manager, store *csfStore, auth *Auth, dir, path, mode string) {
	t.Helper()
	meta := map[string]any{
		"type": "claude", "access_token": "old-access-token", "refresh_token": "old-retry-refresh",
		"expired": time.Now().Add(-time.Hour).Format(time.RFC3339), "note": "rewritten",
	}
	incoming := writeIncomingFile(t, path, meta)
	store.SetItem(incoming)
	applyFileEventForRetry(t, m, incoming, mode)
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || cur.Metadata["refresh_token"] != "new-refresh-token" || !cur.CredentialSaveFailed {
		t.Fatalf("memory new credential overwritten by old file: %+v", cur)
	}
	store.broken = false
	m.FlushPendingPersists(context.Background())
	if got := csfReadFileMeta(t, path)["refresh_token"]; got != "new-refresh-token" {
		t.Fatalf("retry did not write new credential back: %v", got)
	}
	cur, _ = m.GetByID(auth.ID)
	if cur == nil || cur.CredentialSaveFailed {
		t.Fatalf("flag not cleared after retry save: %+v", cur)
	}
	assertNoRefreshingRecord(t, dir)
}

func runPersistRetryOtherCredential(t *testing.T, m *Manager, store *csfStore, auth *Auth, path, mode string) {
	t.Helper()
	meta := map[string]any{
		"type": "claude", "access_token": "external-access", "refresh_token": "external-refresh",
		"expired": time.Now().Add(time.Hour).Format(time.RFC3339),
	}
	incoming := writeIncomingFile(t, path, meta)
	store.SetItem(incoming)
	applyFileEventForRetry(t, m, incoming, mode)
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || cur.Metadata["refresh_token"] != "external-refresh" || cur.CredentialSaveFailed {
		t.Fatalf("external credential not adopted: %+v", cur)
	}
	if m.hasPersistRetry(auth.ID) {
		t.Fatal("retry kept after adopting external credential")
	}
	store.broken = false
	before := store.SaveCalls()
	m.FlushPendingPersists(context.Background())
	if store.SaveCalls() != before {
		t.Fatalf("abandoned retry wrote %d saves", store.SaveCalls()-before)
	}
	if got := csfReadFileMeta(t, path)["refresh_token"]; got != "external-refresh" {
		t.Fatalf("external file overwritten: %v", got)
	}
}

func runPersistRetryDeleted(t *testing.T, m *Manager, store *csfStore, auth *Auth, path, mode string) {
	t.Helper()
	if errRemove := os.Remove(path); errRemove != nil {
		t.Fatal(errRemove)
	}
	store.ForgetItem(auth.ID)
	if mode == "load" {
		if errLoad := m.Load(context.Background()); errLoad != nil {
			t.Fatal(errLoad)
		}
	} else {
		m.Remove(context.Background(), auth.ID)
	}
	if _, ok := m.GetByID(auth.ID); ok {
		t.Fatal("deleted file auth still registered")
	}
	store.broken = false
	before := store.SaveCalls()
	m.FlushPendingPersists(context.Background())
	if store.SaveCalls() != before {
		t.Fatalf("deleted file retry wrote %d saves", store.SaveCalls()-before)
	}
	if _, errStat := os.Stat(path); !os.IsNotExist(errStat) {
		t.Fatalf("deleted file recreated: %v", errStat)
	}
}

func TestClassifyPersistRetryFileFolderBlockedAndDeleted(t *testing.T) {
	dir := t.TempDir()
	blockedParent := filepath.Join(dir, "blocked")
	if errWrite := os.WriteFile(blockedParent, []byte("not a directory"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	authPath := filepath.Join(blockedParent, "claude.json")
	outcome, _ := classifyPersistRetryFile(authPath, "", []string{"old-token"})
	if outcome != persistFileRetryLater {
		t.Fatalf("blocked folder outcome = %v, want retry later", outcome)
	}
	if errRemove := os.Remove(blockedParent); errRemove != nil {
		t.Fatal(errRemove)
	}
	outcome, _ = classifyPersistRetryFile(authPath, "", []string{"old-token"})
	if outcome != persistFileProceed {
		t.Fatalf("folder creatable outcome = %v, want proceed", outcome)
	}
	deletedPath := filepath.Join(dir, "deleted.json")
	if errWrite := os.WriteFile(deletedPath, []byte(`{"refresh_token":"old-token"}`), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if errRemove := os.Remove(deletedPath); errRemove != nil {
		t.Fatal(errRemove)
	}
	outcome, _ = classifyPersistRetryFile(deletedPath, "", []string{"old-token"})
	if outcome != persistFileDrop {
		t.Fatalf("deleted file outcome = %v, want drop", outcome)
	}
}

func TestPersistRetryAdoptsExternalCredential(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	m, store, _, auth, _, _, path := setupCSFPendingRetry(t, "claude")
	csfWriteFileMeta(t, path, map[string]any{
		"type": "claude", "access_token": "external-access", "refresh_token": "external-refresh",
		"expired": time.Now().Add(time.Hour).Format(time.RFC3339),
	})
	m.retryPersist(context.Background(), auth.ID)
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || cur.Metadata["refresh_token"] != "external-refresh" || cur.CredentialSaveFailed || cur.Metadata["access_token"] != "external-access" || m.hasPersistRetry(auth.ID) {
		t.Fatalf("retry did not adopt external credential: %+v pending=%v", cur, m.hasPersistRetry(auth.ID))
	}
	store.broken = false
	before := store.SaveCalls()
	m.FlushPendingPersists(context.Background())
	if store.SaveCalls() != before {
		t.Fatalf("abandoned retry wrote %d saves", store.SaveCalls()-before)
	}
}

func TestPersistRetryPartialFileWaitsThenRecovers(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	m, store, _, auth, _, _, path := setupCSFPendingRetry(t, "claude")
	if errWrite := os.WriteFile(path, []byte(`{"refresh_token":`), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	m.retryPersist(context.Background(), auth.ID)
	if !m.hasPersistRetry(auth.ID) {
		t.Fatal("partial/unreadable file abandoned the pending retry")
	}
	csfWriteFileMeta(t, path, map[string]any{
		"type": "claude", "access_token": "old-access-token", "refresh_token": "old-retry-refresh",
		"expired": time.Now().Add(-time.Hour).Format(time.RFC3339),
	})
	store.broken = false
	m.FlushPendingPersists(context.Background())
	if got := csfReadFileMeta(t, path)["refresh_token"]; got != "new-refresh-token" {
		t.Fatalf("retry after partial file did not write new credential: %v", got)
	}
}

func TestPersistRetryDefaultMaxDelayIsThirtySeconds(t *testing.T) {
	if persistRetryMaxDelay != 30*time.Second {
		t.Fatalf("persistRetryMaxDelay = %v, want 30s", persistRetryMaxDelay)
	}
}

func TestFlushPendingPersistsFlushesRefreshStateRegistration(t *testing.T) {
	dir := t.TempDir()
	const token = "flush-registration-token"
	newToken := "flush-registration-next"
	store := refreshstate.ForDir(dir)
	t.Cleanup(store.Close)
	if errRefreshing := store.RecordRefreshing(refreshstate.FamilyClaude, token, time.Now()); errRefreshing != nil {
		t.Fatal(errRefreshing)
	}
	restore := refreshstate.SetHooksForTest(refreshstate.Hooks{
		Write: func(string, []byte, os.FileMode) error { return errors.New("locked") },
		Wait: func(ctx context.Context, _ time.Duration) bool {
			<-ctx.Done()
			return false
		},
	})
	if errRotated := store.RecordRotated(refreshstate.FamilyClaude, token, refreshstate.Fingerprint(refreshstate.FamilyClaude, newToken), time.Now()); errRotated == nil {
		t.Fatal("RecordRotated with locked write returned nil error")
	}
	restore()
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	auth := csfAuthFile(t, dir, "claude", "claude.json", token, false)
	if _, errReg := m.Register(WithSkipPersist(context.Background()), auth); errReg != nil {
		t.Fatal(errReg)
	}
	m.FlushPendingPersists(context.Background())
	if store.Pending(refreshstate.FamilyClaude, token) {
		t.Fatal("FlushPendingPersists did not flush the refresh state registration")
	}
	if res := store.Check(refreshstate.FamilyClaude, token); res.Status != refreshstate.StatusRotated {
		t.Fatalf("registration after flush = %+v, want rotated", res)
	}
}

func TestPreSendRegistrationFailureLeavesUnexpiredServingAndExpiredUsesSaveCode(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%v", expired), func(t *testing.T) {
			dir := t.TempDir()
			auth := csfAuthFile(t, dir, "claude", "claude.json", "pre-send-rt", expired)
			exec := &csfExecutor{id: "claude", refresh: func(*Auth) (*Auth, error) {
				return nil, CredentialSaveFailedError()
			}}
			m := NewManager(nil, &RoundRobinSelector{}, nil)
			m.RegisterExecutor(exec)
			t.Cleanup(func() { m.FlushPendingPersists(context.Background()) })
			if _, errReg := m.Register(context.Background(), auth.Clone()); errReg != nil {
				t.Fatal(errReg)
			}
			model := "csf-presend-" + fmt.Sprint(expired)
			csfRegisterModel(t, "claude", auth.ID, model)
			m.RefreshSchedulerEntry(auth.ID)
			if _, errRefresh := m.ForceRefreshAuth(context.Background(), auth.ID); errRefresh == nil {
				t.Fatal("pre-send registration failure returned nil error")
			}
			cur, _ := m.GetByID(auth.ID)
			if cur == nil || cur.LastError == nil || cur.LastError.Code != "credential_save_failed" {
				t.Fatalf("LastError = %+v, want credential_save_failed", cur)
			}
			_, errExec := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
			if !expired {
				if errExec != nil {
					t.Fatalf("unexpired credential stopped serving: %v", errExec)
				}
				return
			}
			if errExec == nil || !IsCredentialSaveFailedError(errExec) || IsTerminalAuthError(errExec) {
				t.Fatalf("expired credential error = %v, want credential_save_failed", errExec)
			}
			if exec.ExecuteCalls() != 0 {
				t.Fatalf("expired credential reached executor %d times", exec.ExecuteCalls())
			}
		})
	}
}

func TestConcurrentRefreshSendsOnceAndFinalStateCorrect(t *testing.T) {
	dir := t.TempDir()
	const oldToken = "concurrent-old-refresh"
	auth := csfAuthFile(t, dir, "claude", "claude.json", oldToken, false)
	exec := &csfExecutor{id: "claude", refresh: func(a *Auth) (*Auth, error) {
		if err := RecordCredentialRefreshStartedFor("claude", a, oldToken); err != nil {
			return nil, err
		}
		updated := a.Clone()
		updated.Metadata["access_token"] = "concurrent-new-access"
		updated.Metadata["refresh_token"] = "concurrent-new-refresh"
		updated.Metadata["expired"] = time.Now().Add(time.Hour).Format(time.RFC3339)
		if err := RecordCredentialRefreshRotatedFor("claude", a, oldToken, "concurrent-new-refresh"); err != nil {
			return nil, err
		}
		return updated, nil
	}}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	t.Cleanup(func() { m.FlushPendingPersists(context.Background()) })
	if _, errReg := m.Register(context.Background(), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := m.refreshAuthForRequest(context.Background(), auth.ID, "old-access-token")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent refresh error: %v", err)
		}
	}
	if exec.RefreshCalls() != 1 {
		t.Fatalf("refresh calls = %d, want 1", exec.RefreshCalls())
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || cur.Metadata["refresh_token"] != "concurrent-new-refresh" {
		t.Fatalf("final auth = %+v", cur)
	}
	res := refreshstate.ForDir(dir).Check(refreshstate.FamilyClaude, oldToken)
	if res.Status != refreshstate.StatusRotated {
		t.Fatalf("final refresh record = %+v, want rotated", res)
	}
	assertNoRefreshingRecord(t, dir)
}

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
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type rejManagerExecutor struct {
	id           string
	mu           sync.Mutex
	refreshCalls int
	refreshErr   error
	accept       bool
	executeCalls int
}

func (e *rejManagerExecutor) Identifier() string { return e.id }

func (e *rejManagerExecutor) Execute(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.mu.Lock()
	e.executeCalls++
	e.mu.Unlock()
	return cliproxyexecutor.Response{Payload: []byte(auth.ID + ":ok")}, nil
}

func (e *rejManagerExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, nil
}

func (e *rejManagerExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	e.mu.Lock()
	e.refreshCalls++
	errRefresh := e.refreshErr
	accept := e.accept
	e.mu.Unlock()
	if errRefresh != nil {
		RecordCredentialRefreshRejectionFor(auth.Provider, auth, authRefreshToken(auth), errRefresh)
		return nil, errRefresh
	}
	if accept {
		updated := auth.Clone()
		if updated.Metadata == nil {
			updated.Metadata = make(map[string]any)
		}
		updated.Metadata["access_token"] = "refreshed-access-token"
		updated.Metadata["refresh_token"] = "refreshed-refresh-token"
		updated.Metadata["expired"] = time.Now().Add(time.Hour).Format(time.RFC3339)
		return updated, nil
	}
	return nil, errors.New("unexpected refresh call")
}

func (e *rejManagerExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *rejManagerExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

func (e *rejManagerExecutor) Calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.refreshCalls
}

func (e *rejManagerExecutor) ExecuteCalls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.executeCalls
}

func rejManagerAuth(dir, provider, token string, expired bool) *Auth {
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
	path := filepath.Join(dir, provider+".json")
	_ = os.WriteFile(path, []byte(`{"type":"`+provider+`","refresh_token":"`+token+`"}`), 0o600)
	return &Auth{
		ID:         filepath.Base(path),
		Provider:   provider,
		FileName:   filepath.Base(path),
		Status:     StatusActive,
		Attributes: map[string]string{"path": path, "source": path},
		Metadata:   metadata,
	}
}

func seedRejectedRecord(t *testing.T, dir, provider, token, code string) {
	t.Helper()
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok {
		t.Fatalf("provider %s has no refresh state family", provider)
	}
	if err := refreshstate.ForDir(dir).RecordRejected(family, token, code, time.Now()); err != nil {
		t.Fatalf("RecordRejected: %v", err)
	}
}

func TestRecordedRejectionStopsManagerAndSurvivesRestart(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		t.Run(provider, func(t *testing.T) {
			dir := t.TempDir()
			token := "rejected-manager-" + provider
			seedRejectedRecord(t, dir, provider, token, "invalid_grant")

			exec := &rejManagerExecutor{id: provider, accept: true}
			m := NewManager(nil, &RoundRobinSelector{}, nil)
			m.RegisterExecutor(exec)
			auth := rejManagerAuth(dir, provider, token, true)
			if _, errReg := m.Register(context.Background(), auth); errReg != nil {
				t.Fatalf("Register: %v", errReg)
			}
			cur, ok := m.GetByID(auth.ID)
			if !ok || cur == nil {
				t.Fatal("registered auth missing")
			}
			if !cur.RequiresSignIn || cur.RejectedRefreshToken != token || !cur.NextRefreshAfter.IsZero() || !cur.Unavailable || cur.Status != StatusError {
				t.Fatalf("recorded rejection state not applied: requires_sign_in=%v rejected=%q next_refresh=%v unavailable=%v status=%s",
					cur.RequiresSignIn, cur.RejectedRefreshToken, cur.NextRefreshAfter, cur.Unavailable, cur.Status)
			}
			if got := cur.RenewalStateAt(time.Now()); got != RenewalStateExpiredSignInRequired {
				t.Fatalf("renewal state = %q, want %q", got, RenewalStateExpiredSignInRequired)
			}
			if _, errRefresh := m.refreshAuthForRequest(context.Background(), auth.ID, ""); errRefresh == nil {
				t.Fatal("background refresh with recorded rejection returned nil error")
			}
			if _, errForce := m.ForceRefreshAuth(context.Background(), auth.ID); errForce == nil {
				t.Fatal("forced refresh with recorded rejection returned nil error")
			}
			if got := exec.Calls(); got != 0 {
				t.Fatalf("refresh calls = %d, want 0 with recorded rejection", got)
			}

			exec2 := &rejManagerExecutor{id: provider, accept: true}
			m2 := NewManager(nil, &RoundRobinSelector{}, nil)
			m2.RegisterExecutor(exec2)
			if _, errReg := m2.Register(context.Background(), rejManagerAuth(dir, provider, token, true)); errReg != nil {
				t.Fatalf("second manager Register: %v", errReg)
			}
			cur2, _ := m2.GetByID(auth.ID)
			if cur2 == nil || !cur2.RequiresSignIn || cur2.RejectedRefreshToken != token {
				t.Fatalf("restart lost rejection state: %+v", cur2)
			}
			if _, errForce := m2.ForceRefreshAuth(context.Background(), auth.ID); errForce == nil {
				t.Fatal("restart forced refresh with recorded rejection returned nil error")
			}
			if got := exec2.Calls(); got != 0 {
				t.Fatalf("restart refresh calls = %d, want 0", got)
			}
		})
	}
}

func TestRecordedRejectionKeepsUnexpiredAccessTokenAndStopsAtExpiry(t *testing.T) {
	dir := t.TempDir()
	provider := "claude"
	token := "valid-access-rejected-token"
	seedRejectedRecord(t, dir, provider, token, "invalid_grant")
	exec := &rejManagerExecutor{id: provider, accept: true}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := rejManagerAuth(dir, provider, token, false)
	if _, errReg := m.Register(context.Background(), auth); errReg != nil {
		t.Fatal(errReg)
	}
	cur, _ := m.GetByID(auth.ID)
	now := time.Now()
	if cur == nil || !cur.RequiresSignIn || cur.Unavailable {
		t.Fatalf("valid access token rejection state = %+v, want RequiresSignIn and available", cur)
	}
	if blocked, _, _ := isAuthBlockedForModelForRequest(nil, cur, "", now); blocked {
		t.Fatal("unexpired access token was blocked")
	}
	if got := cur.RenewalStateAt(now); got != RenewalStateSignInRequired {
		t.Fatalf("renewal state = %q, want %q", got, RenewalStateSignInRequired)
	}
	exp, okExp := cur.AccessTokenExpirationTime()
	if !okExp || cur.NextRefreshAfter.Before(exp.Add(-time.Second)) {
		t.Fatalf("NextRefreshAfter = %v, want at least access token expiry %v", cur.NextRefreshAfter, exp)
	}
	afterExpiry := exp.Add(time.Second)
	if blocked, _, _ := isAuthBlockedForModelForRequest(nil, cur, "", afterExpiry); !blocked {
		t.Fatal("expired access token was not blocked after recorded rejection")
	}
	if !isLoginRejected(cur, afterExpiry) {
		t.Fatal("expired access token with recorded rejection is not reported as login rejected")
	}

	// A second manager loading the same folder keeps the unexpired access token serving.
	exec2 := &rejManagerExecutor{id: provider, accept: true}
	m2 := NewManager(nil, &RoundRobinSelector{}, nil)
	m2.RegisterExecutor(exec2)
	if _, errReg := m2.Register(context.Background(), rejManagerAuth(dir, provider, token, false)); errReg != nil {
		t.Fatal(errReg)
	}
	cur2, _ := m2.GetByID(auth.ID)
	if cur2 == nil || !cur2.RequiresSignIn || cur2.Unavailable {
		t.Fatalf("restart state with valid access token = %+v", cur2)
	}
	if blocked, _, _ := isAuthBlockedForModelForRequest(nil, cur2, "", now); blocked {
		t.Fatal("restart blocked unexpired access token for rejected login")
	}
}

func TestRecordedRejectionMultiAccountFailover(t *testing.T) {
	dir := t.TempDir()
	provider := "claude"
	token := "bad-account-token"
	seedRejectedRecord(t, dir, provider, token, "invalid_grant")
	model := "rejected-multi-account-model"
	rejected := rejManagerAuth(dir, provider, token, true)
	rejected.ID = "aa-rejected.json"
	rejected.FileName = "aa-rejected.json"
	healthy := &Auth{
		ID:       "bb-healthy.json",
		FileName: "bb-healthy.json",
		Provider: provider,
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":          provider,
			"access_token":  "healthy-access",
			"refresh_token": "healthy-refresh",
			"expired":       time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
	exec := &rejManagerExecutor{id: provider}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	for _, a := range []*Auth{rejected, healthy} {
		if _, errReg := m.Register(context.Background(), a); errReg != nil {
			t.Fatal(errReg)
		}
		registry.GetGlobalRegistry().RegisterClient(a.ID, provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func(id string) func() { return func() { registry.GetGlobalRegistry().UnregisterClient(id) } }(a.ID))
	}
	resp, errExec := m.Execute(context.Background(), []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
	if errExec != nil {
		t.Fatalf("Execute error: %v", errExec)
	}
	if got := string(resp.Payload); got != "bb-healthy.json:ok" {
		t.Fatalf("Execute payload = %q, want healthy account", got)
	}
	if exec.ExecuteCalls() != 1 {
		t.Fatalf("Execute calls = %d, want 1 (rejected account stopped)", exec.ExecuteCalls())
	}
	if exec.Calls() != 0 {
		t.Fatalf("Refresh calls = %d, want 0", exec.Calls())
	}
}

type rejSliceStore struct {
	items []*Auth
}

func (s *rejSliceStore) List(context.Context) ([]*Auth, error) { return s.items, nil }
func (s *rejSliceStore) Save(context.Context, *Auth) (string, error) {
	return "", nil
}
func (s *rejSliceStore) Delete(context.Context, string) error { return nil }

func TestLoadAndUpdateApplyRecordAndReloginSameTokenClears(t *testing.T) {
	dir := t.TempDir()
	provider := "claude"
	token := "same-refresh-token"
	seedRejectedRecord(t, dir, provider, token, "invalid_grant")
	bt := rejManagerAuth(dir, provider, token, true)
	exec := &rejManagerExecutor{id: provider, accept: true}
	m := NewManager(&rejSliceStore{items: []*Auth{bt.Clone()}}, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	if errLoad := m.Load(context.Background()); errLoad != nil {
		t.Fatalf("Load: %v", errLoad)
	}
	cur, _ := m.GetByID(bt.ID)
	if cur == nil || !cur.RequiresSignIn || cur.RejectedRefreshToken != token {
		t.Fatalf("Load did not apply recorded rejection: %+v", cur)
	}

	// Uploading the old file with a different access token must not clear the record.
	uploaded := bt.Clone()
	uploaded.Metadata["access_token"] = "uploaded-access-token"
	if _, errUpdate := m.Update(context.Background(), uploaded); errUpdate != nil {
		t.Fatalf("Update upload: %v", errUpdate)
	}
	cur, _ = m.GetByID(bt.ID)
	if cur == nil || !cur.RequiresSignIn || cur.RejectedRefreshToken != token {
		t.Fatalf("upload cleared recorded rejection: %+v", cur)
	}

	// Fresh login returning the same refresh token clears the record and recovers.
	family, _ := refreshstate.FamilyForProvider(provider)
	if errClear := refreshstate.ForDir(dir).Clear(family, token); errClear != nil {
		t.Fatalf("Clear record: %v", errClear)
	}
	relogged := bt.Clone()
	relogged.Metadata["access_token"] = "relogin-access-token"
	relogged.Metadata["expired"] = time.Now().Add(time.Hour).Format(time.RFC3339)
	if _, errUpdate := m.Update(context.Background(), relogged); errUpdate != nil {
		t.Fatalf("Update relogin: %v", errUpdate)
	}
	cur, _ = m.GetByID(bt.ID)
	if cur == nil || cur.RequiresSignIn || cur.RefreshError != nil || cur.RejectedRefreshToken != "" || cur.Unavailable {
		t.Fatalf("relogin with same refresh token did not recover: requires_sign_in=%v refresh_error=%+v rejected=%q unavailable=%v",
			cur.RequiresSignIn, cur.RefreshError, cur.RejectedRefreshToken, cur.Unavailable)
	}
}

func TestManagerRecordsExplicitRejectionAndNotApplicationRejection(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		t.Run(provider+"/explicit", func(t *testing.T) {
			dir := t.TempDir()
			token := "manager-explicit-" + provider
			exec := &rejManagerExecutor{
				id: provider,
				refreshErr: &Error{
					HTTPStatus: http.StatusBadRequest,
					Message:    `token refresh failed with status 400: {"error":"invalid_grant","error_description":"Bad Request"}`,
				},
			}
			m := NewManager(nil, &RoundRobinSelector{}, nil)
			m.RegisterExecutor(exec)
			auth := rejManagerAuth(dir, provider, token, true)
			if _, errReg := m.Register(context.Background(), auth); errReg != nil {
				t.Fatal(errReg)
			}
			if _, errRefresh := m.refreshAuthForRequest(context.Background(), auth.ID, ""); errRefresh == nil {
				t.Fatal("expected rejection error")
			}
			cur, _ := m.GetByID(auth.ID)
			if cur == nil || !cur.RequiresSignIn || cur.RejectedRefreshToken != token {
				t.Fatalf("explicit rejection state = %+v", cur)
			}
			family, _ := refreshstate.FamilyForProvider(provider)
			res := refreshstate.ForDir(dir).Check(family, token)
			if res.Status != refreshstate.StatusRejected {
				t.Fatalf("recorded state = %+v, want rejected", res)
			}
			if got := exec.Calls(); got != 1 {
				t.Fatalf("refresh calls = %d, want 1", got)
			}
		})
		t.Run(provider+"/invalid_client", func(t *testing.T) {
			dir := t.TempDir()
			token := "manager-client-" + provider
			exec := &rejManagerExecutor{
				id: provider,
				refreshErr: &Error{
					HTTPStatus: http.StatusBadRequest,
					Message:    `token refresh failed with status 400: {"error":"invalid_client"}`,
				},
			}
			m := NewManager(nil, &RoundRobinSelector{}, nil)
			m.RegisterExecutor(exec)
			auth := rejManagerAuth(dir, provider, token, true)
			if _, errReg := m.Register(context.Background(), auth); errReg != nil {
				t.Fatal(errReg)
			}
			if _, errRefresh := m.refreshAuthForRequest(context.Background(), auth.ID, ""); errRefresh == nil {
				t.Fatal("expected rejection error")
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("invalid_client created refresh-state, stat err = %v", errStat)
			}
			cur, _ := m.GetByID(auth.ID)
			if cur == nil || isLoginRejected(cur, time.Now()) {
				t.Fatalf("invalid_client was reported as login rejected: %+v", cur)
			}

			// Restart retries with the accepting service.
			exec2 := &rejManagerExecutor{id: provider, accept: true}
			m2 := NewManager(nil, &RoundRobinSelector{}, nil)
			m2.RegisterExecutor(exec2)
			if _, errReg := m2.Register(context.Background(), rejManagerAuth(dir, provider, token, true)); errReg != nil {
				t.Fatal(errReg)
			}
			if _, errForce := m2.ForceRefreshAuth(context.Background(), auth.ID); errForce != nil {
				t.Fatalf("restart force refresh after invalid_client: %v", errForce)
			}
			if got := exec2.Calls(); got != 1 {
				t.Fatalf("restart refresh calls = %d, want 1", got)
			}
		})
	}
}

func TestExplicitRejectionFollowedByTransientFailureStaysRejected(t *testing.T) {
	auth := rejManagerAuth(t.TempDir(), "claude", "flapping-token", true)
	ApplyCredentialRefreshFailure(auth, &Error{HTTPStatus: http.StatusBadRequest, Message: `token refresh failed with status 400: {"error":"invalid_grant"}`}, time.Now(), RefreshFailureOptions{})
	if !auth.RequiresSignIn || !isLoginRejected(auth, time.Now()) {
		t.Fatalf("after explicit rejection: requires_sign_in=%v login_rejected=%v", auth.RequiresSignIn, isLoginRejected(auth, time.Now()))
	}
	ApplyCredentialRefreshFailure(auth, errors.New("token refresh failed: dial tcp 127.0.0.1:1: connection refused"), time.Now(), RefreshFailureOptions{})
	if !auth.RequiresSignIn || !isLoginRejected(auth, time.Now()) {
		t.Fatalf("transient after rejection lost rejection: requires_sign_in=%v login_rejected=%v refresh_error=%+v",
			auth.RequiresSignIn, isLoginRejected(auth, time.Now()), auth.RefreshError)
	}
}

func installFailingRefreshStateWrite() func() {
	return refreshstate.SetHooksForTest(refreshstate.Hooks{
		Write: func(string, []byte, os.FileMode) error { return errors.New("simulated disk full") },
		Wait: func(ctx context.Context, _ time.Duration) bool {
			<-ctx.Done()
			return false
		},
	})
}

func TestFailedRecordWriteStopsAndReportsPending(t *testing.T) {
	defer installFailingRefreshStateWrite()()
	dir := t.TempDir()
	provider := "claude"
	token := "unpersisted-token"
	exec := &rejManagerExecutor{
		id:         provider,
		refreshErr: &Error{HTTPStatus: http.StatusBadRequest, Message: `token refresh failed with status 400: {"error":"invalid_grant"}`},
	}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := rejManagerAuth(dir, provider, token, true)
	if _, errReg := m.Register(context.Background(), auth); errReg != nil {
		t.Fatal(errReg)
	}
	if _, errRefresh := m.refreshAuthForRequest(context.Background(), auth.ID, ""); errRefresh == nil {
		t.Fatal("expected rejection error")
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || !cur.RequiresSignIn || !cur.Unavailable {
		t.Fatalf("failed record still must stop credential: %+v", cur)
	}
	family, _ := refreshstate.FamilyForProvider(provider)
	store := refreshstate.ForDir(dir)
	defer store.Close()
	if res := store.Check(family, token); res.Status != refreshstate.StatusRejected {
		t.Fatalf("memory rejection not visible: %+v", res)
	}
	if !store.Pending(family, token) {
		t.Fatal("Pending = false for failed record write")
	}
	if _, errForce := m.ForceRefreshAuth(context.Background(), auth.ID); errForce == nil {
		t.Fatal("force refresh with pending rejection returned nil error")
	}
	if got := exec.Calls(); got != 1 {
		t.Fatalf("refresh calls = %d, want 1", got)
	}
}

func TestFailedRecordWriteGeminiRestartRetriesOnce(t *testing.T) {
	defer installFailingRefreshStateWrite()()
	dir := t.TempDir()
	provider := "antigravity"
	token := "gemini-unpersisted"
	exec := &rejManagerExecutor{
		id:         provider,
		refreshErr: &Error{HTTPStatus: http.StatusBadRequest, Message: `token refresh failed with status 400: {"error":"invalid_grant"}`},
	}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := rejManagerAuth(dir, provider, token, true)
	if _, errReg := m.Register(context.Background(), auth); errReg != nil {
		t.Fatal(errReg)
	}
	if _, errRefresh := m.refreshAuthForRequest(context.Background(), auth.ID, ""); errRefresh == nil {
		t.Fatal("expected rejection error")
	}
	family, _ := refreshstate.FamilyForProvider(provider)
	if !refreshstate.ForDir(dir).Pending(family, token) {
		t.Fatal("Pending = false before simulated restart")
	}
	// Simulate process restart: drop the in-process store, leaving no file on disk.
	refreshstate.ForDir(dir).Close()

	exec2 := &rejManagerExecutor{id: provider, accept: true}
	m2 := NewManager(nil, &RoundRobinSelector{}, nil)
	m2.RegisterExecutor(exec2)
	auth2 := rejManagerAuth(dir, provider, token, true)
	if _, errReg := m2.Register(context.Background(), auth2); errReg != nil {
		t.Fatal(errReg)
	}
	cur, _ := m2.GetByID(auth2.ID)
	if cur != nil && cur.RequiresSignIn {
		t.Fatalf("restart without record unexpectedly kept rejection: %+v", cur)
	}
	if _, errForce := m2.ForceRefreshAuth(context.Background(), auth2.ID); errForce != nil {
		t.Fatalf("restart retry failed: %v", errForce)
	}
	if got := exec2.Calls(); got != 1 {
		t.Fatalf("gemini restart retry calls = %d, want at most 1", got)
	}
}

func runApplicationRejectionCase(t *testing.T, provider, code string) {
	t.Helper()
	dir := t.TempDir()
	token := "manager-app-" + provider + "-" + code
	status := http.StatusBadRequest
	if code == "invalid_client" {
		status = http.StatusUnauthorized
	}
	message := fmt.Sprintf(`token refresh failed with status %d: {"error":%q}`, status, code)
	exec := &rejManagerExecutor{id: provider, refreshErr: &Error{HTTPStatus: status, Message: message}}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := rejManagerAuth(dir, provider, token, true)
	if _, errReg := m.Register(context.Background(), auth); errReg != nil {
		t.Fatalf("Register: %v", errReg)
	}
	for i := 0; i < 3; i++ {
		if _, errForce := m.ForceRefreshAuth(context.Background(), auth.ID); errForce == nil {
			t.Fatalf("force %d returned nil error", i+1)
		}
		cur, _ := m.GetByID(auth.ID)
		if cur == nil || cur.RefreshError == nil || cur.RefreshError.Code != code || !strings.Contains(cur.RefreshError.Message, code) {
			t.Fatalf("force %d state = %+v", i+1, cur)
		}
		if isLoginRejected(cur, time.Now()) {
			t.Fatalf("force %d became login rejected: %+v", i+1, cur)
		}
		if m.shouldRefresh(cur, time.Now().Add(2*time.Hour)) {
			t.Fatalf("force %d application rejection scheduled for refresh", i+1)
		}
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
		t.Fatalf("application rejection created refresh-state, stat err = %v", errStat)
	}
	accepting := &rejManagerExecutor{id: provider, accept: true}
	m2 := NewManager(nil, &RoundRobinSelector{}, nil)
	m2.RegisterExecutor(accepting)
	if _, errReg := m2.Register(context.Background(), rejManagerAuth(dir, provider, token, true)); errReg != nil {
		t.Fatalf("restart Register: %v", errReg)
	}
	cur2, _ := m2.GetByID(auth.ID)
	if cur2 != nil && cur2.RequiresSignIn {
		t.Fatalf("restart kept application rejection: %+v", cur2)
	}
	if _, errForce := m2.ForceRefreshAuth(context.Background(), auth.ID); errForce != nil {
		t.Fatalf("restart force: %v", errForce)
	}
	if accepting.Calls() != 1 {
		t.Fatalf("restart refresh calls = %d, want 1", accepting.Calls())
	}
}

func TestApplicationRejectionStopsWithoutRecordAndRetriesAfterRestart(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		for _, code := range []string{"invalid_client", "unauthorized_client"} {
			t.Run(provider+"/"+code, func(t *testing.T) {
				runApplicationRejectionCase(t, provider, code)
			})
		}
	}
}

func TestUnreadableRecordUpdateKeepsRejection(t *testing.T) {
	dir := t.TempDir()
	provider := "claude"
	token := "unreadable-update-token"
	seedRejectedRecord(t, dir, provider, token, "invalid_grant")
	exec := &rejManagerExecutor{id: provider, accept: true}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := rejManagerAuth(dir, provider, token, true)
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	restore := refreshstate.SetHooksForTest(refreshstate.Hooks{
		Read: func(string) ([]byte, error) { return nil, errors.New("simulated read failure") },
	})
	defer restore()
	updated := auth.Clone()
	updated.Metadata["access_token"] = "changed-access-token"
	if _, err := m.Update(context.Background(), updated); err != nil {
		t.Fatalf("Update: %v", err)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || !cur.RequiresSignIn || cur.RejectedRefreshToken != token || cur.RefreshError == nil {
		t.Fatalf("unreadable update cleared rejection: %+v", cur)
	}
}

func TestUnreadableRefreshStateBackgroundLoopReadsBounded(t *testing.T) {
	dir := t.TempDir()
	provider := "claude"
	token := "unreadable-loop-token"
	var reads atomic.Int32
	readCh := make(chan struct{}, 128)
	restore := refreshstate.SetHooksForTest(refreshstate.Hooks{
		Read: func(string) ([]byte, error) {
			reads.Add(1)
			select {
			case readCh <- struct{}{}:
			default:
			}
			return nil, errors.New("simulated read failure")
		},
	})
	defer restore()
	exec := &rejManagerExecutor{id: provider, accept: true}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := rejManagerAuth(dir, provider, token, true)
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	for len(readCh) > 0 {
		<-readCh
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.StartAutoRefresh(ctx, 5*time.Millisecond)
	defer m.StopAutoRefresh()
	select {
	case <-readCh:
	case <-time.After(2 * time.Second):
		t.Fatal("auto refresh did not read refresh state")
	}
	first := reads.Load()
	select {
	case <-time.After(150 * time.Millisecond):
	case <-ctx.Done():
	}
	if extra := reads.Load() - first; extra > 1 {
		t.Fatalf("unreadable state read %d more times during 150ms; want bounded", extra)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || cur.RequiresSignIn || hasUnauthorizedAuthFailure(cur) || isLoginRejected(cur, time.Now()) {
		t.Fatalf("unreadable state changed account to sign-in required: %+v", cur)
	}
	if wait := time.Until(cur.NextRefreshAfter); wait < 10*time.Second || wait > 30*time.Second {
		t.Fatalf("next attempt after %v, want a bounded retry within 30 seconds", wait)
	}
	if exec.Calls() != 0 {
		t.Fatalf("refresh executor calls = %d, want 0", exec.Calls())
	}
}

func TestExecutionRefreshUnreadableStateBacksOff(t *testing.T) {
	dir := t.TempDir()
	provider := "claude"
	token := "execution-unreadable-token"
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	registered, err := m.Register(context.Background(), rejManagerAuth(dir, provider, token, true))
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	ctx := m.withExecutionAuthRefresh(context.Background(), executionAuthRefreshOptions{})
	_, errRefresh := RefreshExecutionAuth(ctx, registered.Clone(), func(context.Context, *Auth) (*Auth, error) {
		return nil, ErrRefreshStateUnreadable
	})
	if errRefresh == nil {
		t.Fatal("expected unreadable error")
	}
	cur, _ := m.GetByID(registered.ID)
	if cur == nil || cur.RequiresSignIn || hasUnauthorizedAuthFailure(cur) || isLoginRejected(cur, time.Now()) {
		t.Fatalf("unreadable execution refresh set sign-in state: %+v", cur)
	}
	if !credentialSaveFailedForAuth(cur, time.Now(), RefreshPolicy{}) {
		t.Fatalf("RefreshError = %v, want credential_save_failed recorded", cur.RefreshError)
	}
	if wait := cur.NextRefreshAfter.Sub(before); wait < 10*time.Second || wait > 30*time.Second {
		t.Fatalf("next attempt after %v, want a bounded retry within 30 seconds", wait)
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
		t.Fatalf("unreadable execution refresh created refresh-state: %v", errStat)
	}
}

func TestDisableThenEnableKeepsRecordedRejection(t *testing.T) {
	dir := t.TempDir()
	provider := "antigravity"
	token := "disable-enable-token"
	seedRejectedRecord(t, dir, provider, token, "invalid_grant")
	exec := &rejManagerExecutor{id: provider, accept: true}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := rejManagerAuth(dir, provider, token, true)
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	disabled := auth.Clone()
	disabled.Disabled = true
	disabled.Status = StatusDisabled
	if _, err := m.Update(context.Background(), disabled); err != nil {
		t.Fatalf("disable update: %v", err)
	}
	enabled := auth.Clone()
	enabled.Disabled = false
	enabled.Status = StatusActive
	if _, err := m.Update(context.Background(), enabled); err != nil {
		t.Fatalf("enable update: %v", err)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || !cur.RequiresSignIn || cur.RejectedRefreshToken != token || !cur.Unavailable {
		t.Fatalf("enable did not restore recorded rejection: %+v", cur)
	}
	if _, err := m.ForceRefreshAuth(context.Background(), auth.ID); err == nil {
		t.Fatal("force refresh after re-enable returned nil error")
	}
	if exec.Calls() != 0 {
		t.Fatalf("refresh calls after re-enable = %d, want 0", exec.Calls())
	}
}

func TestBackgroundRefreshDoesNotRetryRecordedRejectionPastThirtyMinutes(t *testing.T) {
	dir := t.TempDir()
	provider := "claude"
	token := "long-backoff-token"
	seedRejectedRecord(t, dir, provider, token, "invalid_grant")
	exec := &rejManagerExecutor{id: provider, accept: true}
	m := NewManager(nil, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	auth := rejManagerAuth(dir, provider, token, true)
	if _, errReg := m.Register(context.Background(), auth); errReg != nil {
		t.Fatal(errReg)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil {
		t.Fatal("auth missing")
	}
	later := time.Now().Add(31 * time.Minute)
	if m.shouldRefresh(cur, later) {
		t.Fatal("recorded rejection is still scheduled for refresh after 30 minutes")
	}
	if _, okNext := m.nextRefreshCheckAt(later, cur, refreshCheckInterval); okNext {
		t.Fatal("recorded rejection still has a next refresh check after 30 minutes")
	}
	loop := newAuthAutoRefreshLoop(m, refreshCheckInterval, 1)
	loop.rebuild(later)
	loop.handleDue(context.Background(), later)
	if len(loop.jobs) != 0 {
		t.Fatalf("auto refresh queued %d jobs past 30 minutes", len(loop.jobs))
	}
	if got := exec.Calls(); got != 0 {
		t.Fatalf("refresh calls past 30 minutes = %d, want 0", got)
	}
}

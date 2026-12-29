package auth

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// An edit of the login file while its refresh is on the wire must not turn the
// registration of that refresh into a demand for a new login.
func TestFileEventDuringRefreshKeepsLogin(t *testing.T) {
	for _, succeeds := range []bool{true, false} {
		name := map[bool]string{true: "refresh_succeeds", false: "refresh_fails"}[succeeds]
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			token := "file-event-" + name
			auth := csfAuthFile(t, dir, "claude", "claude.json", token, false)
			exec := &csfExecutor{id: "claude"}
			m := NewManager(nil, &RoundRobinSelector{}, nil)
			m.RegisterExecutor(exec)
			if _, errReg := m.Register(context.Background(), auth.Clone()); errReg != nil {
				t.Fatal(errReg)
			}
			exec.refresh = func(a *Auth) (*Auth, error) {
				if errStart := RecordCredentialRefreshStartedFor("claude", a, token); errStart != nil {
					return nil, errStart
				}
				meta := csfMetadata("claude", token, false)
				meta["note"] = "edited"
				applyFileEventForRetry(t, m, writeIncomingFile(t, a.Attributes[AttributePath], meta), "watcher")
				if cur, _ := m.GetByID(a.ID); cur.RequiresSignIn || cur.Metadata["note"] != "edited" {
					t.Errorf("during refresh: sign_in=%v note=%v", cur.RequiresSignIn, cur.Metadata["note"])
				}
				if !succeeds {
					_ = ClearCredentialRefreshInProgressFor("claude", a, token)
					return nil, errors.New("connection reset")
				}
				a.Metadata["access_token"], a.Metadata["refresh_token"] = "at-2", token+"-2"
				return a, RecordCredentialRefreshRotatedFor("claude", a, token, token+"-2")
			}
			_, errForce := m.ForceRefreshAuth(context.Background(), auth.ID)
			cur, _ := m.GetByID(auth.ID)
			if (errForce == nil) != succeeds || cur.RequiresSignIn {
				t.Fatalf("after refresh: err=%v sign_in=%v", errForce, cur.RequiresSignIn)
			}
		})
	}
}

func TestCredentialSaveFailureLeavesOtherProvidersServing(t *testing.T) {
	dir := t.TempDir()
	store := newCSFStore(dir)
	store.broken = true
	auth := csfAuthFile(t, dir, "kimi", "kimi.json", "kimi-refresh", false)
	exec := &csfExecutor{id: "kimi"}
	m := NewManager(store, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	t.Cleanup(func() { m.FlushPendingPersists(context.Background()) })
	if _, errReg := m.Register(WithSkipPersist(context.Background()), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	csfRegisterModel(t, "kimi", auth.ID, "csf-kimi")
	m.RefreshSchedulerEntry(auth.ID)
	if _, errForce := m.ForceRefreshAuth(context.Background(), auth.ID); errForce != nil {
		t.Fatal(errForce)
	}
	if _, errExec := m.Execute(context.Background(), []string{"kimi"}, cliproxyexecutor.Request{Model: "csf-kimi"}, cliproxyexecutor.Options{}); errExec != nil {
		t.Fatalf("provider outside this rule stopped serving: %v", errExec)
	}
}

func TestOrdinarySaveRetryLeavesGenerationAlone(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	dir := t.TempDir()
	store := newCSFStore(dir)
	store.broken = true
	auth := csfAuthFile(t, dir, "claude", "claude.json", "ordinary-save", false)
	m := NewManager(store, &RoundRobinSelector{}, nil)
	if _, errReg := m.Register(WithSkipPersist(context.Background()), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	auth.Metadata["note"] = "quota"
	if _, errUpdate := m.Update(context.Background(), auth.Clone()); errUpdate != nil {
		t.Fatal(errUpdate)
	}
	before, _ := m.GetByID(auth.ID)
	store.broken = false
	m.FlushPendingPersists(context.Background())
	if after, _ := m.GetByID(auth.ID); after.Generation != before.Generation || m.hasPersistRetry(auth.ID) {
		t.Fatalf("generation %d -> %d, pending=%v", before.Generation, after.Generation, m.hasPersistRetry(auth.ID))
	}
}

func TestReloginKeepsReplacedRecords(t *testing.T) {
	dir := t.TempDir()
	seedRotated(t, dir, refreshstate.FamilyClaude, "relogin-old", "relogin-current")
	store := refreshstate.ForDir(dir)
	if errRecord := store.RecordRejected(refreshstate.FamilyClaude, "relogin-current", "invalid_grant", time.Now()); errRecord != nil {
		t.Fatal(errRecord)
	}
	ClearCredentialRefreshState(csfAuthFile(t, dir, "claude", "claude.json", "relogin-current", false))
	if got := store.Check(refreshstate.FamilyClaude, "relogin-current").Status; got != refreshstate.StatusAbsent {
		t.Errorf("record of the login itself = %v, want cleared", got)
	}
	if got := store.Check(refreshstate.FamilyClaude, "relogin-old").Status; got != refreshstate.StatusRotated {
		t.Errorf("record of the replaced login = %v, want kept until the account is deleted", got)
	}
}

// Run with -race: replacing an unsaved credential must not touch the shared
// account table outside the manager lock.
func TestSettleCredentialSaveWhileAccountsChange(t *testing.T) {
	m, _, _, auth, _, dir, _ := setupCSFPendingRetry(t, "claude")
	other := csfAuthFile(t, dir, "kimi", "other.json", "other-refresh", false)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			if _, errReg := m.Register(WithSkipPersist(context.Background()), other.Clone()); errReg != nil {
				t.Error(errReg)
			}
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
			m.settleCredentialSave(auth.ID)
		}
	}
	if cur, _ := m.GetByID(auth.ID); cur.CredentialSaveFailed || m.hasPersistRetry(auth.ID) {
		t.Fatalf("unsaved credential not settled: %+v", cur)
	}
}

// Whatever saves the refreshed credential first ends the stop, not only the
// background retry.
func TestAnySuccessfulSaveEndsCredentialSaveFailure(t *testing.T) {
	saves := map[string]func(*testing.T, *Manager, *Auth){
		"reset_quota": func(t *testing.T, m *Manager, cur *Auth) {
			if _, _, errReset := m.ResetQuota(context.Background(), cur.ID); errReset != nil {
				t.Fatal(errReset)
			}
		},
		"metadata_entry": func(_ *testing.T, m *Manager, cur *Auth) {
			m.PersistMetadataEntry(context.Background(), cur.ID, cur.RegistrationEpoch, "antigravity_capability_hints", "x", nil)
		},
		"request_result": func(_ *testing.T, m *Manager, cur *Auth) {
			m.MarkResult(context.Background(), Result{AuthID: cur.ID, Provider: cur.Provider, Model: "csf-any-save", Success: true,
				CredentialVersion: cur.CredentialVersion, RegistrationEpoch: cur.RegistrationEpoch})
		},
	}
	for name, save := range saves {
		t.Run(name, func(t *testing.T) {
			m, store, _, auth, cur, _, path := setupCSFPendingRetry(t, "claude")
			csfRegisterModel(t, "claude", auth.ID, "csf-any-save")
			m.RefreshSchedulerEntry(auth.ID)
			// A refused refresh leaves the code in the recorded errors.
			if _, errForce := m.ForceRefreshAuth(context.Background(), auth.ID); !IsCredentialSaveFailedError(errForce) {
				t.Fatalf("refresh while unsaved = %v", errForce)
			}
			store.broken = false
			save(t, m, cur)
			after, _ := m.GetByID(auth.ID)
			if after.CredentialSaveFailed || m.hasPersistRetry(auth.ID) || credentialSaveFailedForAuth(after, time.Now(), RefreshPolicy{}) {
				t.Fatalf("still stopped after a successful save: flag=%v pending=%v last=%v refresh=%v",
					after.CredentialSaveFailed, m.hasPersistRetry(auth.ID), after.LastError, after.RefreshError)
			}
			if got := csfReadFileMeta(t, path)["refresh_token"]; got != cur.Metadata["refresh_token"] {
				t.Fatalf("file holds %v", got)
			}
			if _, errExec := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: "csf-any-save"}, cliproxyexecutor.Options{}); errExec != nil {
				t.Fatalf("request after recovery: %v", errExec)
			}
		})
	}
}

// A login file replaced by delete and rewrite may be missing when the retry runs.
func TestDroppedRetryEndsCredentialSaveFailure(t *testing.T) {
	m, _, _, auth, _, _, path := setupCSFPendingRetry(t, "claude")
	if errRemove := os.Remove(path); errRemove != nil {
		t.Fatal(errRemove)
	}
	m.retryPersist(context.Background(), auth.ID)
	applyFileEventForRetry(t, m, writeIncomingFile(t, path, csfMetadata("claude", "relogin-refresh", false)), "watcher")
	if cur, _ := m.GetByID(auth.ID); cur.CredentialSaveFailed || cur.Metadata["refresh_token"] != "relogin-refresh" {
		t.Fatalf("new login still refused: flag=%v", cur.CredentialSaveFailed)
	}
}

// A save skipped because a newer version went first stored nothing.
func TestSkippedStaleSaveKeepsRetry(t *testing.T) {
	m, store, _, auth, cur, _, _ := setupCSFPendingRetry(t, "claude")
	store.broken = false
	stale := cur.Clone()
	stale.Generation = 0
	m.mu.Lock()
	errPersist := m.persistLocked(context.Background(), stale)
	m.mu.Unlock()
	after, _ := m.GetByID(auth.ID)
	if errPersist != nil || !m.hasPersistRetry(auth.ID) || !after.CredentialSaveFailed {
		t.Fatalf("err=%v pending=%v flag=%v", errPersist, m.hasPersistRetry(auth.ID), after.CredentialSaveFailed)
	}
}

// mirrorStore writes the local copy, then fails the upload, as remote stores do.
type mirrorStore struct {
	*csfStore
	uploadBroken bool
	remote       any
}

func (s *mirrorStore) Save(ctx context.Context, auth *Auth) (string, error) {
	path, errSave := s.csfStore.Save(ctx, auth)
	if errSave != nil {
		return path, errSave
	}
	if s.uploadBroken {
		return "", errors.New("upload failed")
	}
	s.remote = auth.Metadata["refresh_token"]
	return path, nil
}

func (s *mirrorStore) SaveWithExtra(ctx context.Context, auth *Auth, _ string) (string, error) {
	return s.Save(ctx, auth)
}

// The local copy written by our own failed save is not somebody else's login.
func TestFailedUploadKeepsRetryingOwnLocalCopy(t *testing.T) {
	for _, event := range []string{"none", "watcher", "load"} {
		t.Run(event, func(t *testing.T) {
			setPersistRetryDelays(t, time.Hour, time.Hour)
			dir := t.TempDir()
			store := &mirrorStore{csfStore: newCSFStore(dir), uploadBroken: true}
			auth := csfAuthFile(t, dir, "claude", "claude.json", "mirror-old", false)
			m := NewManager(store, &RoundRobinSelector{}, nil)
			m.RegisterExecutor(&csfExecutor{id: "claude"})
			if _, errReg := m.Register(WithSkipPersist(context.Background()), auth.Clone()); errReg != nil {
				t.Fatal(errReg)
			}
			if _, errForce := m.ForceRefreshAuth(context.Background(), auth.ID); errForce != nil {
				t.Fatal(errForce)
			}
			cur, _ := m.GetByID(auth.ID)
			path := auth.Attributes[AttributePath]
			if event != "none" {
				incoming := writeIncomingFile(t, path, csfReadFileMeta(t, path))
				store.SetItem(incoming)
				applyFileEventForRetry(t, m, incoming, event)
			}
			m.retryPersist(context.Background(), auth.ID)
			if after, _ := m.GetByID(auth.ID); !after.CredentialSaveFailed || !m.hasPersistRetry(auth.ID) {
				t.Fatalf("gave up while the upload fails: flag=%v pending=%v", after.CredentialSaveFailed, m.hasPersistRetry(auth.ID))
			}
			store.uploadBroken = false
			m.retryPersist(context.Background(), auth.ID)
			if after, _ := m.GetByID(auth.ID); after.CredentialSaveFailed || store.remote != cur.Metadata["refresh_token"] {
				t.Fatalf("flag=%v remote=%v", after.CredentialSaveFailed, store.remote)
			}
		})
	}
}

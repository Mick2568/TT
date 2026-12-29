package auth

import (
	"context"
	"errors"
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

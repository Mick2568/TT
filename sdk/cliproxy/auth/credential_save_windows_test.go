//go:build windows

package auth

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"golang.org/x/sys/windows"
)

func csfWinLockNoWriteDelete(t *testing.T, path string) func() {
	t.Helper()
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("utf16 path %s: %v", path, err)
	}
	handle, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("lock %s: %v", path, err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			if errClose := windows.CloseHandle(handle); errClose != nil {
				t.Errorf("unlock %s: %v", path, errClose)
			}
		})
	}
	t.Cleanup(release)
	return release
}

func csfWinWaitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met before timeout")
		}
		runtime.Gosched()
	}
}

func TestWindowsLockedLoginFileStopsNewOrdersAndRetriesAfterUnlock(t *testing.T) {
	setPersistRetryDelays(t, 10*time.Millisecond, 40*time.Millisecond)
	dir := t.TempDir()
	store := newCSFStore(dir)
	const oldToken = "win-old-refresh"
	const newToken = "win-new-refresh"
	authPath := filepath.Join(dir, "claude.json")
	auth := csfAuthFile(t, dir, "claude", "claude.json", oldToken, false)
	store.SetItem(auth)
	exec := &csfExecutor{id: "claude", refresh: func(a *Auth) (*Auth, error) {
		if err := RecordCredentialRefreshStartedFor("claude", a, oldToken); err != nil {
			return nil, err
		}
		updated := a.Clone()
		updated.Metadata["access_token"] = "win-new-access"
		updated.Metadata["refresh_token"] = newToken
		updated.Metadata["expired"] = time.Now().Add(time.Hour).Format(time.RFC3339)
		if err := RecordCredentialRefreshRotatedFor("claude", a, oldToken, newToken); err != nil {
			return nil, err
		}
		return updated, nil
	}}
	m := NewManager(store, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	if _, errReg := m.Register(WithSkipPersist(context.Background()), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	model := "csf-win-locked-model"
	csfRegisterModel(t, "claude", auth.ID, model)

	release := csfWinLockNoWriteDelete(t, authPath)
	if _, errRefresh := m.ForceRefreshAuth(context.Background(), auth.ID); errRefresh != nil {
		t.Fatalf("ForceRefreshAuth = %v", errRefresh)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || !cur.CredentialSaveFailed {
		t.Fatalf("locked save did not flag credential: %+v", cur)
	}
	if _, errExec := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{}); errExec == nil || !IsCredentialSaveFailedError(errExec) {
		t.Fatalf("Execute while locked = %v, want credential_save_failed", errExec)
	}
	if got := csfReadFileMeta(t, authPath)["refresh_token"]; got != oldToken {
		t.Fatalf("locked file changed: %v", got)
	}
	if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyClaude, oldToken); res.Status != refreshstate.StatusRotated {
		t.Fatalf("registration during locked save = %+v, want rotated", res)
	}
	if !m.hasPersistRetry(auth.ID) {
		t.Fatal("pending credential save registration missing while locked")
	}

	release()
	csfWinWaitFor(t, func() bool {
		latest, ok := m.GetByID(auth.ID)
		return ok && latest != nil && !latest.CredentialSaveFailed && !m.hasPersistRetry(auth.ID)
	})
	csfWinWaitFor(t, func() bool {
		return csfReadFileMeta(t, authPath)["refresh_token"] == newToken
	})
	if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyClaude, oldToken); res.Status != refreshstate.StatusRotated {
		t.Fatalf("registration after background save = %+v, want rotated", res)
	}
	if _, errExec := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{}); errExec != nil {
		t.Fatalf("Execute after unlock retry = %v", errExec)
	}
	if exec.RefreshCalls() != 1 {
		t.Fatalf("refresh calls = %d, want 1", exec.RefreshCalls())
	}
}

func TestWindowsLoginFileFolderBlockedRecoversAfterRemoval(t *testing.T) {
	setPersistRetryDelays(t, 10*time.Millisecond, 40*time.Millisecond)
	dir := t.TempDir()
	store := newCSFStore(dir)
	blockedParent := filepath.Join(dir, "blocked")
	if errWrite := os.WriteFile(blockedParent, []byte("not a directory"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	authPath := filepath.Join(blockedParent, "claude.json")
	auth := &Auth{
		ID:         "claude.json",
		FileName:   "claude.json",
		Provider:   "claude",
		Status:     StatusActive,
		Attributes: map[string]string{AttributePath: authPath, AttributeSource: authPath},
		Metadata:   csfMetadata("claude", "win-folder-old", false),
	}
	store.SetItem(auth)
	exec := &csfExecutor{id: "claude"}
	m := NewManager(store, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	if _, errReg := m.Register(WithSkipPersist(context.Background()), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	if _, errRefresh := m.ForceRefreshAuth(context.Background(), auth.ID); errRefresh != nil {
		t.Fatalf("ForceRefreshAuth = %v", errRefresh)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || !cur.CredentialSaveFailed || !m.hasPersistRetry(auth.ID) {
		t.Fatalf("blocked folder save did not flag credential: %+v", cur)
	}
	if errRemove := os.Remove(blockedParent); errRemove != nil {
		t.Fatal(errRemove)
	}
	csfWinWaitFor(t, func() bool {
		latest, ok := m.GetByID(auth.ID)
		return ok && latest != nil && !latest.CredentialSaveFailed && !m.hasPersistRetry(auth.ID)
	})
	if got := csfReadFileMeta(t, authPath)["refresh_token"]; got != "new-refresh-token" {
		t.Fatalf("recovered save in created folder = %v, want new-refresh-token", got)
	}
}

func TestWindowsReadOnlyLoginFileRecoversAfterRestore(t *testing.T) {
	setPersistRetryDelays(t, 10*time.Millisecond, 40*time.Millisecond)
	dir := t.TempDir()
	store := newCSFStore(dir)
	authPath := filepath.Join(dir, "claude.json")
	auth := csfAuthFile(t, dir, "claude", "claude.json", "win-ro-old", false)
	store.SetItem(auth)
	exec := &csfExecutor{id: "claude"}
	m := NewManager(store, &RoundRobinSelector{}, nil)
	m.RegisterExecutor(exec)
	if _, errReg := m.Register(WithSkipPersist(context.Background()), auth.Clone()); errReg != nil {
		t.Fatal(errReg)
	}
	if errChmod := os.Chmod(authPath, 0o444); errChmod != nil {
		t.Fatalf("chmod read-only: %v", errChmod)
	}
	t.Cleanup(func() { _ = os.Chmod(authPath, 0o600) })
	if _, errRefresh := m.ForceRefreshAuth(context.Background(), auth.ID); errRefresh != nil {
		t.Fatalf("ForceRefreshAuth = %v", errRefresh)
	}
	cur, _ := m.GetByID(auth.ID)
	if cur == nil || !cur.CredentialSaveFailed {
		t.Fatalf("read-only save did not flag credential: %+v", cur)
	}
	if errChmod := os.Chmod(authPath, 0o600); errChmod != nil {
		t.Fatalf("chmod writable: %v", errChmod)
	}
	csfWinWaitFor(t, func() bool {
		latest, ok := m.GetByID(auth.ID)
		return ok && latest != nil && !latest.CredentialSaveFailed && !m.hasPersistRetry(auth.ID)
	})
	csfWinWaitFor(t, func() bool {
		return csfReadFileMeta(t, authPath)["refresh_token"] == "new-refresh-token"
	})
}

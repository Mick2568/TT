//go:build windows

package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"golang.org/x/sys/windows"
)

func winAuthLockNoWriteDelete(t *testing.T, path string) func() {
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

func TestWindowsTokenStoreSwapFailsCleanlyWhenTargetLocked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "claude.json")
	if errWrite := os.WriteFile(path, []byte(`{"type":"claude","refresh_token":"old"}`), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	store := NewFileTokenStore()
	store.SetBaseDir(dir)
	auth := &coreauth.Auth{
		ID:         "claude.json",
		FileName:   "claude.json",
		Provider:   "claude",
		Attributes: map[string]string{"path": path, "source": path},
		Metadata:   map[string]any{"type": "claude", "access_token": "new", "refresh_token": "new"},
	}
	release := winAuthLockNoWriteDelete(t, path)
	if _, errSave := store.Save(context.Background(), auth); errSave == nil {
		t.Fatal("Save over locked target returned nil error")
	}
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatal(errRead)
	}
	if string(raw) != `{"type":"claude","refresh_token":"old"}` {
		t.Fatalf("old file changed on failed swap: %s", raw)
	}
	entries, errDir := os.ReadDir(dir)
	if errDir != nil {
		t.Fatal(errDir)
	}
	if len(entries) != 1 || entries[0].Name() != "claude.json" {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("failed swap left temp/half files: %v", names)
	}
	release()
	if _, errSave := store.Save(context.Background(), auth); errSave != nil {
		t.Fatalf("Save after unlock: %v", errSave)
	}
	rawAfter, errReadAfter := os.ReadFile(path)
	if errReadAfter != nil {
		t.Fatal(errReadAfter)
	}
	if !strings.Contains(string(rawAfter), `"refresh_token":"new"`) {
		t.Fatalf("saved file = %s, want new credential", rawAfter)
	}
	entriesAfter, errDirAfter := os.ReadDir(dir)
	if errDirAfter != nil {
		t.Fatal(errDirAfter)
	}
	if len(entriesAfter) != 1 || entriesAfter[0].Name() != "claude.json" {
		t.Fatalf("successful swap left temp files: %v", entriesAfter)
	}
}

func TestWindowsRefreshClaudeRegistrationDirBlockedBlocksSendAndRecovers(t *testing.T) {
	dir := t.TempDir()
	const token = "win-dir-blocked-token"
	auth := rejTestAuth(t, dir, "claude", token, true)
	obstacle := filepath.Join(dir, refreshstate.StateDirName)
	if errWrite := os.WriteFile(obstacle, []byte("not a directory"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	exchangeCalls := 0
	exchange := func(context.Context, *coreauth.Auth, string) (*claudeauth.ClaudeTokenData, error) {
		exchangeCalls++
		return &claudeauth.ClaudeTokenData{
			AccessToken:  "win-new-access",
			RefreshToken: "win-new-refresh",
			Expire:       time.Now().Add(time.Hour).Format(time.RFC3339),
		}, nil
	}
	if _, errRefresh := RefreshClaude(context.Background(), rejTestConfig(), auth, nil, exchange); errRefresh == nil {
		t.Fatal("RefreshClaude with blocked registration dir returned nil error")
	}
	if exchangeCalls != 0 {
		t.Fatalf("exchange calls with blocked registration dir = %d, want 0", exchangeCalls)
	}
	if errRemove := os.Remove(obstacle); errRemove != nil {
		t.Fatal(errRemove)
	}
	updated, errRecover := RefreshClaude(context.Background(), rejTestConfig(), auth, nil, exchange)
	if errRecover != nil || updated == nil {
		t.Fatalf("RefreshClaude after removing obstacle = (%v, %v)", updated, errRecover)
	}
	if exchangeCalls != 1 {
		t.Fatalf("exchange calls after recovery = %d, want 1", exchangeCalls)
	}
	raw, errRead := os.ReadFile(filepath.Join(dir, refreshstate.StateDirName, refreshstate.Fingerprint(refreshstate.FamilyClaude, token)))
	if errRead != nil {
		t.Fatal(errRead)
	}
	if ojson.GetBytes(raw, "state").String() != refreshstate.StateRotated {
		t.Fatalf("registration after success = %s, want rotated", raw)
	}
}

func TestWindowsLockedRefreshStateRecordBlocksPreSend(t *testing.T) {
	dir := t.TempDir()
	const token = "win-locked-registration-token"
	auth := rejTestAuth(t, dir, "antigravity", token, true)
	store := refreshstate.ForDir(dir)
	if errRefreshing := store.RecordRefreshing(refreshstate.FamilyGemini, token, time.Now()); errRefreshing != nil {
		t.Fatal(errRefreshing)
	}
	recordPath := filepath.Join(dir, refreshstate.StateDirName, refreshstate.Fingerprint(refreshstate.FamilyGemini, token))
	release := winAuthLockNoWriteDelete(t, recordPath)
	guard, errBegin := beginCredentialRefresh("antigravity", auth, token)
	if errBegin == nil || guard != nil {
		t.Fatalf("beginCredentialRefresh with locked registration = (%v, %v), want error", guard, errBegin)
	}
	if !coreauth.IsCredentialSaveFailedError(errBegin) {
		t.Fatalf("beginCredentialRefresh error = %v, want credential_save_failed", errBegin)
	}
	raw, errRead := os.ReadFile(recordPath)
	if errRead != nil {
		t.Fatal(errRead)
	}
	if ojson.GetBytes(raw, "state").String() != refreshstate.StateRefreshing {
		t.Fatalf("locked record changed: %s", raw)
	}
	release()
	guard, errRetry := beginCredentialRefresh("antigravity", auth, token)
	if errRetry != nil || guard == nil {
		t.Fatalf("beginCredentialRefresh after unlock = (%v, %v)", guard, errRetry)
	}
	guard.fail(errors.New("test cleanup"))
}

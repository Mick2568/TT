//go:build windows

package refreshstate

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func winLockNoWriteDelete(t *testing.T, path string) func() {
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

func winLockDenyRead(t *testing.T, path string) func() {
	t.Helper()
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("utf16 path %s: %v", path, err)
	}
	handle, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		0,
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

func winShortenRetryWait(t *testing.T) {
	t.Helper()
	restore := SetHooksForTest(Hooks{
		Wait: func(ctx context.Context, _ time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(10 * time.Millisecond):
				return true
			}
		},
	})
	t.Cleanup(restore)
}

func winWaitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met before timeout")
		}
		runtime.Gosched()
	}
}

func TestWindowsRecordWriteBlockedByLockedFileRetriesAfterUnlock(t *testing.T) {
	dir := t.TempDir()
	winShortenRetryWait(t)
	const token = "win-locked-write-token"
	recordPath := filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, token))
	firstAt := time.Unix(1700000000, 0)
	secondAt := time.Unix(1700000600, 0)

	seed := ForDir(dir)
	if err := seed.RecordRejected(FamilyClaude, token, "invalid_grant", firstAt); err != nil {
		t.Fatalf("seed RecordRejected: %v", err)
	}
	seed.Close()

	store := ForDir(dir)
	t.Cleanup(store.Close)
	release := winLockNoWriteDelete(t, recordPath)

	if err := store.RecordRejected(FamilyClaude, token, "refresh_token_revoked", secondAt); err == nil {
		t.Fatal("RecordRejected over locked record returned nil error")
	}
	if !store.Pending(FamilyClaude, token) {
		t.Fatal("Pending = false after locked write failure")
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusRejected || res.Code != "refresh_token_revoked" {
		t.Fatalf("Check while pending = %+v, want rejected/refresh_token_revoked", res)
	}

	release()
	winWaitFor(t, func() bool { return !store.Pending(FamilyClaude, token) })
	if res := store.Check(FamilyClaude, token); res.Status != StatusRejected || res.Code != "refresh_token_revoked" {
		t.Fatalf("Check after retry = %+v, want rejected/refresh_token_revoked", res)
	}

	store.Close()
	reopened := ForDir(dir)
	t.Cleanup(reopened.Close)
	if res := reopened.Check(FamilyClaude, token); res.Status != StatusRejected || res.Code != "refresh_token_revoked" {
		t.Fatalf("Check from reopened store = %+v, want rejected/refresh_token_revoked", res)
	}
}

func TestWindowsClearBlockedByLockedRecordAndNoWriteBack(t *testing.T) {
	dir := t.TempDir()
	winShortenRetryWait(t)
	const token = "win-locked-clear-token"
	recordPath := filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, token))

	store := ForDir(dir)
	t.Cleanup(store.Close)
	if err := store.RecordRejected(FamilyClaude, token, "invalid_grant", time.Unix(1700000000, 0)); err != nil {
		t.Fatalf("seed RecordRejected: %v", err)
	}
	release := winLockNoWriteDelete(t, recordPath)

	if err := store.RecordRejected(FamilyClaude, token, "refresh_token_revoked", time.Unix(1700000600, 0)); err == nil {
		t.Fatal("RecordRejected over locked record returned nil error")
	}
	if !store.Pending(FamilyClaude, token) {
		t.Fatal("Pending = false after locked write failure")
	}

	if err := store.Clear(FamilyClaude, token); err == nil {
		t.Fatal("Clear of locked record returned nil error")
	}
	if store.Pending(FamilyClaude, token) {
		t.Fatal("Pending = true after Clear")
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check during pending clear = %+v, want absent", res)
	}
	if _, errStat := os.Stat(recordPath); errStat != nil {
		t.Fatalf("locked record missing before unlock: %v", errStat)
	}
	time.Sleep(30 * time.Millisecond)
	if _, errStat := os.Stat(recordPath); errStat != nil {
		t.Fatalf("record missing before unlock after retry window: %v", errStat)
	}

	release()
	winWaitFor(t, func() bool {
		_, errStat := os.Stat(recordPath)
		return os.IsNotExist(errStat)
	})
	time.Sleep(60 * time.Millisecond)
	if _, errStat := os.Stat(recordPath); !os.IsNotExist(errStat) {
		t.Fatalf("record reappeared after clear: stat err = %v", errStat)
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check after clear = %+v, want absent", res)
	}

	store.Close()
	reopened := ForDir(dir)
	t.Cleanup(reopened.Close)
	if res := reopened.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check from reopened store = %+v, want absent", res)
	}
}

func TestWindowsStateDirBlockedByFileRetriesAfterRemoval(t *testing.T) {
	dir := t.TempDir()
	winShortenRetryWait(t)
	statePath := filepath.Join(dir, StateDirName)
	if err := os.WriteFile(statePath, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	const token = "win-blocked-dir-token"
	store := ForDir(dir)
	t.Cleanup(store.Close)

	if err := store.RecordRejected(FamilyGemini, token, "invalid_grant", time.Unix(1700000000, 0)); err == nil {
		t.Fatal("RecordRejected with file at .refresh-state returned nil error")
	}
	if !store.Pending(FamilyGemini, token) {
		t.Fatal("Pending = false while .refresh-state is blocked")
	}
	if res := store.Check(FamilyGemini, token); res.Status != StatusRejected || res.Code != "invalid_grant" {
		t.Fatalf("Check while blocked = %+v, want rejected/invalid_grant", res)
	}

	if err := os.Remove(statePath); err != nil {
		t.Fatalf("remove obstacle: %v", err)
	}
	winWaitFor(t, func() bool { return !store.Pending(FamilyGemini, token) })
	recordPath := filepath.Join(dir, StateDirName, Fingerprint(FamilyGemini, token))
	if _, errStat := os.Stat(recordPath); errStat != nil {
		t.Fatalf("record not written after obstacle removed: %v", errStat)
	}

	store.Close()
	reopened := ForDir(dir)
	t.Cleanup(reopened.Close)
	if res := reopened.Check(FamilyGemini, token); res.Status != StatusRejected || res.Code != "invalid_grant" {
		t.Fatalf("Check from reopened store = %+v, want rejected/invalid_grant", res)
	}
}

func TestWindowsLockedRecordReadReportsUnreadableThenRecovers(t *testing.T) {
	dir := t.TempDir()
	const token = "win-locked-read-token"
	store := ForDir(dir)
	t.Cleanup(store.Close)
	if err := store.RecordRejected(FamilyClaude, token, "invalid_grant", time.Unix(1700000000, 0)); err != nil {
		t.Fatalf("seed RecordRejected: %v", err)
	}
	recordPath := filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, token))
	release := winLockDenyRead(t, recordPath)

	if res := store.Check(FamilyClaude, token); res.Status != StatusUnreadable {
		t.Fatalf("Check on locked record = %+v, want unreadable", res)
	}

	release()
	if res := store.Check(FamilyClaude, token); res.Status != StatusRejected || res.Code != "invalid_grant" {
		t.Fatalf("Check after unlock = %+v, want rejected/invalid_grant", res)
	}
}

func TestWindowsOverwriteRecordLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	const token = "win-overwrite-token"
	store := ForDir(dir)
	t.Cleanup(store.Close)
	if err := store.RecordRejected(FamilyClaude, token, "invalid_grant", time.Unix(1700000000, 0)); err != nil {
		t.Fatalf("first RecordRejected: %v", err)
	}
	if err := store.RecordRejected(FamilyClaude, token, "token_revoked", time.Unix(1700000600, 0)); err != nil {
		t.Fatalf("overwrite RecordRejected: %v", err)
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusRejected || res.Code != "token_revoked" {
		t.Fatalf("Check after overwrite = %+v, want rejected/token_revoked", res)
	}

	stateDir := filepath.Join(dir, StateDirName)
	entries, errRead := os.ReadDir(stateDir)
	if errRead != nil {
		t.Fatalf("read state dir: %v", errRead)
	}
	wantName := Fingerprint(FamilyClaude, token)
	if len(entries) != 1 || entries[0].Name() != wantName {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("state dir entries = %v, want [%s]", names, wantName)
	}
	raw, errReadRecord := os.ReadFile(filepath.Join(stateDir, wantName))
	if errReadRecord != nil {
		t.Fatalf("read overwritten record: %v", errReadRecord)
	}
	if code, ok := parseRecord(raw); !ok || code != "token_revoked" {
		t.Fatalf("overwritten record = %q, parse = (%q, %v), want token_revoked", raw, code, ok)
	}
	if strings.Contains(string(raw), "atomic-write") {
		t.Fatalf("overwritten record contains temp residue: %s", raw)
	}
}

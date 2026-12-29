package refreshstate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
)

func TestRecordContentFingerprintAndAbsentDoesNotCreateDir(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)

	res := store.Check(FamilyClaude, "token-1")
	if res.Status != StatusAbsent {
		t.Fatalf("absent check status = %v, want absent", res.Status)
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
		t.Fatalf("absent check created .refresh-state, stat err = %v", errStat)
	}

	const token = "secret-refresh-token"
	if err := store.RecordRejected(FamilyClaude, token, "invalid_grant", time.Unix(1700000000, 0)); err != nil {
		t.Fatalf("RecordRejected error: %v", err)
	}
	res = store.Check(FamilyClaude, token)
	if res.Status != StatusRejected || res.Code != "invalid_grant" {
		t.Fatalf("rejected check = %+v, want rejected/invalid_grant", res)
	}
	path := filepath.Join(dir, ".refresh-state", Fingerprint(FamilyClaude, token))
	if got := filepath.Base(path); len(got) != 64 || strings.Contains(got, ".") {
		t.Fatalf("fingerprint file name = %q, want 64 hex chars without extension", got)
	}
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatalf("read record: %v", errRead)
	}
	text := string(raw)
	if strings.Contains(text, token) || strings.Contains(text, "secret") {
		t.Fatalf("record contains secret: %s", raw)
	}
	for _, want := range []string{`"state":"rejected"`, `"code":"invalid_grant"`, `"at":"2023-11-14T22:13:20Z"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("record %s missing %s", text, want)
		}
	}
	if strings.Contains(text, "email") || strings.Contains(text, "access_token") || strings.Contains(text, "refresh_token") {
		t.Fatalf("record contains forbidden field: %s", text)
	}

	if err := store.Clear(FamilyClaude, token); err != nil {
		t.Fatalf("Clear error: %v", err)
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("after Clear check = %+v, want absent", res)
	}
}

func TestCorruptRecordIsRejectedAndReadErrorIsUnreadable(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const token = "corrupt-token"
	path := filepath.Join(dir, ".refresh-state", Fingerprint(FamilyGemini, token))
	if errMkdir := os.MkdirAll(filepath.Dir(path), 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	if errWrite := os.WriteFile(path, []byte("{broken"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if res := store.Check(FamilyGemini, token); res.Status != StatusRejected {
		t.Fatalf("corrupt record check = %+v, want rejected", res)
	}

	otherToken := "read-error-token"
	restore := SetHooksForTest(Hooks{Read: func(string) ([]byte, error) {
		return nil, errors.New("simulated read failure")
	}})
	defer restore()
	if res := store.Check(FamilyGemini, otherToken); res.Status != StatusUnreadable {
		t.Fatalf("read failure check = %+v, want unreadable", res)
	}
	if res := store.Check(FamilyGemini, otherToken); res.Status == StatusRejected {
		t.Fatal("read failure must not be reported as rejected")
	}
}

func TestFailedWriteRetriesWithBackoffUntilSuccessAndPending(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)

	var remainingFailures atomic.Int32
	remainingFailures.Store(8)
	var wroteOnce sync.Once
	wrote := make(chan struct{})
	delays := make(chan time.Duration, 16)
	step := make(chan struct{})
	storeHooksRestored := SetHooksForTest(Hooks{
		Write: func(path string, data []byte, perm os.FileMode) error {
			if remainingFailures.Add(-1) >= 0 {
				return errors.New("simulated write failure")
			}
			wroteOnce.Do(func() { close(wrote) })
			return misc.WriteFileAtomic(path, data, perm)
		},
		Wait: func(ctx context.Context, delay time.Duration) bool {
			delays <- delay
			select {
			case <-ctx.Done():
				return false
			case <-step:
				return true
			}
		},
	})
	defer storeHooksRestored()

	const token = "retry-token"
	if err := store.RecordRejected(FamilyClaude, token, "invalid_grant", time.Now()); err == nil {
		t.Fatal("RecordRejected with failing write returned nil error")
	}
	if !store.Pending(FamilyClaude, token) {
		t.Fatal("Pending = false after failed write")
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusRejected {
		t.Fatalf("in-memory pending check = %+v, want rejected", res)
	}

	var gotDelays []time.Duration
	for len(gotDelays) < 7 {
		select {
		case d := <-delays:
			gotDelays = append(gotDelays, d)
			step <- struct{}{}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for retry, delays = %v", gotDelays)
		}
	}
	wantDelays := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	for i, want := range wantDelays {
		if gotDelays[i] != want {
			t.Fatalf("retry delay[%d] = %v, want %v (all=%v)", i, gotDelays[i], want, gotDelays)
		}
	}
	if !store.Pending(FamilyClaude, token) {
		t.Fatal("Pending = false while writes still fail")
	}

	select {
	case d := <-delays:
		if d != 30*time.Second {
			t.Fatalf("final retry delay = %v, want 30s", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for final retry")
	}
	// Wake the retry goroutine that is currently waiting.
	step <- struct{}{}
	select {
	case <-wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for successful retry write")
	}
	waitFor(t, func() bool { return !store.Pending(FamilyClaude, token) })
	if res := store.Check(FamilyClaude, token); res.Status != StatusRejected {
		t.Fatalf("after persistence check = %+v, want rejected", res)
	}
}

func TestClearCancelsRetryAndCloseStopsBackground(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)

	entered := make(chan struct{}, 1)
	exited := make(chan struct{}, 1)
	var writeCalls atomic.Int32
	restore := SetHooksForTest(Hooks{
		Write: func(string, []byte, os.FileMode) error {
			writeCalls.Add(1)
			return errors.New("simulated write failure")
		},
		Wait: func(ctx context.Context, _ time.Duration) bool {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-ctx.Done()
			exited <- struct{}{}
			return false
		},
	})
	defer restore()

	const token = "cancel-token"
	if err := store.RecordRejected(FamilyGemini, token, "invalid_grant", time.Now()); err == nil {
		t.Fatal("expected write error")
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("retry did not start")
	}
	if err := store.Clear(FamilyGemini, token); err != nil {
		t.Fatalf("Clear error: %v", err)
	}
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("retry did not stop after Clear")
	}
	if store.Pending(FamilyGemini, token) {
		t.Fatal("Pending = true after Clear")
	}
	if writeCalls.Load() != 1 {
		t.Fatalf("write attempts = %d, want 1 (no retry after Clear)", writeCalls.Load())
	}

	const closeToken = "close-token"
	if err := store.RecordRejected(FamilyGemini, closeToken, "invalid_grant", time.Now()); err == nil {
		t.Fatal("expected write error")
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("second retry did not start")
	}
	closed := make(chan struct{})
	go func() {
		store.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not stop retry")
	}
}

func TestMemoryOnlyStore(t *testing.T) {
	store := ForMemory("auth-memory-1")
	t.Cleanup(store.Close)
	const token = "memory-token"
	if res := store.Check(FamilyGemini, token); res.Status != StatusAbsent {
		t.Fatalf("memory absent = %+v", res)
	}
	if err := store.RecordRejected(FamilyGemini, token, "invalid_rapt", time.Now()); err != nil {
		t.Fatalf("memory RecordRejected: %v", err)
	}
	if res := store.Check(FamilyGemini, token); res.Status != StatusRejected || res.Code != "invalid_rapt" {
		t.Fatalf("memory check = %+v", res)
	}
	if store.Pending(FamilyGemini, token) {
		t.Fatal("memory-only store reported pending persistence")
	}
	if err := store.Clear(FamilyGemini, token); err != nil {
		t.Fatalf("memory Clear: %v", err)
	}
	if res := store.Check(FamilyGemini, token); res.Status != StatusAbsent {
		t.Fatalf("memory after clear = %+v", res)
	}
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met before timeout")
		}
		runtime.Gosched()
	}
}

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
	waitTestSignal(t, wrote, "successful retry write")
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

func TestClearDuringRetryWriteDoesNotResurrect(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const token = "clear-retry-token"
	path := filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, token))

	writeEntered := make(chan struct{})
	releaseWrite := make(chan struct{})
	writeDone := make(chan struct{})
	waitStep := make(chan struct{}, 1)
	var writes atomic.Int32
	restore := SetHooksForTest(Hooks{
		Write: func(p string, data []byte, perm os.FileMode) error {
			if writes.Add(1) == 1 {
				return errors.New("first write fails")
			}
			close(writeEntered)
			<-releaseWrite
			errWrite := misc.WriteFileAtomic(p, data, perm)
			close(writeDone)
			return errWrite
		},
		Wait: func(ctx context.Context, _ time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-waitStep:
				return true
			}
		},
	})
	defer restore()

	if err := store.RecordRejected(FamilyClaude, token, "invalid_grant", time.Now()); err == nil {
		t.Fatal("expected first write error")
	}
	waitStep <- struct{}{}
	waitTestSignal(t, writeEntered, "retry write start")

	clearStarted := make(chan struct{})
	clearDone := make(chan error, 1)
	go func() {
		close(clearStarted)
		clearDone <- store.Clear(FamilyClaude, token)
	}()
	<-clearStarted
	var returnedEarly bool
	select {
	case errClear := <-clearDone:
		returnedEarly = true
		if errClear != nil {
			t.Fatalf("Clear error: %v", errClear)
		}
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseWrite)
	waitTestSignal(t, writeDone, "retry write finish")
	if !returnedEarly {
		waitTestClear(t, clearDone)
	}
	if _, errStat := os.Stat(path); !os.IsNotExist(errStat) {
		t.Fatalf("record reappeared after Clear: stat err = %v", errStat)
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check after Clear = %+v, want absent", res)
	}
}

func TestClearDuringFirstWriteDoesNotResurrect(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const token = "clear-first-write-token"
	path := filepath.Join(dir, StateDirName, Fingerprint(FamilyGemini, token))

	writeEntered := make(chan struct{})
	releaseWrite := make(chan struct{})
	writeDone := make(chan struct{})
	restore := SetHooksForTest(Hooks{
		Write: func(p string, data []byte, perm os.FileMode) error {
			close(writeEntered)
			<-releaseWrite
			errWrite := misc.WriteFileAtomic(p, data, perm)
			close(writeDone)
			return errWrite
		},
	})
	defer restore()

	recordDone := make(chan error, 1)
	go func() { recordDone <- store.RecordRejected(FamilyGemini, token, "invalid_grant", time.Now()) }()
	select {
	case <-writeEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("first write did not start")
	}

	clearStarted := make(chan struct{})
	clearDone := make(chan error, 1)
	go func() {
		close(clearStarted)
		clearDone <- store.Clear(FamilyGemini, token)
	}()
	<-clearStarted
	var returnedEarly bool
	select {
	case errClear := <-clearDone:
		returnedEarly = true
		if errClear != nil {
			t.Fatalf("Clear error: %v", errClear)
		}
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseWrite)
	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("first write did not finish")
	}
	if errRecord := <-recordDone; errRecord != nil {
		t.Fatalf("RecordRejected error: %v", errRecord)
	}
	if !returnedEarly {
		select {
		case errClear := <-clearDone:
			if errClear != nil {
				t.Fatalf("Clear error: %v", errClear)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Clear did not finish after write")
		}
	}
	if _, errStat := os.Stat(path); !os.IsNotExist(errStat) {
		t.Fatalf("record written after Clear: stat err = %v", errStat)
	}
	if res := store.Check(FamilyGemini, token); res.Status != StatusAbsent {
		t.Fatalf("Check after Clear = %+v, want absent", res)
	}
}

func TestClearRemoveFailureHidesRecordAndRetries(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const token = "clear-remove-fails"
	path := filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, token))
	if err := store.RecordRejected(FamilyClaude, token, "invalid_grant", time.Now()); err != nil {
		t.Fatalf("RecordRejected: %v", err)
	}

	var removeAttempts atomic.Int32
	delays := make(chan time.Duration, 4)
	step := make(chan struct{})
	restore := SetHooksForTest(Hooks{
		Remove: func(p string) error {
			if removeAttempts.Add(1) == 1 {
				return errors.New("file locked")
			}
			return os.Remove(p)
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
	defer restore()

	if errClear := store.Clear(FamilyClaude, token); errClear == nil {
		t.Fatal("Clear with failing remove returned nil error")
	}
	if store.Pending(FamilyClaude, token) {
		t.Fatal("Pending = true after Clear; delete retry must not report unsaved write")
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check during pending delete = %+v, want absent", res)
	}
	select {
	case delay := <-delays:
		if delay != time.Second {
			t.Fatalf("first delete retry delay = %v, want 1s", delay)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("delete retry did not start")
	}
	step <- struct{}{}
	waitFor(t, func() bool { return removeAttempts.Load() >= 2 })
	waitFor(t, func() bool {
		_, errStat := os.Stat(path)
		return os.IsNotExist(errStat)
	})
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check after delete retry = %+v, want absent", res)
	}
	if store.Pending(FamilyClaude, token) {
		t.Fatal("Pending = true after successful delete retry")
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

func waitTestSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func waitTestClear(t *testing.T, ch <-chan error) {
	t.Helper()
	select {
	case errClear := <-ch:
		if errClear != nil {
			t.Fatalf("Clear error: %v", errClear)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Clear did not finish")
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

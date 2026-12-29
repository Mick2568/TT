package refreshstate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
)

func readRecordState(t *testing.T, dir, family, token string) string {
	t.Helper()
	raw, errRead := os.ReadFile(filepath.Join(dir, StateDirName, Fingerprint(family, token)))
	if errRead != nil {
		t.Fatalf("read record: %v", errRead)
	}
	return ojson.GetBytes(raw, "state").String()
}

func TestRefreshingRotatedStatesAndMonotonicTransitions(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const oldToken = "old-refresh-token"
	nextFP := Fingerprint(FamilyClaude, "new-refresh-token")

	if err := store.RecordRefreshing(FamilyClaude, oldToken, time.Unix(1700000000, 0)); err != nil {
		t.Fatalf("RecordRefreshing: %v", err)
	}
	if res := store.Check(FamilyClaude, oldToken); res.Status != StatusRefreshing {
		t.Fatalf("Check after refreshing = %+v, want refreshing", res)
	}
	if got := readRecordState(t, dir, FamilyClaude, oldToken); got != StateRefreshing {
		t.Fatalf("disk state = %q, want %q", got, StateRefreshing)
	}

	if err := store.RecordRotated(FamilyClaude, oldToken, nextFP, time.Unix(1700000060, 0)); err != nil {
		t.Fatalf("RecordRotated: %v", err)
	}
	res := store.Check(FamilyClaude, oldToken)
	if res.Status != StatusRotated || res.Next != nextFP {
		t.Fatalf("Check after rotated = %+v, want rotated next=%s", res, nextFP)
	}
	raw, errRead := os.ReadFile(filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, oldToken)))
	if errRead != nil {
		t.Fatal(errRead)
	}
	if ojson.GetBytes(raw, "state").String() != StateRotated || ojson.GetBytes(raw, "next").String() != nextFP {
		t.Fatalf("disk rotated record = %s", raw)
	}
	for _, forbidden := range []string{oldToken, "new-refresh-token", "email"} {
		if string(raw) != "" && containsString(string(raw), forbidden) {
			t.Fatalf("rotated record leaked %q: %s", forbidden, raw)
		}
	}

	if err := store.RecordRefreshing(FamilyClaude, oldToken, time.Unix(1700000120, 0)); !errors.Is(err, ErrRefreshActive) {
		t.Fatalf("RecordRefreshing over rotated: %v, want ErrRefreshActive", err)
	}
	if err := store.ClearRefreshing(FamilyClaude, oldToken); err != nil {
		t.Fatalf("ClearRefreshing over rotated: %v", err)
	}
	if err := store.RecordRejected(FamilyClaude, oldToken, "invalid_grant", time.Unix(1700000180, 0)); err != nil {
		t.Fatalf("RecordRejected over rotated: %v", err)
	}
	if res := store.Check(FamilyClaude, oldToken); res.Status != StatusRotated || res.Next != nextFP {
		t.Fatalf("rotated was downgraded: %+v", res)
	}

	const refreshingToken = "clear-refreshing-token"
	if err := store.RecordRefreshing(FamilyClaude, refreshingToken, time.Now()); err != nil {
		t.Fatalf("RecordRefreshing 2: %v", err)
	}
	if err := store.ClearRefreshing(FamilyClaude, refreshingToken); err != nil {
		t.Fatalf("ClearRefreshing: %v", err)
	}
	if res := store.Check(FamilyClaude, refreshingToken); res.Status != StatusAbsent {
		t.Fatalf("Check after ClearRefreshing = %+v, want absent", res)
	}
}

func containsString(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func TestClearRefreshingFailureHidesUntilRetryAndKeepsEmptyDirCleanup(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const token = "clear-refreshing-fails"
	recordPath := filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, token))
	if err := store.RecordRefreshing(FamilyClaude, token, time.Now()); err != nil {
		t.Fatalf("RecordRefreshing: %v", err)
	}
	var failed bool
	restore := SetHooksForTest(Hooks{
		Remove: func(p string) error {
			if !failed {
				failed = true
				return errors.New("file locked")
			}
			return os.Remove(p)
		},
		Wait: func(ctx context.Context, _ time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(5 * time.Millisecond):
				return true
			}
		},
	})
	defer restore()

	if err := store.ClearRefreshing(FamilyClaude, token); err == nil {
		t.Fatal("ClearRefreshing with locked remove returned nil error")
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check during clear retry = %+v, want absent (must not stay refreshing)", res)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, errStat := os.Stat(recordPath); os.IsNotExist(errStat) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, errStat := os.Stat(recordPath); !os.IsNotExist(errStat) {
		t.Fatalf("record was not removed by retry: %v", errStat)
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check after clear retry = %+v, want absent", res)
	}
}

func TestRotatedWriteFailureRetriesAndInMemoryStateWins(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const token = "rotated-retry-token"
	nextFP := Fingerprint(FamilyClaude, "rotated-retry-next")
	if err := store.RecordRefreshing(FamilyClaude, token, time.Now()); err != nil {
		t.Fatalf("RecordRefreshing: %v", err)
	}
	var writes int
	restore := SetHooksForTest(Hooks{
		Write: func(p string, data []byte, perm os.FileMode) error {
			writes++
			if writes == 1 {
				return errors.New("locked")
			}
			return misc.WriteFileAtomic(p, data, perm)
		},
		Wait: func(ctx context.Context, _ time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(5 * time.Millisecond):
				return true
			}
		},
	})
	defer restore()

	if err := store.RecordRotated(FamilyClaude, token, nextFP, time.Now()); err == nil {
		t.Fatal("RecordRotated with failing write returned nil error")
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusRotated || res.Next != nextFP {
		t.Fatalf("in-memory state during retry = %+v, want rotated", res)
	}
	if got := readRecordState(t, dir, FamilyClaude, token); got != StateRefreshing {
		t.Fatalf("disk state before retry write = %q, want refreshing", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if store.Check(FamilyClaude, token).Status == StatusRotated && readRecordState(t, dir, FamilyClaude, token) == StateRotated {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := readRecordState(t, dir, FamilyClaude, token); got != StateRotated {
		t.Fatalf("disk state after retry write = %q, want rotated", got)
	}
}

func TestClearRelatedRemovesRotatedChainOnly(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const old1 = "chain-old-1"
	const old2 = "chain-old-2"
	const current = "chain-current"
	fp2 := Fingerprint(FamilyClaude, old2)
	fpCurrent := Fingerprint(FamilyClaude, current)
	writeRotated := func(token, next string) {
		if err := store.RecordRefreshing(FamilyClaude, token, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := store.RecordRotated(FamilyClaude, token, next, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	writeRotated(old1, fp2)
	writeRotated(old2, fpCurrent)
	const otherToken = "other-account-token"
	if err := store.RecordRejected(FamilyClaude, otherToken, "invalid_grant", time.Now()); err != nil {
		t.Fatal(err)
	}
	otherPath := filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, otherToken))
	otherBefore, errRead := os.ReadFile(otherPath)
	if errRead != nil {
		t.Fatal(errRead)
	}
	if err := store.ClearRelated(FamilyClaude, current); err != nil {
		t.Fatalf("ClearRelated: %v", err)
	}
	for _, gone := range []string{old1, old2} {
		if _, errStat := os.Stat(filepath.Join(dir, StateDirName, Fingerprint(FamilyClaude, gone))); !os.IsNotExist(errStat) {
			t.Fatalf("chain record %q still exists: %v", gone, errStat)
		}
	}
	otherAfter, errReadOther := os.ReadFile(otherPath)
	if errReadOther != nil {
		t.Fatalf("other account record missing: %v", errReadOther)
	}
	if string(otherBefore) != string(otherAfter) {
		t.Fatalf("other account record changed: before=%s after=%s", otherBefore, otherAfter)
	}
	if res := store.Check(FamilyClaude, otherToken); res.Status != StatusRejected {
		t.Fatalf("other account check = %+v, want rejected", res)
	}
}

func TestFlushWritesPendingRotatedStateOnce(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const token = "flush-rotated-token"
	nextFP := Fingerprint(FamilyClaude, "flush-rotated-next")
	if err := store.RecordRefreshing(FamilyClaude, token, time.Now()); err != nil {
		t.Fatalf("RecordRefreshing: %v", err)
	}
	var failWrites = true
	restore := SetHooksForTest(Hooks{
		Write: func(p string, data []byte, perm os.FileMode) error {
			if failWrites {
				return errors.New("locked")
			}
			return misc.WriteFileAtomic(p, data, perm)
		},
		Wait: func(ctx context.Context, _ time.Duration) bool {
			<-ctx.Done()
			return false
		},
	})
	defer restore()
	if err := store.RecordRotated(FamilyClaude, token, nextFP, time.Now()); err == nil {
		t.Fatal("RecordRotated with failing write returned nil error")
	}
	failWrites = false
	store.Flush()
	if got := readRecordState(t, dir, FamilyClaude, token); got != StateRotated {
		t.Fatalf("flushed disk state = %q, want rotated", got)
	}
	if store.Pending(FamilyClaude, token) {
		t.Fatal("Pending = true after Flush wrote the record")
	}
}

func TestRefreshingWriteFailureDoesNotLeavePendingRefreshing(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	const token = "refreshing-write-fails"
	restore := SetHooksForTest(Hooks{
		Write: func(string, []byte, os.FileMode) error {
			return errors.New("locked")
		},
	})
	defer restore()
	if err := store.RecordRefreshing(FamilyClaude, token, time.Now()); err == nil {
		t.Fatal("RecordRefreshing with failing write returned nil error")
	}
	if res := store.Check(FamilyClaude, token); res.Status != StatusAbsent {
		t.Fatalf("Check after failed start = %+v, want absent", res)
	}
	if store.Pending(FamilyClaude, token) {
		t.Fatal("failed start left a pending registration")
	}
}

func TestClearRelatedDropsUnwrittenRotatedRecords(t *testing.T) {
	dir := t.TempDir()
	store := ForDir(dir)
	t.Cleanup(store.Close)
	restore := SetHooksForTest(Hooks{
		Write: func(string, []byte, os.FileMode) error { return errors.New("locked") },
		Wait:  func(ctx context.Context, _ time.Duration) bool { <-ctx.Done(); return false },
	})
	t.Cleanup(restore)
	if err := store.RecordRotated(FamilyClaude, "unwritten-old", Fingerprint(FamilyClaude, "unwritten-new"), time.Now()); err == nil {
		t.Fatal("write unexpectedly succeeded")
	}
	if err := store.ClearRelated(FamilyClaude, "unwritten-new"); err != nil {
		t.Fatal(err)
	}
	if store.Pending(FamilyClaude, "unwritten-old") {
		t.Fatal("deleted account still has a record waiting to be written")
	}
}

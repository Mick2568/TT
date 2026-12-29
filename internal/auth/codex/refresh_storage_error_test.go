package codex

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestRefreshStorageErrorOnlyMeansAnUnwritableFolder(t *testing.T) {
	storage := &RefreshPreSendError{Stage: "claim", Cause: &RefreshStorageError{Cause: os.ErrPermission}}
	connect := &RefreshPreSendError{Stage: "connect", Cause: io.EOF}
	unknown := &RefreshOutcomeUnknownError{Stage: "pending"}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, errCanceled := (&FileRefreshJournal{Dir: t.TempDir()}).RefreshClaim(canceled, refreshGrantKey("client", "token"))
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"claim":                       {storage, true},
		"both partitions":             {NewPartitionRefreshError(storage, storage), true},
		"claim and unsent":            {NewPartitionRefreshError(storage, connect), true},
		"claim and unknown outcome":   {NewPartitionRefreshError(storage, unknown), false},
		"claim and refused partition": {NewPartitionRefreshError(errors.New("token refresh rejected: invalid_grant"), storage), false},
		"canceled claim":              {errCanceled, false},
		"unreachable":                 {connect, false},
		"nothing written":             {&RefreshPreSendError{Stage: "write-zero", Cause: io.EOF}, false},
		"claim released":              {&RefreshPreSendError{Stage: "claim-released"}, false},
		"unknown outcome":             {unknown, false},
		"legacy unknown outcome":      {&RefreshOutcomeUnknownError{Stage: "legacy-claim", Cause: storage}, false},
		"unsent but claim kept":       {errors.Join(storage, unknown), false},
		"none":                        {nil, false},
	} {
		if got := IsRefreshStorageError(tc.err); got != tc.want {
			t.Errorf("%s: IsRefreshStorageError(%v) = %t, want %t", name, tc.err, got, tc.want)
		}
	}
}

// Both writes that precede a refresh report storage, and neither leaves a claim.
func TestUnwritableLockAndClaimReportStorage(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if errWrite := os.WriteFile(blocker, nil, 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	_, errClaim := (&FileRefreshJournal{Dir: blocker}).RefreshClaim(context.Background(), refreshGrantKey("client", "token"))
	if !IsRefreshStorageError(errClaim) || !IsRefreshPreSendError(errClaim) {
		t.Errorf("claim error = %v, want an unsent storage failure", errClaim)
	}
	login := filepath.Join(t.TempDir(), "login.json")
	if errMkdir := os.Mkdir(login+".lock", 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	errLock := WithFileLock(login, func() error { t.Error("ran without the lock"); return nil })
	if !IsRefreshStorageError(errLock) {
		t.Errorf("lock error = %v, want a storage failure", errLock)
	}
	errInner := errors.New("inner")
	if errRun := WithFileLock(filepath.Join(t.TempDir(), "login.json"), func() error { return errInner }); errRun != errInner {
		t.Errorf("WithFileLock = %v, want the callback's own error", errRun)
	}
}

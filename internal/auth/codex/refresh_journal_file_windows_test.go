package codex

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// These failures mean the claim directory was never created, so the login is
// unused and must not be reported as an unknown outcome.
func TestWindowsClaimWriteRefusalsAreUnsent(t *testing.T) {
	for _, tc := range []struct {
		errno windows.Errno
		want  bool
	}{
		{windows.ERROR_ACCESS_DENIED, true},
		{windows.ERROR_DISK_FULL, true},
		{windows.ERROR_HANDLE_DISK_FULL, true},
		{windows.ERROR_DISK_QUOTA_EXCEEDED, true},
		{windows.ERROR_WRITE_PROTECT, true},
		{windows.ERROR_GEN_FAILURE, false},
		{windows.ERROR_UNEXP_NET_ERR, false},
	} {
		err := classifyClaimMkdirError(&os.PathError{Op: "mkdir", Path: "claim", Err: tc.errno})
		if IsRefreshStorageError(err) != tc.want || IsRefreshPreSendError(err) != tc.want {
			t.Errorf("%v: %v, want unsent storage failure %t", tc.errno, err, tc.want)
		}
	}
}

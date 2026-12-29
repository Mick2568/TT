package codex

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isPlatformDefiniteClaimMkdirPreSendError(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) ||
		errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) ||
		errors.Is(err, windows.ERROR_DISK_QUOTA_EXCEEDED) ||
		errors.Is(err, windows.ERROR_WRITE_PROTECT)
}

func refreshDirectoryDevice(string) (uint64, bool, error) {
	return 0, false, nil
}

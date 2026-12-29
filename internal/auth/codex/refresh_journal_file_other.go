//go:build !unix && !windows

package codex

func isPlatformDefiniteClaimMkdirPreSendError(error) bool {
	return false
}

func refreshDirectoryDevice(string) (uint64, bool, error) {
	return 0, false, nil
}

//go:build unix

package api

import (
	"os"
	"testing"
)

// denyFolderWrites makes dir read-only and returns a function that undoes it.
func denyFolderWrites(t *testing.T, dir string) func() {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
	if errChmod := os.Chmod(dir, 0o555); errChmod != nil {
		t.Fatal(errChmod)
	}
	restore := func() {
		if errChmod := os.Chmod(dir, 0o755); errChmod != nil {
			t.Error(errChmod)
		}
	}
	t.Cleanup(restore)
	return restore
}

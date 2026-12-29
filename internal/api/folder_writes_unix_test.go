//go:build unix

package api

import (
	"os"
	"testing"
)

// denyFolderWrites makes dir read-only and returns a function that undoes it.
func denyFolderWrites(t *testing.T, dir string) func() { return restrict(t, dir, 0o555) }

// denyReads makes a file or folder unreadable and returns a function that undoes it.
func denyReads(t *testing.T, path string) func() { return restrict(t, path, 0) }

func restrict(t *testing.T, path string, mode os.FileMode) func() {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
	if errChmod := os.Chmod(path, mode); errChmod != nil {
		t.Fatal(errChmod)
	}
	restore := func() {
		if errChmod := os.Chmod(path, 0o700); errChmod != nil {
			t.Error(errChmod)
		}
	}
	t.Cleanup(restore)
	return restore
}

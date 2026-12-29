package api

import (
	"testing"

	"golang.org/x/sys/windows"
)

// denyFolderWrites forbids creating anything in dir and returns a function that
// undoes it. Windows ignores the read-only mode bit on folders.
func denyFolderWrites(t *testing.T, dir string) func() {
	return denyAccess(t, dir, windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA)
}

// denyReads makes a file unreadable and returns a function that undoes it.
func denyReads(t *testing.T, path string) func() {
	return denyAccess(t, path, windows.FILE_READ_DATA)
}

func denyAccess(t *testing.T, path string, access windows.ACCESS_MASK) func() {
	t.Helper()
	everyone, errSID := windows.CreateWellKnownSid(windows.WinWorldSid)
	if errSID != nil {
		t.Fatal(errSID)
	}
	current, errRead := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if errRead != nil {
		t.Fatal(errRead)
	}
	original, _, errDACL := current.DACL()
	if errDACL != nil {
		t.Fatal(errDACL)
	}
	denied, errACL := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: access,
		AccessMode:        windows.DENY_ACCESS,
		Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(everyone)},
	}}, original)
	if errACL != nil {
		t.Fatal(errACL)
	}
	set := func(acl *windows.ACL) error {
		return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	}
	if errSet := set(denied); errSet != nil {
		t.Fatal(errSet)
	}
	restore := func() {
		if errSet := set(original); errSet != nil {
			t.Error(errSet)
		}
	}
	t.Cleanup(restore)
	return restore
}

package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func seedRotatedChain(t *testing.T, dir, provider, oldToken, newToken string) (string, string) {
	t.Helper()
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok {
		t.Fatalf("no family for %s", provider)
	}
	store := refreshstate.ForDir(dir)
	if err := store.RecordRefreshing(family, oldToken, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordRotated(family, oldToken, refreshstate.Fingerprint(family, newToken), time.Now()); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(dir, refreshstate.StateDirName, refreshstate.Fingerprint(family, oldToken))
	newPath := filepath.Join(dir, refreshstate.StateDirName, refreshstate.Fingerprint(family, newToken))
	return oldPath, newPath
}

func TestDeleteAccountClearsRotatedChainAndLeavesOtherAccountBytes(t *testing.T) {
	for _, tc := range []struct {
		provider string
		fileName string
	}{
		{"claude", "claude-delete-rotated.json"},
		{"antigravity", "antigravity-delete-rotated.json"},
		{"google-ultra", "google-ultra-delete-rotated.json"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			dir := t.TempDir()
			oldToken := "delete-old-" + tc.provider
			newToken := "delete-new-" + tc.provider
			oldRecord, newRecord := seedRotatedChain(t, dir, tc.provider, oldToken, newToken)
			otherRecord := seedMgmtRecord(t, dir, "claude", "unrelated-account-token")
			otherBefore, errRead := os.ReadFile(otherRecord)
			if errRead != nil {
				t.Fatal(errRead)
			}
			path := filepath.Join(dir, tc.fileName)
			content := `{"type":"` + tc.provider + `","access_token":"a","refresh_token":"` + newToken + `"}`
			if errWrite := os.WriteFile(path, []byte(content), 0o600); errWrite != nil {
				t.Fatal(errWrite)
			}
			h := newDeleteTestHandler(dir)
			rec := runDeleteAuthFile(h, "/v0/management/auth-files?name="+tc.fileName)
			if rec.Code != http.StatusOK {
				t.Fatalf("delete status = %d body=%s", rec.Code, rec.Body.String())
			}
			for _, gone := range []string{oldRecord, newRecord} {
				if _, errStat := os.Stat(gone); !os.IsNotExist(errStat) {
					t.Fatalf("rotated chain record %s not cleared: %v", gone, errStat)
				}
			}
			otherAfter, errReadAfter := os.ReadFile(otherRecord)
			if errReadAfter != nil {
				t.Fatalf("other account record missing: %v", errReadAfter)
			}
			if string(otherBefore) != string(otherAfter) {
				t.Fatalf("other account record changed: before=%s after=%s", otherBefore, otherAfter)
			}
		})
	}
}

func TestLoginAndUploadKeepReplacedRecords(t *testing.T) {
	t.Run("login_keeps_replaced_record", func(t *testing.T) {
		dir := t.TempDir()
		oldRecord, _ := seedRotatedChain(t, dir, "claude", "login-old-token", "login-new-token")
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: dir}, nil)
		store := sdkAuth.NewFileTokenStore()
		store.SetBaseDir(dir)
		h.tokenStore = store
		record := &coreauth.Auth{
			ID:       "claude.json",
			FileName: "claude.json",
			Provider: "claude",
			Metadata: map[string]any{
				"type":          "claude",
				"access_token":  "fresh-access",
				"refresh_token": "login-new-token",
				"expired":       time.Now().Add(time.Hour).Format(time.RFC3339),
			},
		}
		if _, errSave := h.saveTokenRecord(context.Background(), record); errSave != nil {
			t.Fatalf("saveTokenRecord: %v", errSave)
		}
		if _, errStat := os.Stat(oldRecord); errStat != nil {
			t.Fatalf("login dropped the record of the replaced login: %v", errStat)
		}
	})

	t.Run("upload_keeps_rotated_chain", func(t *testing.T) {
		dir := t.TempDir()
		oldToken := "upload-old-token"
		newToken := "upload-new-token"
		oldRecord, _ := seedRotatedChain(t, dir, "claude", oldToken, newToken)
		manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: dir}, manager)
		store := sdkAuth.NewFileTokenStore()
		store.SetBaseDir(dir)
		h.tokenStore = store
		payload := `{"type":"claude","access_token":"old-access","refresh_token":"` + oldToken + `","expired":"2000-01-01T00:00:00Z"}`
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/auth-files?name=claude.json", strings.NewReader(payload))
		c.Request.Header.Set("Content-Type", "application/json")
		h.UploadAuthFile(c)
		if rec.Code != http.StatusOK {
			t.Fatalf("upload status = %d body=%s", rec.Code, rec.Body.String())
		}
		if _, errStat := os.Stat(oldRecord); errStat != nil {
			t.Fatalf("upload cleared rotated record: %v", errStat)
		}
	})
}

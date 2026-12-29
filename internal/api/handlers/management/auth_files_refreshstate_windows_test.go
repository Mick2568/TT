//go:build windows

package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestWindowsFileTokenStoreWithRefreshStateDir(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	const claudeToken = "win-filestore-claude-token"
	store := sdkAuth.NewFileTokenStore()
	store.SetBaseDir(dir)

	if err := refreshstate.ForDir(dir).RecordRejected(refreshstate.FamilyClaude, claudeToken, "invalid_grant", time.Unix(1700000000, 0)); err != nil {
		t.Fatalf("seed refresh state: %v", err)
	}
	ctx := context.Background()
	auth := &coreauth.Auth{
		ID:       "claude.json",
		FileName: "claude.json",
		Provider: "claude",
		Metadata: map[string]any{
			"type":          "claude",
			"access_token":  "access-1",
			"refresh_token": claudeToken,
			"expired":       time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
	if _, err := store.Save(ctx, auth); err != nil {
		t.Fatalf("Save with .refresh-state present: %v", err)
	}
	auth.Metadata["access_token"] = "access-2"
	if _, err := store.Save(ctx, auth); err != nil {
		t.Fatalf("overwrite Save with .refresh-state present: %v", err)
	}
	list, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List with .refresh-state present: %v", err)
	}
	if len(list) != 1 || list[0].ID != "claude.json" || list[0].Provider != "claude" {
		t.Fatalf("List = %+v, want only claude.json", list)
	}

	other := &coreauth.Auth{
		ID:       "antigravity.json",
		FileName: "antigravity.json",
		Provider: "antigravity",
		Metadata: map[string]any{
			"type":          "antigravity",
			"access_token":  "access",
			"refresh_token": "other-token",
			"expired":       time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
	if _, err := store.Save(ctx, other); err != nil {
		t.Fatalf("Save second auth: %v", err)
	}
	if err := store.Delete(ctx, "antigravity.json"); err != nil {
		t.Fatalf("FileTokenStore.Delete with .refresh-state present: %v", err)
	}
	if _, errStat := os.Stat(filepath.Join(dir, "antigravity.json")); !os.IsNotExist(errStat) {
		t.Fatalf("antigravity.json still exists after Delete: %v", errStat)
	}

	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: dir}, manager)
	h.tokenStore = store
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/auth-files?name=claude.json", nil)
	h.DeleteAuthFile(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteAuthFile status = %d body=%s", rec.Code, rec.Body.String())
	}
	if _, errStat := os.Stat(filepath.Join(dir, "claude.json")); !os.IsNotExist(errStat) {
		t.Fatalf("claude.json still exists after account delete: %v", errStat)
	}
	if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyClaude, claudeToken); res.Status != refreshstate.StatusAbsent {
		t.Fatalf("refresh record after account delete = %+v, want absent", res)
	}
	recordPath := filepath.Join(dir, refreshstate.StateDirName, refreshstate.Fingerprint(refreshstate.FamilyClaude, claudeToken))
	if _, errStat := os.Stat(recordPath); !os.IsNotExist(errStat) {
		t.Fatalf("refresh record file still exists after account delete: %v", errStat)
	}
}

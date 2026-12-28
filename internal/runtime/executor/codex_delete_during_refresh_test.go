package executor_test

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type refreshTransport func(*http.Request) (*http.Response, error)

func (f refreshTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Deleting an account while both of its logins are being refreshed, and while
// another request reports its result, must not leave any new credential behind.
func TestDeleteAuthFileDuringCodexRefreshLeavesNoNewCredentials(t *testing.T) {
	for _, target := range []string{"name=codex-User.json", "all=true"} {
		for _, reportResult := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reportResult=%t", target, reportResult), func(t *testing.T) {
				testDeleteDuringCodexRefresh(t, target, reportResult)
			})
		}
	}
}

func testDeleteDuringCodexRefresh(t *testing.T, target string, reportResult bool) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "codex-User.json")
	login := []byte(`{"type":"codex","email":"u@example.com","account_id":"acc","refresh_token":"outer-v1","access_token":"a1","expired":"2000-01-01T00:00:00Z",` +
		`"siwc":{"refresh_token":"siwc-v1","access_token":"s1","client_id":"cid","device_id":"11111111-1111-1111-1111-111111111111","expired":"2000-01-01T00:00:00Z","expires_at":"2000-01-01T00:00:00Z"}}`)
	cfg := &config.Config{AuthDir: dir}
	store := sdkauth.NewFileTokenStore()
	store.SetBaseDir(dir)
	manager := coreauth.NewManager(store, nil, nil)
	codexExecutor := executor.NewCodexExecutor(cfg)
	manager.RegisterExecutor(codexExecutor)
	handler := management.NewHandlerWithoutConfigFilePath(cfg, manager)
	restoreLogin := func() *coreauth.Auth {
		if errWrite := os.WriteFile(path, login, 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		var metadata map[string]any
		if errDecode := json.Unmarshal(login, &metadata); errDecode != nil {
			t.Fatal(errDecode)
		}
		return &coreauth.Auth{ID: "codex-User.json", FileName: "codex-User.json", Provider: "codex", Status: coreauth.StatusActive,
			Metadata: metadata, Attributes: map[string]string{coreauth.AttributePath: path}}
	}
	auth := restoreLogin()
	if _, errRegister := manager.Register(coreauth.WithSkipPersist(context.Background()), auth); errRegister != nil {
		t.Fatal(errRegister)
	}

	var background sync.WaitGroup
	deleteStatus, providerCalls := 0, 0
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = refreshTransport(func(r *http.Request) (*http.Response, error) {
		providerCalls++
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		if form.Get("refresh_token") == "outer-v1" {
			background.Go(func() {
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/auth-files?"+target, nil)
				handler.DeleteAuthFile(c)
				deleteStatus = rec.Code
			})
			// Give a delete that does not wait for the refresh time to finish.
			time.Sleep(200 * time.Millisecond)
			if reportResult {
				background.Go(func() {
					manager.MarkResult(context.Background(), coreauth.Result{AuthID: auth.ID, Provider: "codex", Model: "gpt-5", Success: true})
				})
				time.Sleep(100 * time.Millisecond)
			}
		}
		reply := `{"access_token":"NEW-ACCESS-` + form.Get("refresh_token") + `","refresh_token":"NEW-REFRESH-` + form.Get("refresh_token") + `","expires_in":3600}`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
	ctx := baseauth.WithSkipRefreshReadiness(context.Background())
	_, _ = manager.ForceRefreshAuth(ctx, auth.ID)
	background.Wait()
	if deleteStatus != http.StatusOK || providerCalls == 0 {
		t.Fatalf("delete status = %d, provider calls = %d", deleteStatus, providerCalls)
	}
	if _, errStat := os.Stat(path); !os.IsNotExist(errStat) {
		t.Errorf("deleted login file came back: %v", errStat)
	}
	assertNoNewCredentials(t, dir)

	providerCalls = 0
	if _, errRefresh := codexExecutor.Refresh(ctx, restoreLogin()); errRefresh == nil || providerCalls != 0 {
		t.Errorf("old login file: refresh error = %v, provider calls = %d, want an error and 0", errRefresh, providerCalls)
	}
	assertNoNewCredentials(t, dir)
}

func assertNoNewCredentials(t *testing.T, dir string) {
	t.Helper()
	errWalk := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, errRead := os.ReadFile(path)
		if errRead == nil && strings.Contains(string(data), "NEW-") {
			t.Errorf("new credentials left in %s", path)
		}
		return errRead
	})
	if errWalk != nil {
		t.Fatal(errWalk)
	}
}

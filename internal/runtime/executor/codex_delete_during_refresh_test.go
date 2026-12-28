package executor_test

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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

// Deleting an account while both of its logins are being refreshed must not
// leave any of the credentials issued by that refresh behind.
func TestDeleteAuthFileDuringCodexRefreshLeavesNoNewCredentials(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "codex-x.json")
	login := []byte(`{"type":"codex","email":"u@example.com","account_id":"acc","refresh_token":"outer-v1","access_token":"a1","expired":"2000-01-01T00:00:00Z",` +
		`"siwc":{"refresh_token":"siwc-v1","access_token":"s1","client_id":"cid","device_id":"11111111-1111-1111-1111-111111111111","expired":"2000-01-01T00:00:00Z","expires_at":"2000-01-01T00:00:00Z"}}`)
	cfg := &config.Config{AuthDir: dir}
	handler := management.NewHandlerWithoutConfigFilePath(cfg, coreauth.NewManager(nil, nil, nil))
	deleted := make(chan int, 1)
	providerCalls := 0
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = refreshTransport(func(r *http.Request) (*http.Response, error) {
		providerCalls++
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		if form.Get("refresh_token") == "outer-v1" {
			go func() {
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/auth-files?name=codex-x.json", nil)
				handler.DeleteAuthFile(c)
				deleted <- rec.Code
			}()
			// Give a delete that does not wait for the refresh time to finish.
			time.Sleep(200 * time.Millisecond)
		}
		reply := `{"access_token":"NEW-ACCESS-` + form.Get("refresh_token") + `","refresh_token":"NEW-REFRESH-` + form.Get("refresh_token") + `","expires_in":3600}`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
	ctx := baseauth.WithSkipRefreshReadiness(context.Background())
	refresh := func() (*coreauth.Auth, error) {
		if errWrite := os.WriteFile(path, login, 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		var metadata map[string]any
		if errDecode := json.Unmarshal(login, &metadata); errDecode != nil {
			t.Fatal(errDecode)
		}
		return executor.NewCodexExecutor(cfg).Refresh(ctx, &coreauth.Auth{ID: "codex-x.json", FileName: "codex-x.json", Provider: "codex",
			Metadata: metadata, Attributes: map[string]string{coreauth.AttributePath: path}})
	}

	refreshed, errRefresh := refresh()
	if errRefresh != nil {
		t.Fatalf("running refresh error = %v", errRefresh)
	}
	select {
	case status := <-deleted:
		if status != http.StatusOK {
			t.Fatalf("delete status = %d", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("delete did not finish after the refresh")
	}
	// The manager saves the refresh result after the executor released the file.
	store := sdkauth.NewFileTokenStore()
	store.SetBaseDir(dir)
	if _, errSave := store.Save(context.Background(), refreshed); errSave != nil {
		t.Fatalf("save after delete error = %v", errSave)
	}
	if _, errStat := os.Stat(path); !os.IsNotExist(errStat) {
		t.Errorf("deleted login file came back: %v", errStat)
	}
	assertNoNewCredentials(t, dir)

	providerCalls = 0
	if _, errRefresh = refresh(); errRefresh == nil || providerCalls != 0 {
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

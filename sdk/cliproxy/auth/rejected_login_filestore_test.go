package auth_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type rejFileStoreExecutor struct {
	id    string
	mu    sync.Mutex
	calls int
}

func (e *rejFileStoreExecutor) Identifier() string { return e.id }
func (e *rejFileStoreExecutor) Execute(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *rejFileStoreExecutor) ExecuteStream(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, nil
}
func (e *rejFileStoreExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	e.mu.Lock()
	e.calls++
	e.mu.Unlock()
	return auth, nil
}
func (e *rejFileStoreExecutor) CountTokens(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *rejFileStoreExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}
func (e *rejFileStoreExecutor) Calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

func TestFileStoreReloadRejectedRecordSurvivesRestartTwice(t *testing.T) {
	dir := t.TempDir()
	const token = "filestore-rejected-token"
	content := `{"type":"claude","access_token":"old-access","refresh_token":"` + token + `","expired":"2000-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refreshstate.ForDir(dir).RecordRejected(refreshstate.FamilyClaude, token, "invalid_grant", time.Now()); err != nil {
		t.Fatal(err)
	}
	for restart := 0; restart < 2; restart++ {
		store := sdkauth.NewFileTokenStore()
		store.SetBaseDir(dir)
		manager := coreauth.NewManager(store, &coreauth.RoundRobinSelector{}, nil)
		exec := &rejFileStoreExecutor{id: "claude"}
		manager.RegisterExecutor(exec)
		if err := manager.Load(context.Background()); err != nil {
			t.Fatalf("restart %d Load: %v", restart, err)
		}
		cur, ok := manager.GetByID("claude.json")
		if !ok || cur == nil {
			t.Fatalf("restart %d loaded auth missing", restart)
		}
		if !cur.RequiresSignIn || cur.RejectedRefreshToken != token || !cur.Unavailable || cur.Status != coreauth.StatusError {
			t.Fatalf("restart %d state = requires_sign_in=%v rejected=%q unavailable=%v status=%s",
				restart, cur.RequiresSignIn, cur.RejectedRefreshToken, cur.Unavailable, cur.Status)
		}
		if _, err := manager.ForceRefreshAuth(context.Background(), "claude.json"); err == nil {
			t.Fatalf("restart %d forced refresh returned nil error", restart)
		}
		if exec.Calls() != 0 {
			t.Fatalf("restart %d refresh calls = %d, want 0", restart, exec.Calls())
		}
	}
}

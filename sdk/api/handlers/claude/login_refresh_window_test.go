package claude_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/openai"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

type servingExecutor struct {
	loginExecutor
	served []string
}

func (e *servingExecutor) Execute(_ context.Context, auth *coreauth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (coreexecutor.Response, error) {
	e.served = append(e.served, auth.ID)
	return coreexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
}

// A background refresh is normally refused well before the last five minutes, so
// the login has to stop while time passes and not only when it is registered.
func TestRefusedAntigravityLoginStopsWhenTimeEntersRefreshWindow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	paths := []string{"/v1/messages", "/v1/chat/completions", "/v1/responses"}
	for name, selector := range map[string]coreauth.Selector{
		"scheduler": &coreauth.RoundRobinSelector{},
		"legacy":    coreauth.NewSessionAffinitySelector(&coreauth.RoundRobinSelector{}),
	} {
		for _, peer := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/peer=%t", name, peer), func(t *testing.T) {
				model := "window-" + strings.ReplaceAll(t.Name(), "/", "-")
				manager := coreauth.NewManager(nil, selector, nil)
				executor := &servingExecutor{loginExecutor: loginExecutor{provider: "antigravity"}}
				manager.RegisterExecutor(executor)
				t.Cleanup(manager.StopAutoRefresh)
				register := func(id string, left time.Duration, refused bool) string {
					auth := expiredLogin(id+model, "antigravity")
					auth.Metadata["expired"] = time.Now().Add(left).UTC().Format(time.RFC3339Nano)
					if refused {
						applyRefreshFailure(auth, invalidGrant())
					}
					if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
						t.Fatal(errRegister)
					}
					registry.GetGlobalRegistry().RegisterClient(auth.ID, "antigravity", []*registry.ModelInfo{{ID: model}})
					t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
					return auth.ID
				}
				deadline := time.Now().Add(1500 * time.Millisecond)
				refusedID := register("refused-", 5*time.Minute+1500*time.Millisecond, true)
				if peer {
					register("healthy-", time.Hour, false)
				}
				base := handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager)
				router := gin.New()
				router.POST(paths[0], claude.NewClaudeCodeAPIHandler(base).ClaudeMessages)
				router.POST(paths[1], openai.NewOpenAIAPIHandler(base).ChatCompletions)
				router.POST(paths[2], openai.NewOpenAIResponsesAPIHandler(base).Responses)
				ask := func(path string) *httptest.ResponseRecorder {
					body := fmt.Sprintf(`{"model":%q,"max_tokens":8,"input":"hi","messages":[{"role":"user","content":"hi"}]}`, model)
					rec := httptest.NewRecorder()
					req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					router.ServeHTTP(rec, req)
					return rec
				}
				if rec := ask(paths[0]); rec.Code != http.StatusOK {
					t.Fatalf("before the window: %d %s, want it to keep serving", rec.Code, rec.Body)
				}
				// Expiry follows the wall clock, which can lag the monotonic one in a container.
				for !time.Now().Round(0).After(deadline.Round(0).Add(100 * time.Millisecond)) {
					time.Sleep(20 * time.Millisecond)
				}
				executor.served = nil
				for _, path := range paths {
					rec := ask(path)
					code := ojson.GetBytes(rec.Body.Bytes(), "error.code").String()
					if peer && rec.Code != http.StatusOK || !peer && (rec.Code != http.StatusServiceUnavailable || code != loginRejectedCode) {
						t.Errorf("inside the window %s: %d %s", path, rec.Code, rec.Body)
					}
				}
				for _, id := range executor.served {
					if id == refusedID {
						t.Error("the refused login was still used inside the window")
					}
				}
			})
		}
	}
}

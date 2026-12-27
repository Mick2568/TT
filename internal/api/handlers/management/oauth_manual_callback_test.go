package management

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

type manualCallbackClaude struct {
	*claude.ClaudeAuth
	exchanged chan string
}

func (m *manualCallbackClaude) ExchangeCodeForTokens(_ context.Context, code, _ string, _ *claude.PKCECodes) (*claude.ClaudeAuthBundle, error) {
	m.exchanged <- code
	return nil, context.Canceled
}

// occupyPort makes the callback forwarder fail to listen, like a port reserved by Windows.
func occupyPort(t *testing.T) int {
	t.Helper()
	listener, errListen := net.Listen("tcp", "0.0.0.0:0")
	if errListen != nil {
		t.Fatal(errListen)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().(*net.TCPAddr).Port
}

func startWebUILogin(t *testing.T, login gin.HandlerFunc) (state string) {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-url?is_webui=true", nil)
	login(c)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.Bytes()
	state = ojson.GetBytesNoCopy(body, "state").String()
	t.Cleanup(func() { CancelOAuthSession(state) })
	if ojson.GetBytesNoCopy(body, "url").String() == "" || state == "" {
		t.Fatalf("missing url or state: %s", body)
	}
	if !ojson.GetBytesNoCopy(body, "manual_callback").Bool() {
		t.Fatalf("manual_callback not set: %s", body)
	}
	return state
}

func TestClaudeWebUILoginAcceptsPastedCallbackWhenPortUnavailable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	originalPort, originalFactory := anthropicCallbackPort, newClaudeOAuthService
	t.Cleanup(func() { anthropicCallbackPort, newClaudeOAuthService = originalPort, originalFactory })
	anthropicCallbackPort = occupyPort(t)
	fake := &manualCallbackClaude{ClaudeAuth: &claude.ClaudeAuth{}, exchanged: make(chan string, 1)}
	newClaudeOAuthService = func(*config.Config, string) claudeOAuthService { return fake }

	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir(), Port: 8317}, nil)
	state := startWebUILogin(t, handler.RequestAnthropicToken)

	submit := func(callbackState string) int {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		body := `{"provider":"claude","redirect_url":"http://localhost:54545/callback?code=pasted&state=` + callbackState + `"}`
		c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/oauth-callback", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		handler.PostOAuthCallback(c)
		return recorder.Code
	}
	if code := submit("not-the-state"); code != http.StatusNotFound {
		t.Fatalf("wrong-state submit = %d, want 404", code)
	}
	if code := submit(state); code != http.StatusOK {
		t.Fatalf("submit = %d, want 200", code)
	}
	select {
	case got := <-fake.exchanged:
		if got != "pasted" {
			t.Fatalf("exchanged code = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pasted callback was not exchanged")
	}
}

func TestCodexWebUILoginKeepsPendingWhenPortUnavailable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	originalPort := codexCallbackPort
	t.Cleanup(func() { codexCallbackPort = originalPort })
	codexCallbackPort = occupyPort(t)

	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir(), Port: 8317}, nil)
	state := startWebUILogin(t, handler.RequestCodexToken)
	if !IsOAuthSessionPending(state, "codex") {
		t.Fatal("codex session is not pending")
	}
}

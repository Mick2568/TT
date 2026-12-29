package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func accountLimitCfg(claude, gpt, gemini int) *internalconfig.Config {
	return &internalconfig.Config{ClaudeAccountLimit: claude, GPTAccountLimit: gpt, GeminiAccountLimit: gemini}
}

func claudeLoginForLimit(id, org, account string, disabled bool) *Auth {
	return &Auth{
		ID: id, Provider: "claude", Status: StatusActive, Disabled: disabled,
		Metadata: map[string]any{
			"type": "claude", "organization_uuid": org, "account_uuid": account,
			"access_token": "token-" + id, "email": id + "@example.test",
		},
	}
}

func codexLoginForLimit(id, workspace, user, plan string) *Auth {
	return &Auth{
		ID: id, Provider: "codex", Status: StatusActive,
		Metadata: map[string]any{
			"type": "codex", "account_id": workspace, "plan_type": plan,
			"id_token": fakeJWT(`{"https://api.openai.com/auth":{"chatgpt_account_id":"` + workspace + `","chatgpt_user_id":"` + user + `"}}`),
		},
	}
}

func fakeJWT(claims string) string {
	encode := func(s string) string {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		var b strings.Builder
		for i := 0; i < len(s); i += 3 {
			chunk := []byte(s[i:min(i+3, len(s))])
			var vals [3]byte
			copy(vals[:], chunk)
			n := uint32(vals[0])<<16 | uint32(vals[1])<<8 | uint32(vals[2])
			limit := 4
			if len(chunk) == 2 {
				limit = 3
			} else if len(chunk) == 1 {
				limit = 2
			}
			for j := 0; j < limit; j++ {
				shift := uint(18 - 6*j)
				b.WriteByte(alphabet[(n>>shift)&63])
			}
		}
		return b.String()
	}
	return "e30." + encode(claims) + ".sig"
}

func TestCountFamilyAccountsUsesSharedIdentityRules(t *testing.T) {
	// Claude identity is organization plus account identifier.
	claudeSame := []*Auth{
		claudeLoginForLimit("a.json", "org-1", "acct-1", false),
		claudeLoginForLimit("b.json", "org-1", "acct-1", true),
		claudeLoginForLimit("c.json", "org-2", "acct-1", false),
		{ID: "unknown.json", Provider: "claude", Status: StatusActive, Metadata: map[string]any{"type": "claude"}},
		{ID: "unknown2.json", Provider: "claude", Status: StatusActive, Metadata: map[string]any{"type": "claude", "email": "x@example.test"}},
	}
	if got := CountFamilyAccounts(claudeSame, accountLimitCfg(0, 0, 0), FamilyClaude); got != 4 {
		t.Fatalf("claude count = %d, want 4 (same org+account twice, org2, two unknown)", got)
	}

	// GPT identity is workspace plus user; plan/filename changes stay one account.
	codexSamePlanChange := []*Auth{
		codexLoginForLimit("codex-a.json", "ws-1", "user-1", "plus"),
		codexLoginForLimit("codex-b.json", "ws-1", "user-1", "pro"),
		codexLoginForLimit("codex-c.json", "ws-1", "user-2", "plus"),
		{ID: "codex-unknown.json", Provider: "codex", Status: StatusActive, Metadata: map[string]any{"type": "codex", "account_id": "ws-1"}},
	}
	if got := CountFamilyAccounts(codexSamePlanChange, accountLimitCfg(0, 0, 0), FamilyGPT); got != 3 {
		t.Fatalf("codex count = %d, want 3", got)
	}

	// Google identity ignores project differences and follows account id or binding.
	googleSame := []*Auth{
		{ID: "gu-1.json", Provider: "google-ultra", Status: StatusActive, Metadata: map[string]any{"type": "google-ultra", "account_id": "sub-1", "project_id": "p1"}},
		{ID: "gu-2.json", Provider: "google-ultra", Status: StatusActive, Metadata: map[string]any{"type": "google-ultra", "account_id": "sub-1", "project_id": "p2"}},
		{ID: "ag-1.json", Provider: "antigravity", Status: StatusActive, Metadata: map[string]any{"type": "antigravity", "antigravity_account_binding": "bind-1", "project_id": "p1"}},
		{ID: "ag-2.json", Provider: "antigravity", Status: StatusActive, Metadata: map[string]any{"type": "antigravity", "antigravity_account_binding": "bind-1", "project_id": "p2"}},
	}
	if got := CountFamilyAccounts(googleSame, accountLimitCfg(0, 0, 0), FamilyGemini); got != 2 {
		t.Fatalf("gemini login count = %d, want 2", got)
	}

	// API keys dedupe by key plus base URL; virtual accounts from one file count once.
	keysAndVirtual := []*Auth{
		{ID: "k1", Provider: "gemini", Status: StatusActive, Attributes: map[string]string{AttributeAPIKey: "key-1", "base_url": "https://a.example"}},
		{ID: "k2", Provider: "gemini", Status: StatusActive, Attributes: map[string]string{AttributeAPIKey: "key-1", "base_url": "https://a.example"}},
		{ID: "k3", Provider: "gemini", Status: StatusActive, Attributes: map[string]string{AttributeAPIKey: "key-1", "base_url": "https://b.example"}},
		{ID: "v1", Provider: "claude", Status: StatusActive, Attributes: map[string]string{AttributePluginVirtual: "true", AttributeVirtualSource: "/tmp/shared.json"}, Metadata: map[string]any{"organization_uuid": "org-v", "account_uuid": "acct-v"}},
		{ID: "v2", Provider: "claude", Status: StatusActive, Attributes: map[string]string{AttributePluginVirtual: "true", AttributeVirtualSource: "/tmp/shared.json"}, Metadata: map[string]any{"organization_uuid": "org-v", "account_uuid": "acct-v"}},
	}
	cfg := &internalconfig.Config{
		GeminiKey: []internalconfig.GeminiKey{
			{APIKey: "key-1", BaseURL: "https://a.example"},
			{APIKey: "key-1", BaseURL: "https://b.example"},
		},
	}
	if got := CountFamilyAccounts(keysAndVirtual, cfg, FamilyGemini); got != 2 {
		t.Fatalf("gemini count with config keys = %d, want 2", got)
	}
	if got := CountFamilyAccounts(keysAndVirtual, cfg, FamilyClaude); got != 1 {
		t.Fatalf("claude virtual count = %d, want 1", got)
	}

	// AI Studio and other providers never count.
	others := []*Auth{
		{ID: "aistudio-1", Provider: "aistudio", Status: StatusActive, Attributes: map[string]string{"runtime_only": "true"}},
		{ID: "xai-1", Provider: "xai", Status: StatusActive, Metadata: map[string]any{"type": "xai", "account_id": "x1"}},
		{ID: "kimi-1", Provider: "kimi", Status: StatusActive, Metadata: map[string]any{"type": "kimi", "account_id": "k1"}},
	}
	for _, family := range []string{FamilyClaude, FamilyGPT, FamilyGemini} {
		if got := CountFamilyAccounts(others, accountLimitCfg(0, 0, 0), family); got != 0 {
			t.Fatalf("family %s counted other provider: %d", family, got)
		}
	}
}

func TestCheckLoginAccountLimit(t *testing.T) {
	existing := []*Auth{
		claudeLoginForLimit("a.json", "org-1", "acct-1", false),
	}
	cfg := accountLimitCfg(1, 0, 0)
	if err := CheckLoginAccountLimit(existing, cfg, claudeLoginForLimit("a.json", "org-1", "acct-1", false)); err != nil {
		t.Fatalf("same account relogin rejected: %v", err)
	}
	err := CheckLoginAccountLimit(existing, cfg, claudeLoginForLimit("b.json", "org-2", "acct-2", false))
	if !IsAccountLimitExceededError(err) {
		t.Fatalf("different account error = %v, want account limit error", err)
	}
	unknown := &Auth{ID: "unknown.json", Provider: "claude", Status: StatusActive, Metadata: map[string]any{"type": "claude"}}
	if err := CheckLoginAccountLimit(existing, cfg, unknown); !IsAccountLimitExceededError(err) {
		t.Fatalf("unknown identity error = %v, want account limit error", err)
	}
	if err := CheckLoginAccountLimit(existing, accountLimitCfg(0, 0, 0), claudeLoginForLimit("b.json", "org-2", "acct-2", false)); err != nil {
		t.Fatalf("unlimited config rejected login: %v", err)
	}
	if !strings.Contains(err.Error(), "remove") && !strings.Contains(strings.ToLower(err.Error()), "移除") {
		t.Fatalf("limit error %q does not tell the operator to remove an existing account", err.Error())
	}
}

func TestCheckConfigAccountLimitChange(t *testing.T) {
	existing := []*Auth{claudeLoginForLimit("a.json", "org-1", "acct-1", false)}
	oldCfg := &internalconfig.Config{}
	newAtLimit := &internalconfig.Config{ClaudeAccountLimit: 1}
	if err := CheckConfigAccountLimitChange(existing, oldCfg, newAtLimit); err != nil {
		t.Fatalf("changing only the limit was rejected: %v", err)
	}
	newWithKey := &internalconfig.Config{
		ClaudeAccountLimit: 1,
		ClaudeKey:          []internalconfig.ClaudeKey{{APIKey: "new-key", BaseURL: "https://api.example"}},
	}
	if err := CheckConfigAccountLimitChange(existing, oldCfg, newWithKey); !IsAccountLimitExceededError(err) {
		t.Fatalf("adding a key at the limit error = %v, want account limit error", err)
	}
	newWithoutLimit := &internalconfig.Config{
		ClaudeKey: []internalconfig.ClaudeKey{{APIKey: "new-key", BaseURL: "https://api.example"}},
	}
	if err := CheckConfigAccountLimitChange(existing, oldCfg, newWithoutLimit); err != nil {
		t.Fatalf("unlimited config rejected key: %v", err)
	}
}

type accountLimitTestExecutor struct {
	provider string
	calls    int
}

func (e *accountLimitTestExecutor) Identifier() string { return e.provider }
func (e *accountLimitTestExecutor) Execute(context.Context, *Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	e.calls++
	return coreexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
}
func (e *accountLimitTestExecutor) ExecuteStream(context.Context, *Auth, coreexecutor.Request, coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	e.calls++
	return &coreexecutor.StreamResult{Chunks: make(chan coreexecutor.StreamChunk)}, nil
}
func (e *accountLimitTestExecutor) Refresh(context.Context, *Auth) (*Auth, error) { return nil, nil }
func (e *accountLimitTestExecutor) CountTokens(context.Context, *Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	e.calls++
	return coreexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
}
func (e *accountLimitTestExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func registerModelForLimitTest(t *testing.T, auth *Auth, provider, model string) {
	t.Helper()
	registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
}

func TestManagerStopsOnlyFamilyOverLimitAndRecovers(t *testing.T) {
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	t.Cleanup(manager.StopAutoRefresh)
	claudeA := claudeLoginForLimit("claude-a.json", "org-1", "acct-1", false)
	claudeB := claudeLoginForLimit("claude-b.json", "org-2", "acct-2", false)
	codex := codexLoginForLimit("codex-a.json", "ws-1", "user-1", "plus")
	execClaude := &accountLimitTestExecutor{provider: "claude"}
	execCodex := &accountLimitTestExecutor{provider: "codex"}
	manager.RegisterExecutor(execClaude)
	manager.RegisterExecutor(execCodex)
	for _, a := range []*Auth{claudeA, claudeB} {
		if _, err := manager.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		registerModelForLimitTest(t, a, "claude", "model-a")
	}
	if _, err := manager.Register(context.Background(), codex); err != nil {
		t.Fatal(err)
	}
	registerModelForLimitTest(t, codex, "codex", "model-b")
	manager.SetConfig(accountLimitCfg(1, 0, 0))
	t.Cleanup(func() { manager.SetConfig(&internalconfig.Config{}) })

	_, errExec := manager.Execute(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-a"}, coreexecutor.Options{})
	_, errCount := manager.ExecuteCount(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-a"}, coreexecutor.Options{})
	_, errStream := manager.ExecuteStream(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-a"}, coreexecutor.Options{})
	for name, err := range map[string]error{"execute": errExec, "count": errCount, "stream": errStream} {
		if !IsAccountLimitExceededError(err) {
			t.Fatalf("%s error = %v, want account limit error", name, err)
		}
		if strings.Contains(err.Error(), "upstream_authentication_required") {
			t.Fatalf("%s reported wrong code: %v", name, err)
		}
	}
	if execClaude.calls != 0 {
		t.Fatalf("claude executor calls = %d, want 0 while over limit", execClaude.calls)
	}
	if _, err := manager.Execute(context.Background(), []string{"codex"}, coreexecutor.Request{Model: "model-b"}, coreexecutor.Options{}); err != nil {
		t.Fatalf("other family failed while claude was over limit: %v", err)
	}
	if execCodex.calls != 1 {
		t.Fatalf("codex executor calls = %d, want 1", execCodex.calls)
	}
	cfg := *accountLimitCfg(1, 0, 0)
	health := manager.FamilyHealth(context.Background(), FamilyClaude, time.Time{}, &cfg, nil)
	if health.Healthy || health.Reason != HealthReasonAccountLimitExceeded {
		t.Fatalf("claude health = %+v, want account_limit_exceeded", health)
	}
	healthOther := manager.FamilyHealth(context.Background(), FamilyGPT, time.Time{}, &cfg, nil)
	if !healthOther.Healthy {
		t.Fatalf("gpt health = %+v, want healthy", healthOther)
	}

	// Changing the limit back to unlimited recovers immediately.
	manager.SetConfig(accountLimitCfg(0, 0, 0))
	if _, err := manager.Execute(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-a"}, coreexecutor.Options{}); err != nil {
		t.Fatalf("claude did not recover after unlimited: %v", err)
	}
	// Raising to one stops again, and removing one account recovers.
	manager.SetConfig(accountLimitCfg(1, 0, 0))
	if _, err := manager.Execute(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-a"}, coreexecutor.Options{}); !IsAccountLimitExceededError(err) {
		t.Fatalf("re-enabled limit error = %v, want account limit error", err)
	}
	manager.Remove(context.Background(), claudeB.ID)
	if _, err := manager.Execute(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-a"}, coreexecutor.Options{}); err != nil {
		t.Fatalf("claude did not recover after removing one account: %v", err)
	}
}

func TestAccountLimitCountsLoginPlusConfigKey(t *testing.T) {
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	t.Cleanup(manager.StopAutoRefresh)
	exec := &accountLimitTestExecutor{provider: "claude"}
	manager.RegisterExecutor(exec)
	auth := claudeLoginForLimit("login-plus-key.json", "org-1", "acct-1", false)
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	registerModelForLimitTest(t, auth, "claude", "model-key")
	cfg := accountLimitCfg(1, 0, 0)
	cfg.ClaudeKey = []internalconfig.ClaudeKey{{APIKey: "key-1", BaseURL: "https://a.example"}}
	manager.SetConfig(cfg)
	t.Cleanup(func() { manager.SetConfig(&internalconfig.Config{}) })
	if _, err := manager.Execute(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-key"}, coreexecutor.Options{}); !IsAccountLimitExceededError(err) {
		t.Fatalf("login+key execute error = %v, want account limit error", err)
	}
	if exec.calls != 0 {
		t.Fatalf("executor calls = %d, want 0", exec.calls)
	}
	// Removing the key from config recovers without restart.
	manager.SetConfig(accountLimitCfg(1, 0, 0))
	if _, err := manager.Execute(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-key"}, coreexecutor.Options{}); err != nil {
		t.Fatalf("execute after removing key failed: %v", err)
	}
}

func TestOverLimitFamilyDoesNotAffectOtherProviders(t *testing.T) {
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	t.Cleanup(manager.StopAutoRefresh)
	claudeExec := &accountLimitTestExecutor{provider: "claude"}
	xaiExec := &accountLimitTestExecutor{provider: "xai"}
	manager.RegisterExecutor(claudeExec)
	manager.RegisterExecutor(xaiExec)
	for _, a := range []*Auth{
		claudeLoginForLimit("over-a.json", "org-1", "acct-1", false),
		claudeLoginForLimit("over-b.json", "org-2", "acct-2", false),
	} {
		if _, err := manager.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		registerModelForLimitTest(t, a, "claude", "model-over")
	}
	xai := &Auth{ID: "xai-1.json", Provider: "xai", Status: StatusActive, Metadata: map[string]any{"type": "xai", "access_token": "x", "expired": "2099-01-01T00:00:00Z"}}
	if _, err := manager.Register(context.Background(), xai); err != nil {
		t.Fatal(err)
	}
	registerModelForLimitTest(t, xai, "xai", "model-xai")
	manager.SetConfig(accountLimitCfg(1, 0, 0))
	t.Cleanup(func() { manager.SetConfig(&internalconfig.Config{}) })
	if _, err := manager.Execute(context.Background(), []string{"xai"}, coreexecutor.Request{Model: "model-xai"}, coreexecutor.Options{}); err != nil {
		t.Fatalf("xai failed while claude over limit: %v", err)
	}
	if xaiExec.calls != 1 {
		t.Fatalf("xai calls = %d, want 1", xaiExec.calls)
	}
}

func TestDefaultUnlimitedKeepsMultipleAccountsWorking(t *testing.T) {
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	t.Cleanup(manager.StopAutoRefresh)
	exec := &accountLimitTestExecutor{provider: "claude"}
	manager.RegisterExecutor(exec)
	for _, a := range []*Auth{
		claudeLoginForLimit("u1.json", "org-1", "acct-1", false),
		claudeLoginForLimit("u2.json", "org-2", "acct-2", false),
	} {
		if _, err := manager.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		registerModelForLimitTest(t, a, "claude", "model-u")
	}
	manager.SetConfig(&internalconfig.Config{})
	if _, err := manager.Execute(context.Background(), []string{"claude"}, coreexecutor.Request{Model: "model-u"}, coreexecutor.Options{}); err != nil {
		t.Fatalf("default unlimited execute failed: %v", err)
	}
	if exec.calls != 1 {
		t.Fatalf("executor calls = %d, want 1", exec.calls)
	}
}

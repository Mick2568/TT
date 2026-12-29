package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

type healthProbeFunc func(context.Context, string) bool

func (f healthProbeFunc) Check(ctx context.Context, address string) bool {
	return f(ctx, address)
}

type healthProbeStub struct {
	mu      sync.Mutex
	calls   []string
	results map[string]bool
}

func (p *healthProbeStub) Check(_ context.Context, address string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, address)
	if p.results == nil {
		return false
	}
	return p.results[address]
}

func (p *healthProbeStub) Calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.calls...)
}

func clearHealthProxyEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(key, "")
	}
}

func newHealthTestManager(t *testing.T, cfg *internalconfig.Config) *Manager {
	t.Helper()
	m := NewManager(nil, nil, nil)
	if cfg == nil {
		cfg = &internalconfig.Config{}
	}
	m.SetConfig(cfg)
	return m
}

func requireHealthProxy(t *testing.T) *internalconfig.Config {
	t.Helper()
	proxyutil.SetRequireProxy(true)
	t.Cleanup(func() { proxyutil.SetRequireProxy(false) })
	return &internalconfig.Config{SDKConfig: internalconfig.SDKConfig{RequireProxy: true}}
}

func activeHealthAuth(id, provider string, now time.Time) *Auth {
	return &Auth{
		ID:       id,
		Provider: provider,
		Status:   StatusActive,
		Metadata: map[string]any{
			"access_token":  "at-" + id,
			"refresh_token": "rt-" + id,
			"email":         id + "@example.test",
			"expired":       now.Add(time.Hour).UTC().Format(time.RFC3339),
		},
	}
}

func registerHealthAuth(t *testing.T, m *Manager, a *Auth) {
	t.Helper()
	if _, errRegister := m.Register(context.Background(), a); errRegister != nil {
		t.Fatalf("register %s: %v", a.ID, errRegister)
	}
}

func TestProviderFamilyClassificationAndAccountKinds(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clearHealthProxyEnv(t)
	families := map[string][]string{
		FamilyClaude: {"claude"},
		FamilyGPT:    {"codex"},
		FamilyGemini: {"gemini", "gemini-interactions", "vertex", "antigravity", "google-ultra"},
	}
	for family, providers := range families {
		for _, provider := range providers {
			t.Run(family+"/"+provider, func(t *testing.T) {
				m := newHealthTestManager(t, nil)
				registerHealthAuth(t, m, activeHealthAuth("a", provider, now))
				got := m.FamilyHealth(context.Background(), family, now, nil, nil)
				if !got.Healthy || got.Reason != "" || got.RecordNotSaved {
					t.Fatalf("health = %+v, want healthy", got)
				}
			})
		}
	}
	for _, provider := range []string{"aistudio", "xai", "kimi", "meta", "openai-compatibility"} {
		t.Run("ignored/"+provider, func(t *testing.T) {
			m := newHealthTestManager(t, nil)
			registerHealthAuth(t, m, activeHealthAuth("ignored", provider, now))
			for _, family := range []string{FamilyClaude, FamilyGPT, FamilyGemini} {
				got := m.FamilyHealth(context.Background(), family, now, nil, nil)
				if got.Healthy || got.Reason != HealthReasonNoAccount {
					t.Fatalf("%s health = %+v, want no_account", family, got)
				}
			}
		})
	}
	t.Run("disabled_api_key_is_visible", func(t *testing.T) {
		m := newHealthTestManager(t, nil)
		disabled := &Auth{
			ID:         "key-disabled",
			Provider:   "claude",
			Status:     StatusDisabled,
			Disabled:   true,
			Attributes: map[string]string{AttributeAPIKey: "sk-test"},
		}
		registerHealthAuth(t, m, disabled)
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, nil, nil)
		if got.Healthy || got.Reason != HealthReasonAccountDisabled {
			t.Fatalf("health = %+v, want account_disabled", got)
		}
	})
}

type familyHealthReasonCase struct {
	name   string
	family string
	setup  func(t *testing.T, now time.Time) (*Manager, *internalconfig.Config, *healthProbeStub)
	want   string
}

func runFamilyHealthReasonCases(t *testing.T, cases []familyHealthReasonCase) {
	t.Helper()
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearHealthProxyEnv(t)
			m, cfg, probe := tc.setup(t, now)
			family := tc.family
			if family == "" {
				family = FamilyClaude
			}
			got := m.FamilyHealth(context.Background(), family, now, cfg, probe)
			if got.Healthy || got.Reason != tc.want {
				t.Fatalf("health = %+v, want reason %q", got, tc.want)
			}
			if got.Family != family {
				t.Fatalf("family = %q, want %q", got.Family, family)
			}
		})
	}
}

func TestFamilyHealthReasonsCore(t *testing.T) {
	runFamilyHealthReasonCases(t, []familyHealthReasonCase{
		{
			name: "no_account", want: HealthReasonNoAccount,
			setup: func(t *testing.T, _ time.Time) (*Manager, *internalconfig.Config, *healthProbeStub) {
				return newHealthTestManager(t, nil), &internalconfig.Config{}, &healthProbeStub{}
			},
		},
		{
			name: "credential_save_failed", want: HealthReasonCredentialSaveFailed,
			setup: func(t *testing.T, now time.Time) (*Manager, *internalconfig.Config, *healthProbeStub) {
				m := newHealthTestManager(t, nil)
				a := activeHealthAuth("save", "claude", now)
				a.CredentialSaveFailed = true
				registerHealthAuth(t, m, a)
				return m, &internalconfig.Config{}, &healthProbeStub{}
			},
		},
		{
			name: "login_required", want: HealthReasonLoginRequired,
			setup: func(t *testing.T, now time.Time) (*Manager, *internalconfig.Config, *healthProbeStub) {
				m := newHealthTestManager(t, nil)
				a := activeHealthAuth("login", "claude", now)
				a.RequiresSignIn = true
				a.RefreshError = &Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: 400}
				a.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
				registerHealthAuth(t, m, a)
				return m, &internalconfig.Config{}, &healthProbeStub{}
			},
		},
		{
			name: "login_required_codex_outcome_unknown", family: FamilyGPT, want: HealthReasonLoginRequired,
			setup: func(t *testing.T, now time.Time) (*Manager, *internalconfig.Config, *healthProbeStub) {
				m := newHealthTestManager(t, nil)
				a := activeHealthAuth("codex-unknown", "codex", now)
				a.RequiresSignIn = true
				a.RefreshError = &Error{Code: "refresh_outcome_unknown", Message: "unknown", HTTPStatus: 503}
				a.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
				registerHealthAuth(t, m, a)
				return m, &internalconfig.Config{}, &healthProbeStub{}
			},
		},
	})
}

func TestFamilyHealthReasonsProxyAndCodes(t *testing.T) {
	runFamilyHealthReasonCases(t, []familyHealthReasonCase{
		{
			name: "proxy_not_configured", want: HealthReasonProxyNotConfigured,
			setup: func(t *testing.T, now time.Time) (*Manager, *internalconfig.Config, *healthProbeStub) {
				cfg := requireHealthProxy(t)
				m := newHealthTestManager(t, cfg)
				registerHealthAuth(t, m, activeHealthAuth("proxy-missing", "claude", now))
				return m, cfg, &healthProbeStub{}
			},
		},
		{
			name: "proxy_unreachable", want: HealthReasonProxyUnreachable,
			setup: func(t *testing.T, now time.Time) (*Manager, *internalconfig.Config, *healthProbeStub) {
				m := newHealthTestManager(t, nil)
				a := activeHealthAuth("proxy-down", "claude", now)
				a.ProxyURL = "http://proxy.example:18080"
				registerHealthAuth(t, m, a)
				return m, &internalconfig.Config{}, &healthProbeStub{}
			},
		},
		{
			name: "oauth_client_rejected", want: HealthReasonOAuthClientRejected,
			setup: func(t *testing.T, now time.Time) (*Manager, *internalconfig.Config, *healthProbeStub) {
				m := newHealthTestManager(t, nil)
				a := activeHealthAuth("app", "claude", now)
				a.RequiresSignIn = true
				a.RefreshError = &Error{Code: "invalid_client", Message: "invalid_client", HTTPStatus: 401}
				a.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
				registerHealthAuth(t, m, a)
				return m, &internalconfig.Config{}, &healthProbeStub{}
			},
		},
		{
			name: "account_disabled", want: HealthReasonAccountDisabled,
			setup: func(t *testing.T, now time.Time) (*Manager, *internalconfig.Config, *healthProbeStub) {
				m := newHealthTestManager(t, nil)
				a := activeHealthAuth("disabled", "claude", now)
				a.Disabled = true
				a.Status = StatusDisabled
				registerHealthAuth(t, m, a)
				return m, &internalconfig.Config{}, &healthProbeStub{}
			},
		},
	})
}

func TestFamilyHealthReasonPriority(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clearHealthProxyEnv(t)
	t.Run("credential_save_failed_before_login_required", func(t *testing.T) {
		m := newHealthTestManager(t, nil)
		save := activeHealthAuth("save", "claude", now)
		save.CredentialSaveFailed = true
		registerHealthAuth(t, m, save)
		login := activeHealthAuth("login", "claude", now)
		login.RequiresSignIn = true
		login.RefreshError = &Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: 400}
		login.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
		registerHealthAuth(t, m, login)
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, nil, nil)
		if got.Reason != HealthReasonCredentialSaveFailed {
			t.Fatalf("reason = %q, want credential_save_failed", got.Reason)
		}
	})
	t.Run("login_required_before_oauth_client_rejected_and_disabled", func(t *testing.T) {
		m := newHealthTestManager(t, nil)
		app := activeHealthAuth("app", "claude", now)
		app.RequiresSignIn = true
		app.RefreshError = &Error{Code: "invalid_client", Message: "invalid_client", HTTPStatus: 401}
		app.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
		registerHealthAuth(t, m, app)
		login := activeHealthAuth("login", "claude", now)
		login.RequiresSignIn = true
		login.RefreshError = &Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: 400}
		login.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
		registerHealthAuth(t, m, login)
		disabled := activeHealthAuth("disabled", "claude", now)
		disabled.Disabled = true
		disabled.Status = StatusDisabled
		registerHealthAuth(t, m, disabled)
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, nil, nil)
		if got.Reason != HealthReasonLoginRequired {
			t.Fatalf("reason = %q, want login_required", got.Reason)
		}
	})
	t.Run("proxy_unreachable_before_account_disabled", func(t *testing.T) {
		m := newHealthTestManager(t, nil)
		disabled := activeHealthAuth("disabled", "claude", now)
		disabled.Disabled = true
		disabled.Status = StatusDisabled
		registerHealthAuth(t, m, disabled)
		proxied := activeHealthAuth("proxied", "claude", now)
		proxied.ProxyURL = "http://proxy.example:18080"
		registerHealthAuth(t, m, proxied)
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, &internalconfig.Config{}, &healthProbeStub{})
		if got.Reason != HealthReasonProxyUnreachable {
			t.Fatalf("reason = %q, want proxy_unreachable", got.Reason)
		}
	})
}

func TestFamilyHealthOneGoodAccountKeepsFamilyHealthy(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	m := newHealthTestManager(t, nil)
	bad := activeHealthAuth("bad", "claude", now)
	bad.RequiresSignIn = true
	bad.RefreshError = &Error{Code: "invalid_grant", Message: "invalid_grant", HTTPStatus: 400}
	bad.Metadata["expired"] = now.Add(-time.Hour).UTC().Format(time.RFC3339)
	registerHealthAuth(t, m, bad)
	registerHealthAuth(t, m, activeHealthAuth("good", "claude", now))
	got := m.FamilyHealth(context.Background(), FamilyClaude, now, nil, nil)
	if !got.Healthy || got.Reason != "" {
		t.Fatalf("health = %+v, want healthy from remaining account", got)
	}
}

func TestFamilyHealthIgnoresQuotaAndTransientRefreshFailures(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		mutate func(*Auth, time.Time)
	}{
		{"quota", func(a *Auth, n time.Time) {
			a.Quota = QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: n.Add(time.Hour)}
		}},
		{"credential_quota", func(a *Auth, n time.Time) {
			a.Quota = QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: n.Add(time.Hour)}
		}},
		{"rate_limit_unavailable", func(a *Auth, n time.Time) {
			a.Unavailable = true
			a.NextRetryAfter = n.Add(time.Hour)
			a.LastError = &Error{Code: "rate_limit_exceeded", Message: "429", HTTPStatus: 429, Retryable: true}
		}},
		{"model_disabled", func(a *Auth, n time.Time) {
			a.ModelStates = map[string]*ModelState{"gemini-3-pro": {Status: StatusDisabled, UpdatedAt: n}}
		}},
		{"transient_refresh_failure", func(a *Auth, n time.Time) {
			a.Metadata["expired"] = n.Add(-time.Minute).UTC().Format(time.RFC3339)
			a.RefreshError = &Error{Code: "refresh_failed", Message: "temporary outage", HTTPStatus: 503, Retryable: true}
			a.NextRefreshAfter = n.Add(time.Minute)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newHealthTestManager(t, nil)
			a := activeHealthAuth("a", "claude", now)
			tc.mutate(a, now)
			registerHealthAuth(t, m, a)
			for _, at := range []time.Time{now, now.Add(5 * time.Minute)} {
				got := m.FamilyHealth(context.Background(), FamilyClaude, at, nil, nil)
				if !got.Healthy || got.Reason != "" {
					t.Fatalf("health at %s = %+v, want healthy", at, got)
				}
			}
		})
	}
}

func TestFamilyHealthProxyResolution(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	t.Run("auth_proxy_overrides_global", func(t *testing.T) {
		clearHealthProxyEnv(t)
		cfg := &internalconfig.Config{SDKConfig: internalconfig.SDKConfig{ProxyURL: "http://global.example:8082"}}
		m := newHealthTestManager(t, cfg)
		a := activeHealthAuth("a", "claude", now)
		a.ProxyURL = "http://auth.example:8081"
		registerHealthAuth(t, m, a)
		probe := &healthProbeStub{results: map[string]bool{"auth.example:8081": true}}
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, cfg, probe)
		if !got.Healthy {
			t.Fatalf("health = %+v, want healthy", got)
		}
		if calls := probe.Calls(); len(calls) != 1 || calls[0] != "auth.example:8081" {
			t.Fatalf("probe calls = %v, want auth proxy", calls)
		}
	})
	t.Run("global_proxy_and_default_port", func(t *testing.T) {
		clearHealthProxyEnv(t)
		cfg := &internalconfig.Config{SDKConfig: internalconfig.SDKConfig{ProxyURL: "https://global.example"}}
		m := newHealthTestManager(t, cfg)
		registerHealthAuth(t, m, activeHealthAuth("a", "claude", now))
		probe := &healthProbeStub{results: map[string]bool{"global.example:443": true}}
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, cfg, probe)
		if !got.Healthy {
			t.Fatalf("health = %+v, want healthy", got)
		}
		if calls := probe.Calls(); len(calls) != 1 || calls[0] != "global.example:443" {
			t.Fatalf("probe calls = %v, want global.example:443", calls)
		}
	})
	t.Run("direct_skips_probe", func(t *testing.T) {
		clearHealthProxyEnv(t)
		m := newHealthTestManager(t, nil)
		a := activeHealthAuth("a", "claude", now)
		a.ProxyURL = "direct"
		registerHealthAuth(t, m, a)
		probe := &healthProbeStub{results: map[string]bool{}}
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, &internalconfig.Config{}, probe)
		if !got.Healthy {
			t.Fatalf("health = %+v, want healthy", got)
		}
		if calls := probe.Calls(); len(calls) != 0 {
			t.Fatalf("probe calls = %v, want none for direct", calls)
		}
	})
}

func TestFamilyHealthProxyEnvironmentAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	t.Run("env_proxy_is_used", func(t *testing.T) {
		clearHealthProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "http://env-proxy.example:8080")
		t.Setenv("https_proxy", "http://env-proxy.example:8080")
		m := newHealthTestManager(t, nil)
		registerHealthAuth(t, m, activeHealthAuth("a", "antigravity", now))
		probe := &healthProbeStub{results: map[string]bool{"env-proxy.example:8080": true}}
		got := m.FamilyHealth(context.Background(), FamilyGemini, now, &internalconfig.Config{}, probe)
		if !got.Healthy {
			t.Fatalf("health = %+v, want healthy", got)
		}
		if calls := probe.Calls(); len(calls) != 1 || calls[0] != "env-proxy.example:8080" {
			t.Fatalf("probe calls = %v, want env proxy", calls)
		}
	})
	t.Run("env_proxy_is_ignored_like_the_claude_and_gpt_transports", func(t *testing.T) {
		clearHealthProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "http://env-proxy.example:8080")
		for provider, family := range map[string]string{"claude": FamilyClaude, "codex": FamilyGPT} {
			m := newHealthTestManager(t, nil)
			registerHealthAuth(t, m, activeHealthAuth("env-"+provider, provider, now))
			probe := &healthProbeStub{results: map[string]bool{}}
			got := m.FamilyHealth(context.Background(), family, now, &internalconfig.Config{}, probe)
			if calls := probe.Calls(); !got.Healthy || len(calls) != 0 {
				t.Fatalf("%s health = %+v, probe calls = %v, want healthy without a probe", provider, got, calls)
			}
		}
	})
	t.Run("malformed_proxy_is_unreachable_without_probe", func(t *testing.T) {
		clearHealthProxyEnv(t)
		m := newHealthTestManager(t, nil)
		a := activeHealthAuth("a", "claude", now)
		a.ProxyURL = "://broken"
		registerHealthAuth(t, m, a)
		probe := &healthProbeStub{results: map[string]bool{}}
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, &internalconfig.Config{}, probe)
		if got.Healthy || got.Reason != HealthReasonProxyUnreachable {
			t.Fatalf("health = %+v, want proxy_unreachable", got)
		}
		if calls := probe.Calls(); len(calls) != 0 {
			t.Fatalf("probe calls = %v, want none for malformed proxy", calls)
		}
	})
	t.Run("require_proxy_without_setting_is_not_configured", func(t *testing.T) {
		clearHealthProxyEnv(t)
		cfg := requireHealthProxy(t)
		m := newHealthTestManager(t, cfg)
		registerHealthAuth(t, m, activeHealthAuth("a", "claude", now))
		probe := &healthProbeStub{results: map[string]bool{}}
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, cfg, probe)
		if got.Healthy || got.Reason != HealthReasonProxyNotConfigured {
			t.Fatalf("health = %+v, want proxy_not_configured", got)
		}
		if calls := probe.Calls(); len(calls) != 0 {
			t.Fatalf("probe calls = %v, want none", calls)
		}
	})
	t.Run("explicit_direct_with_require_proxy_is_not_configured", func(t *testing.T) {
		clearHealthProxyEnv(t)
		cfg := requireHealthProxy(t)
		m := newHealthTestManager(t, cfg)
		a := activeHealthAuth("a", "claude", now)
		a.ProxyURL = "direct"
		registerHealthAuth(t, m, a)
		probe := &healthProbeStub{results: map[string]bool{}}
		got := m.FamilyHealth(context.Background(), FamilyClaude, now, cfg, probe)
		if got.Healthy || got.Reason != HealthReasonProxyNotConfigured {
			t.Fatalf("health = %+v, want proxy_not_configured", got)
		}
	})
}

func TestFamilyHealthChecksDifferentProxiesConcurrently(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clearHealthProxyEnv(t)
	m := newHealthTestManager(t, nil)
	for _, proxy := range []string{"http://proxy-a.example:18080", "http://proxy-b.example:18081"} {
		a := activeHealthAuth(proxy, "claude", now)
		a.ProxyURL = proxy
		registerHealthAuth(t, m, a)
	}
	entered := make(chan string, 2)
	release := make(chan struct{})
	var mu sync.Mutex
	current, peak := 0, 0
	probe := healthProbeFunc(func(ctx context.Context, address string) bool {
		mu.Lock()
		current++
		if current > peak {
			peak = current
		}
		mu.Unlock()
		entered <- address
		select {
		case <-release:
		case <-ctx.Done():
		}
		mu.Lock()
		current--
		mu.Unlock()
		return ctx.Err() == nil
	})
	go func() {
		<-entered
		<-entered
		close(release)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := m.FamilyHealth(ctx, FamilyClaude, now, &internalconfig.Config{}, probe)
	if !got.Healthy {
		t.Fatalf("health = %+v, want healthy", got)
	}
	mu.Lock()
	peakSeen := peak
	mu.Unlock()
	if peakSeen < 2 {
		t.Fatalf("peak concurrent proxy checks = %d, want 2", peakSeen)
	}
}

func TestFamilyHealthRecordNotSavedFlag(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	restore := refreshstate.SetHooksForTest(refreshstate.Hooks{
		Write: func(string, []byte, os.FileMode) error { return errors.New("disk full") },
		Wait:  func(context.Context, time.Duration) bool { return false },
	})
	defer restore()
	store := refreshstate.ForDir(dir)
	if errRecord := store.RecordRejected(refreshstate.FamilyClaude, "rt-pending", "invalid_grant", now); errRecord == nil {
		t.Fatal("RecordRejected succeeded with failing write hook")
	}
	if !store.Pending(refreshstate.FamilyClaude, "rt-pending") {
		t.Fatal("pending record not retained in memory")
	}
	m := newHealthTestManager(t, nil)
	a := &Auth{
		ID:       "pending",
		Provider: "claude",
		Status:   StatusActive,
		Attributes: map[string]string{
			AttributePath: filepath.Join(dir, "claude-pending.json"),
		},
		Metadata: map[string]any{
			"access_token":  "at",
			"refresh_token": "rt-pending",
			"email":         "pending@example.test",
			"expired":       now.Add(-time.Hour).UTC().Format(time.RFC3339),
		},
	}
	registerHealthAuth(t, m, a)
	got := m.FamilyHealth(context.Background(), FamilyClaude, now, nil, nil)
	if got.Reason != HealthReasonLoginRequired || !got.RecordNotSaved {
		t.Fatalf("health = %+v, want login_required with record_not_saved", got)
	}

	live := &Auth{
		ID:       "pending-live",
		Provider: "claude",
		Status:   StatusActive,
		Attributes: map[string]string{
			AttributePath: filepath.Join(dir, "claude-live.json"),
		},
		Metadata: map[string]any{
			"access_token":  "at-live",
			"refresh_token": "rt-pending",
			"email":         "live@example.test",
			"expired":       now.Add(time.Hour).UTC().Format(time.RFC3339),
		},
	}
	registerHealthAuth(t, m, live)
	got = m.FamilyHealth(context.Background(), FamilyClaude, now, nil, nil)
	if !got.Healthy || !got.RecordNotSaved {
		t.Fatalf("health with live token = %+v, want healthy with record_not_saved", got)
	}
}

// Antigravity requests insist on a refresh for the last minutes of the access
// token, so a refused login stops there and not at the expiry.
func TestFamilyHealthAntigravityRefreshWindow(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	refused := &Error{HTTPStatus: 400, Message: `token refresh failed with status 400: {"error":"invalid_grant"}`}
	lead := &internalconfig.Config{}
	lead.Antigravity.RefreshLead = "10m"
	for _, tc := range []struct {
		name    string
		left    time.Duration
		failure *Error
		cfg     *internalconfig.Config
		reason  string
	}{
		{"refused_inside_window", 3 * time.Minute, refused, nil, HealthReasonLoginRequired},
		{"refused_before_window", 6 * time.Minute, refused, nil, ""},
		{"refused_inside_configured_window", 6 * time.Minute, refused, lead, HealthReasonLoginRequired},
		{"unsaved_registration_inside_window", 3 * time.Minute, CredentialSaveFailedError(), nil, HealthReasonCredentialSaveFailed},
		{"refresh_due_inside_window", 3 * time.Minute, nil, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearHealthProxyEnv(t)
			m := newHealthTestManager(t, tc.cfg)
			a := activeHealthAuth("window", "antigravity", now)
			a.Metadata["expired"] = now.Add(tc.left).Format(time.RFC3339)
			if tc.failure != nil {
				ApplyCredentialRefreshFailure(a, tc.failure, now, RefreshFailureOptions{})
			}
			registerHealthAuth(t, m, a)
			got := m.FamilyHealth(context.Background(), FamilyGemini, now, tc.cfg, nil)
			if got.Reason != tc.reason || got.Healthy != (tc.reason == "") {
				t.Fatalf("health = %+v, want reason %q", got, tc.reason)
			}
		})
	}
}

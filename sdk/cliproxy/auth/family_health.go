package auth

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

const (
	FamilyClaude = "claude"
	FamilyGPT    = "gpt"
	FamilyGemini = "gemini"

	HealthReasonAccountLimitExceeded = "account_limit_exceeded"
	HealthReasonNoAccount            = "no_account"
	HealthReasonCredentialSaveFailed = "credential_save_failed"
	HealthReasonLoginRequired        = "login_required"
	HealthReasonProxyNotConfigured   = "proxy_not_configured"
	HealthReasonProxyUnreachable     = "proxy_unreachable"
	HealthReasonOAuthClientRejected  = "oauth_client_rejected"
	HealthReasonAccountDisabled      = "account_disabled"
)

// healthReasonRanks orders the reasons when accounts of one family differ.
var healthReasonRanks = map[string]int{
	HealthReasonAccountLimitExceeded: 1,
	HealthReasonNoAccount:            2,
	HealthReasonCredentialSaveFailed: 3,
	HealthReasonLoginRequired:        4,
	HealthReasonProxyNotConfigured:   5,
	HealthReasonProxyUnreachable:     6,
	HealthReasonOAuthClientRejected:  7,
	HealthReasonAccountDisabled:      8,
}

// FamilyHealth is the read-only health summary for one provider family.
type FamilyHealth struct {
	Family         string
	Healthy        bool
	Reason         string
	RecordNotSaved bool
}

// ProxyHealthProbe performs the TCP-only proxy reachability check.
type ProxyHealthProbe interface {
	Check(ctx context.Context, address string) bool
}

// ProxyURLFor resolves the account-specific proxy setting before the global
// fallback, matching the executor proxy priority after request overrides.
func ProxyURLFor(cfg *internalconfig.Config, auth *Auth) string {
	if auth != nil {
		if proxyURL := strings.TrimSpace(auth.ProxyURL); proxyURL != "" {
			return proxyURL
		}
	}
	if cfg != nil {
		return strings.TrimSpace(cfg.ProxyURL)
	}
	return ""
}

// FamilyHealth evaluates one family from the manager's current auth state,
// using cfg for the global proxy settings.
func (m *Manager) FamilyHealth(ctx context.Context, family string, now time.Time, cfg *internalconfig.Config, probe ProxyHealthProbe) FamilyHealth {
	if now.IsZero() {
		now = time.Now()
	}
	family = strings.ToLower(strings.TrimSpace(family))
	if m == nil {
		return FamilyHealth{Family: family, Reason: HealthReasonNoAccount}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	type accountState struct {
		usable  bool
		reason  string
		address string
	}
	var states []accountState
	addresses := make(map[string]struct{})
	recordNotSaved := false
	auths := m.List()
	if accountLimitExceededForFamily(auths, cfg, family) {
		for _, auth := range auths {
			if auth != nil && healthFamilyForProvider(auth.Provider) == family && authRecordNotSaved(auth) {
				recordNotSaved = true
				break
			}
		}
		return FamilyHealth{Family: family, Reason: HealthReasonAccountLimitExceeded, RecordNotSaved: recordNotSaved}
	}
	for _, auth := range auths {
		if auth == nil || healthFamilyForProvider(auth.Provider) != family {
			continue
		}
		if authRecordNotSaved(auth) {
			recordNotSaved = true
		}
		usable, reason := accountHealthForFamily(auth, now)
		state := accountState{usable: usable, reason: reason}
		if usable {
			address, proxyReason := resolveAccountProxy(cfg, auth)
			if proxyReason != "" {
				state.usable = false
				state.reason = proxyReason
			} else if address != "" {
				state.address = address
				addresses[address] = struct{}{}
			}
		}
		states = append(states, state)
	}
	if len(states) == 0 {
		return FamilyHealth{Family: family, Reason: HealthReasonNoAccount}
	}
	reachable := probeHealthAddresses(ctx, addresses, probe)
	healthy := false
	bestReason := ""
	for _, state := range states {
		if state.usable && state.address != "" && !reachable[state.address] {
			state.usable = false
			state.reason = HealthReasonProxyUnreachable
		}
		if state.usable {
			healthy = true
			continue
		}
		bestReason = earlierHealthReason(bestReason, state.reason)
	}
	if healthy {
		return FamilyHealth{Family: family, Healthy: true, RecordNotSaved: recordNotSaved}
	}
	return FamilyHealth{Family: family, Reason: bestReason, RecordNotSaved: recordNotSaved}
}

func earlierHealthReason(current, candidate string) string {
	if candidate == "" {
		return current
	}
	if current == "" || healthReasonRanks[candidate] < healthReasonRanks[current] {
		return candidate
	}
	return current
}

func probeHealthAddresses(ctx context.Context, addresses map[string]struct{}, probe ProxyHealthProbe) map[string]bool {
	reachable := make(map[string]bool, len(addresses))
	if len(addresses) == 0 {
		return reachable
	}
	if probe == nil {
		for address := range addresses {
			reachable[address] = true
		}
		return reachable
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for address := range addresses {
		address := address
		wg.Add(1)
		go func() {
			defer wg.Done()
			result := probe.Check(ctx, address)
			mu.Lock()
			reachable[address] = result
			mu.Unlock()
		}()
	}
	wg.Wait()
	return reachable
}

func healthFamilyForProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude":
		return FamilyClaude
	case "codex":
		return FamilyGPT
	case "antigravity", "google-ultra", "gemini", "gemini-interactions", "vertex":
		return FamilyGemini
	default:
		return ""
	}
}

func accountHealthForFamily(auth *Auth, now time.Time) (bool, string) {
	if auth == nil {
		return false, HealthReasonNoAccount
	}
	blocked, blockReason, _ := isAuthBlockedForModel(auth, "", now)
	if !blocked || blockReason == blockReasonCooldown {
		return true, ""
	}
	if auth.Disabled || auth.Status == StatusDisabled {
		return false, HealthReasonAccountDisabled
	}
	if credentialSaveFailedForAuth(auth, now) {
		return false, HealthReasonCredentialSaveFailed
	}
	if isOAuthClientRejectedAuth(auth) {
		return false, HealthReasonOAuthClientRejected
	}
	if requiresLoginForFamilyHealth(auth, now) {
		return false, HealthReasonLoginRequired
	}
	return true, ""
}

func isOAuthClientRejectedAuth(auth *Auth) bool {
	if auth == nil {
		return false
	}
	for _, errState := range []*Error{auth.RefreshError, auth.LastError} {
		if errState == nil {
			continue
		}
		if applicationRejectionCodes[normalizedRefreshCode(errState.Code)] {
			return true
		}
		if kind, _ := ClassifyRefreshRejection(auth.Provider, errState); kind == RefreshRejectionApplication {
			return true
		}
	}
	return false
}

func requiresLoginForFamilyHealth(auth *Auth, now time.Time) bool {
	if auth == nil {
		return false
	}
	if hasUnauthorizedAuthFailure(auth) || isLoginRejected(auth, now) {
		return true
	}
	if !auth.RequiresSignIn {
		return false
	}
	if !auth.HasValidAccessToken(now) {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(auth.Provider), "codex") &&
		auth.RefreshError != nil &&
		normalizedRefreshCode(auth.RefreshError.Code) == "refresh_outcome_unknown"
}

func authRecordNotSaved(auth *Auth) bool {
	if auth == nil {
		return false
	}
	family, ok := refreshstate.FamilyForProvider(auth.Provider)
	if !ok {
		return false
	}
	store := CredentialRefreshStateStore(auth)
	if store == nil {
		return false
	}
	tokens := []string{
		authRefreshToken(auth),
		strings.TrimSpace(auth.RejectedRefreshToken),
		strings.TrimSpace(auth.RejectedSIWCRefreshToken),
	}
	for _, token := range tokens {
		if token != "" && store.Pending(family, token) {
			return true
		}
	}
	return false
}

func resolveAccountProxy(cfg *internalconfig.Config, auth *Auth) (string, string) {
	raw := ProxyURLFor(cfg, auth)
	required := proxyutil.ProxyRequired() || (cfg != nil && cfg.RequireProxy)
	targetURL := providerHealthTargetURL(auth)
	if raw == "" {
		envProxy, errEnv := proxyutil.EnvProxyURLFor(targetURL)
		if errEnv != nil {
			if errors.Is(errEnv, proxyutil.ErrProxyRequired) {
				return "", HealthReasonProxyNotConfigured
			}
			return "", HealthReasonProxyUnreachable
		}
		raw = strings.TrimSpace(envProxy)
		if raw == "" {
			if required && !targetIsLoopback(targetURL) {
				return "", HealthReasonProxyNotConfigured
			}
			return "", ""
		}
	}
	setting, errParse := proxyutil.Parse(raw)
	if errParse != nil {
		if errors.Is(errParse, proxyutil.ErrProxyRequired) {
			return "", HealthReasonProxyNotConfigured
		}
		return "", HealthReasonProxyUnreachable
	}
	switch setting.Mode {
	case proxyutil.ModeDirect:
		if required {
			return "", HealthReasonProxyNotConfigured
		}
		return "", ""
	case proxyutil.ModeProxy:
		address, errAddress := proxyutil.DialAddress(raw)
		if errAddress != nil {
			return "", HealthReasonProxyUnreachable
		}
		return address, ""
	default:
		if required {
			return "", HealthReasonProxyNotConfigured
		}
		return "", ""
	}
}

func providerHealthTargetURL(auth *Auth) string {
	if auth != nil && auth.Attributes != nil {
		if base := strings.TrimSpace(auth.Attributes["base_url"]); base != "" {
			if parsed, errParse := url.Parse(base); errParse == nil && parsed.Hostname() != "" {
				return parsed.String()
			}
		}
	}
	provider := ""
	if auth != nil {
		provider = strings.ToLower(strings.TrimSpace(auth.Provider))
	}
	host := "generativelanguage.googleapis.com"
	switch provider {
	case "claude":
		host = "api.anthropic.com"
	case "codex":
		host = "chatgpt.com"
	case "antigravity":
		host = "cloudcode-pa.googleapis.com"
	case "vertex":
		host = "aiplatform.googleapis.com"
	}
	return "https://" + host + "/"
}

func targetIsLoopback(rawURL string) bool {
	parsed, errParse := url.Parse(strings.TrimSpace(rawURL))
	if errParse != nil || parsed == nil {
		return false
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

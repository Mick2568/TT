package auth

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// AccountLimitExceededCode marks a local 503 when a provider family is over
// its configured account limit.
const AccountLimitExceededCode = "account_limit_exceeded"

// AccountLimitExceededError reports the family-wide stop caused by too many
// configured accounts. It is never a login failure.
func AccountLimitExceededError() *Error {
	return &Error{
		Code:       AccountLimitExceededCode,
		Message:    "account limit exceeded for this provider; remove an existing account to resume service",
		HTTPStatus: http.StatusServiceUnavailable,
	}
}

// IsAccountLimitExceededError reports whether err carries account_limit_exceeded.
func IsAccountLimitExceededError(err error) bool {
	var authErr *Error
	return errors.As(err, &authErr) && authErr != nil && strings.EqualFold(strings.TrimSpace(authErr.Code), AccountLimitExceededCode)
}

type accountLimitConfigContextKey struct{}

// WithAccountLimitConfig attaches the current config to a login save so the
// shared store can enforce per-family account limits.
func WithAccountLimitConfig(ctx context.Context, cfg *internalconfig.Config) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return ctx
	}
	return context.WithValue(ctx, accountLimitConfigContextKey{}, cfg)
}

// AccountLimitConfigFromContext returns the config attached to a login save.
func AccountLimitConfigFromContext(ctx context.Context) *internalconfig.Config {
	if ctx == nil {
		return nil
	}
	cfg, _ := ctx.Value(accountLimitConfigContextKey{}).(*internalconfig.Config)
	return cfg
}

// AccountLimitForFamily returns the configured account limit; <= 0 means unlimited.
func AccountLimitForFamily(cfg *internalconfig.Config, family string) int {
	if cfg == nil {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(family)) {
	case FamilyClaude:
		if cfg.ClaudeAccountLimit > 0 {
			return cfg.ClaudeAccountLimit
		}
	case FamilyGPT:
		if cfg.GPTAccountLimit > 0 {
			return cfg.GPTAccountLimit
		}
	case FamilyGemini:
		if cfg.GeminiAccountLimit > 0 {
			return cfg.GeminiAccountLimit
		}
	}
	return 0
}

// AccountLimitForAuth returns the configured limit for auth's provider family.
func AccountLimitForAuth(cfg *internalconfig.Config, auth *Auth) int {
	if auth == nil {
		return 0
	}
	return AccountLimitForFamily(cfg, healthFamilyForProvider(auth.Provider))
}

func normalizeLimitBaseURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func firstNonEmptyLimitValue(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func metadataLimitString(auth *Auth, keys ...string) string {
	if auth == nil || auth.Metadata == nil {
		return ""
	}
	for _, key := range keys {
		if value, ok := auth.Metadata[key].(string); ok {
			if trimmed := strings.TrimSpace(value); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func attributeLimitString(auth *Auth, keys ...string) string {
	if auth == nil || auth.Attributes == nil {
		return ""
	}
	for _, key := range keys {
		if trimmed := strings.TrimSpace(auth.Attributes[key]); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func codexLimitClaims(auth *Auth, allowStorage bool) *codex.JWTClaims {
	tokens := []string{metadataLimitString(auth, "id_token")}
	if auth != nil && auth.Metadata != nil {
		if siwc, ok := auth.Metadata["siwc"].(map[string]any); ok {
			if raw, okStr := siwc["id_token"].(string); okStr {
				tokens = append(tokens, strings.TrimSpace(raw))
			}
		}
	}
	if allowStorage && auth != nil {
		if storage, ok := auth.Storage.(*codex.CodexTokenStorage); ok && storage != nil {
			tokens = append(tokens, strings.TrimSpace(storage.IDToken), strings.TrimSpace(storage.AccessToken))
		}
	}
	for _, token := range tokens {
		if token == "" {
			continue
		}
		if claims, err := codex.ParseJWTToken(token); err == nil && claims != nil {
			return claims
		}
	}
	return nil
}

func storageLimitString(auth *Auth, fields ...string) string {
	if auth == nil || auth.Storage == nil {
		return ""
	}
	value := reflect.ValueOf(auth.Storage)
	for value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return ""
		}
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return ""
	}
	for _, name := range fields {
		field := value.FieldByName(name)
		if field.IsValid() && field.Kind() == reflect.String {
			if trimmed := strings.TrimSpace(field.String()); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func apiKeyIdentity(auth *Auth, family string) (string, bool) {
	key := firstNonEmptyLimitValue(attributeLimitString(auth, AttributeAPIKey), metadataLimitString(auth, "api_key"))
	if key == "" {
		return "", false
	}
	base := firstNonEmptyLimitValue(
		attributeLimitString(auth, "base_url", "base-url"),
		metadataLimitString(auth, "base_url", "base-url"),
	)
	return "apikey|" + family + "|" + key + "|" + normalizeLimitBaseURL(base), true
}

func isAPIKeyLimitAuth(auth *Auth) bool {
	if auth == nil {
		return false
	}
	if auth.AuthKind() == AuthKindAPIKey {
		return true
	}
	return firstNonEmptyLimitValue(attributeLimitString(auth, AttributeAPIKey), metadataLimitString(auth, "api_key")) != ""
}

func loginAccountIdentity(auth *Auth, family string, allowStorage bool) (string, bool) {
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	switch provider {
	case "claude":
		return claudeLoginIdentity(auth, allowStorage)
	case "codex":
		return codexLoginIdentity(auth, allowStorage)
	case "antigravity", "google-ultra", "vertex":
		return googleLoginIdentity(auth, provider, allowStorage)
	default:
		account := firstNonEmptyLimitValue(metadataLimitString(auth, "account_id"), attributeLimitString(auth, "account_id"))
		if account == "" || family == "" {
			return "", false
		}
		return provider + "|" + account, true
	}
}

func claudeLoginIdentity(auth *Auth, allowStorage bool) (string, bool) {
	organization := firstNonEmptyLimitValue(
		metadataLimitString(auth, "organization_uuid", "organization_id"),
		attributeLimitString(auth, "organization_uuid", "organization_id"),
	)
	account := firstNonEmptyLimitValue(
		metadataLimitString(auth, "account_uuid", "account_id"),
		attributeLimitString(auth, "account_uuid", "account_id"),
	)
	if allowStorage {
		organization = firstNonEmptyLimitValue(organization, storageLimitString(auth, "OrganizationUUID"))
		account = firstNonEmptyLimitValue(account, storageLimitString(auth, "AccountUUID"))
	}
	if organization == "" || account == "" {
		return "", false
	}
	return "claude|" + organization + "|" + account, true
}

func codexLoginIdentity(auth *Auth, allowStorage bool) (string, bool) {
	workspace := firstNonEmptyLimitValue(metadataLimitString(auth, "account_id"), attributeLimitString(auth, "account_id"))
	if allowStorage {
		if storage, ok := auth.Storage.(*codex.CodexTokenStorage); ok && storage != nil {
			workspace = firstNonEmptyLimitValue(workspace, storage.AccountID)
		}
	}
	claims := codexLimitClaims(auth, allowStorage)
	if workspace == "" && claims != nil {
		workspace = strings.TrimSpace(claims.CodexAuthInfo.ChatgptAccountID)
	}
	user := ""
	if claims != nil {
		user = firstNonEmptyLimitValue(claims.CodexAuthInfo.ChatgptUserID, claims.CodexAuthInfo.UserID, claims.Sub)
	}
	if workspace == "" || user == "" {
		return "", false
	}
	return "codex|" + workspace + "|" + user, true
}

func googleLoginIdentity(auth *Auth, provider string, allowStorage bool) (string, bool) {
	switch provider {
	case "antigravity":
		binding := firstNonEmptyLimitValue(
			metadataLimitString(auth, "antigravity_account_binding"),
			attributeLimitString(auth, "antigravity_account_binding"),
			metadataLimitString(auth, "account_id"),
			attributeLimitString(auth, "account_id"),
		)
		if binding == "" {
			return "", false
		}
		return "antigravity|" + binding, true
	case "google-ultra":
		account := firstNonEmptyLimitValue(metadataLimitString(auth, "account_id", "sub"), attributeLimitString(auth, "account_id", "sub"))
		if allowStorage {
			account = firstNonEmptyLimitValue(account, storageLimitString(auth, "AccountID"))
		}
		if account == "" {
			return "", false
		}
		return "google-ultra|" + account, true
	default:
		email := firstNonEmptyLimitValue(metadataLimitString(auth, "email"), attributeLimitString(auth, "email"))
		if email == "" && auth.Metadata != nil {
			if sa, ok := auth.Metadata["service_account"].(map[string]any); ok {
				if raw, okStr := sa["client_email"].(string); okStr {
					email = strings.TrimSpace(raw)
				}
			}
		}
		if allowStorage {
			email = firstNonEmptyLimitValue(email, storageLimitString(auth, "Email"))
		}
		if email == "" {
			return "", false
		}
		return "vertex|" + strings.ToLower(email), true
	}
}

func accountIdentityKey(auth *Auth, family string, allowStorage bool) (string, bool) {
	if auth == nil || family == "" {
		return "", false
	}
	if IsPluginVirtualAuth(auth) {
		source := firstNonEmptyLimitValue(
			attributeLimitString(auth, AttributeVirtualSource),
			attributeLimitString(auth, AttributePath, AttributeSource),
			auth.FileName, auth.ID,
		)
		if source == "" {
			return "", false
		}
		return "virtual|" + source, true
	}
	if isAPIKeyLimitAuth(auth) {
		return apiKeyIdentity(auth, family)
	}
	return loginAccountIdentity(auth, family, allowStorage)
}

func unknownAccountKey(auth *Auth, family string) string {
	source := firstNonEmptyLimitValue(
		attributeLimitString(auth, AttributeVirtualSource),
		attributeLimitString(auth, AttributePath, AttributeSource),
		auth.FileName, auth.ID,
	)
	if source == "" {
		source = metadataLimitString(auth, "email", "account_id", "sub")
	}
	return "unknown|" + family + "|" + source
}

func addConfigKeyIdentity(set map[string]struct{}, family, key, baseURL string) {
	key = strings.TrimSpace(key)
	baseURL = normalizeLimitBaseURL(baseURL)
	if key == "" && baseURL == "" {
		return
	}
	set["apikey|"+family+"|"+key+"|"+baseURL] = struct{}{}
}

func addConfigKeyIdentities(set map[string]struct{}, cfg *internalconfig.Config, family string) {
	if cfg == nil {
		return
	}
	switch family {
	case FamilyClaude:
		for _, entry := range cfg.ClaudeKey {
			addConfigKeyIdentity(set, family, entry.APIKey, entry.BaseURL)
		}
	case FamilyGPT:
		for _, entry := range cfg.CodexKey {
			addConfigKeyIdentity(set, family, entry.APIKey, entry.BaseURL)
		}
	case FamilyGemini:
		for _, entry := range cfg.GeminiKey {
			addConfigKeyIdentity(set, family, entry.APIKey, entry.BaseURL)
		}
		for _, entry := range cfg.InteractionsKey {
			addConfigKeyIdentity(set, family, entry.APIKey, entry.BaseURL)
		}
		for _, entry := range cfg.VertexCompatAPIKey {
			addConfigKeyIdentity(set, family, entry.APIKey, entry.BaseURL)
		}
	}
}

func familyAccountIdentitySet(auths []*Auth, cfg *internalconfig.Config, family string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, auth := range auths {
		if auth == nil || healthFamilyForProvider(auth.Provider) != family {
			continue
		}
		if IsConfigAPIKeyAuth(auth) {
			continue
		}
		key, ok := accountIdentityKey(auth, family, false)
		if !ok || key == "" {
			key = unknownAccountKey(auth, family)
		}
		set[key] = struct{}{}
	}
	addConfigKeyIdentities(set, cfg, family)
	return set
}

// CountFamilyAccounts counts distinct accounts of one family using the shared
// identity rules: login accounts (including disabled/requires-login) plus API keys.
func CountFamilyAccounts(auths []*Auth, cfg *internalconfig.Config, family string) int {
	family = strings.ToLower(strings.TrimSpace(family))
	if family == "" {
		return 0
	}
	return len(familyAccountIdentitySet(auths, cfg, family))
}

func accountLimitLoginError(family string) *Error {
	return &Error{
		Code:       AccountLimitExceededCode,
		Message:    fmt.Sprintf("account limit reached for %s; remove an existing account first", family),
		HTTPStatus: http.StatusServiceUnavailable,
	}
}

// withStoredMetadata adds the fields a plugin login keeps only in its raw storage.
func withStoredMetadata(auth *Auth) *Auth {
	storage, ok := auth.Storage.(interface{ RawJSON() []byte })
	if !ok {
		return auth
	}
	var stored map[string]any
	if errUnmarshal := json.Unmarshal(storage.RawJSON(), &stored); errUnmarshal != nil || stored == nil {
		return auth
	}
	merged := auth.Clone()
	maps.Copy(stored, merged.Metadata)
	merged.Metadata = stored
	return merged
}

// CheckLoginAccountLimit rejects a login that would add a new account to a
// family already at its configured limit. The same account may always re-login.
func CheckLoginAccountLimit(existing []*Auth, cfg *internalconfig.Config, candidate *Auth) error {
	if candidate == nil || cfg == nil {
		return nil
	}
	family := healthFamilyForProvider(candidate.Provider)
	if family == "" {
		return nil
	}
	limit := AccountLimitForFamily(cfg, family)
	if limit <= 0 {
		return nil
	}
	set := familyAccountIdentitySet(existing, cfg, family)
	if candidateKey, ok := accountIdentityKey(withStoredMetadata(candidate), family, true); ok && candidateKey != "" {
		if _, exists := set[candidateKey]; exists {
			return nil
		}
	}
	if len(set) < limit {
		return nil
	}
	return accountLimitLoginError(family)
}

// CheckConfigAccountLimitChange rejects management config changes that add a
// new account beyond a family limit. Limit edits and removals stay allowed.
func CheckConfigAccountLimitChange(existing []*Auth, oldCfg, newCfg *internalconfig.Config) error {
	if newCfg == nil {
		return nil
	}
	for _, family := range []string{FamilyClaude, FamilyGPT, FamilyGemini} {
		limit := AccountLimitForFamily(newCfg, family)
		if limit <= 0 {
			continue
		}
		newSet := familyAccountIdentitySet(existing, newCfg, family)
		if len(newSet) <= limit {
			continue
		}
		oldSet := familyAccountIdentitySet(existing, oldCfg, family)
		if len(newSet) > len(oldSet) {
			return accountLimitLoginError(family)
		}
	}
	return nil
}

func accountLimitExceededForFamily(auths []*Auth, cfg *internalconfig.Config, family string) bool {
	limit := AccountLimitForFamily(cfg, family)
	if limit <= 0 {
		return false
	}
	return CountFamilyAccounts(auths, cfg, family) > limit
}

func (m *Manager) normalizeProvidersForExecution(providers []string) ([]string, error) {
	normalized := m.normalizeProviders(providers)
	if len(normalized) == 0 {
		return nil, &Error{Code: "provider_not_found", Message: "no provider supplied"}
	}
	return m.filterProvidersByAccountLimit(normalized)
}

func (m *Manager) filterProvidersByAccountLimit(providers []string) ([]string, error) {
	if m == nil || len(providers) == 0 {
		return providers, nil
	}
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil || (cfg.ClaudeAccountLimit <= 0 && cfg.GPTAccountLimit <= 0 && cfg.GeminiAccountLimit <= 0) {
		return providers, nil
	}
	var auths []*Auth
	loaded := false
	counts := make(map[string]int)
	droppedFamily := ""
	out := make([]string, 0, len(providers))
	for _, provider := range providers {
		family := healthFamilyForProvider(provider)
		if family == "" {
			out = append(out, provider)
			continue
		}
		limit := AccountLimitForFamily(cfg, family)
		if limit <= 0 {
			out = append(out, provider)
			continue
		}
		count, ok := counts[family]
		if !ok {
			if !loaded {
				auths = m.List()
				loaded = true
			}
			count = CountFamilyAccounts(auths, cfg, family)
			counts[family] = count
		}
		if count > limit {
			if droppedFamily == "" {
				droppedFamily = family
			}
			continue
		}
		out = append(out, provider)
	}
	if len(out) == 0 && droppedFamily != "" {
		return nil, AccountLimitExceededError()
	}
	return out, nil
}

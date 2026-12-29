package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
)

// RefreshRejectionKind classifies a refresh failure for the managed refresh
// providers. Only credential rejections are persisted.
type RefreshRejectionKind int

const (
	RefreshRejectionNone RefreshRejectionKind = iota
	RefreshRejectionCredential
	RefreshRejectionApplication
)

// ErrRefreshStateUnreadable means the rejection journal could not be read.
// Callers must not send a refresh and must not record a rejection. It stops an
// expired login just like a record that cannot be written.
var ErrRefreshStateUnreadable error = &Error{
	Code:       "credential_save_failed",
	Message:    "credential refresh state unreadable; retrying",
	HTTPStatus: http.StatusServiceUnavailable,
	Retryable:  true,
}

// ErrRefreshActive means another caller is refreshing the same grant right now.
// It is neither a rejection nor a save failure.
var ErrRefreshActive = refreshstate.ErrRefreshActive

// CredentialSaveFailedError reports that a refreshed credential could not be
// persisted. It is a local, retryable 503 and never a login rejection.
func CredentialSaveFailedError() *Error {
	return &Error{
		Code:       "credential_save_failed",
		Message:    "refreshed credential could not be saved; retrying",
		HTTPStatus: http.StatusServiceUnavailable,
		Retryable:  true,
	}
}

// IsCredentialSaveFailedError reports whether err carries the local
// credential_save_failed code. An outer error with its own status, such as a
// quota cooldown that mentions the last failure, keeps its own reason.
func IsCredentialSaveFailedError(err error) bool {
	if status := statusCodeFromError(err); status != 0 && status != http.StatusServiceUnavailable {
		return false
	}
	var authErr *Error
	return errors.As(err, &authErr) && authErr != nil && strings.EqualFold(strings.TrimSpace(authErr.Code), "credential_save_failed")
}

func credentialSaveFailedForAuth(auth *Auth, now time.Time, policy RefreshPolicy) bool {
	if auth == nil || auth.Disabled || auth.Status == StatusDisabled {
		return false
	}
	if auth.CredentialSaveFailed {
		return true
	}
	if policy.accessTokenServes(auth, now) {
		return false
	}
	if auth.LastError != nil && strings.EqualFold(strings.TrimSpace(auth.LastError.Code), "credential_save_failed") {
		return true
	}
	return auth.RefreshError != nil && strings.EqualFold(strings.TrimSpace(auth.RefreshError.Code), "credential_save_failed")
}

func refreshInProgressBlocks(provider string) bool {
	return strings.EqualFold(strings.TrimSpace(provider), "claude")
}

func isLoginRejectionCode(code string) bool {
	return refreshstate.IsAllowedCode(code)
}

var (
	applicationRejectionCodes = map[string]bool{
		"invalid_client":      true,
		"unauthorized_client": true,
	}
	nonRejectionRefreshCodes = map[string]bool{
		"account_on_hold":         true,
		"tos_violation":           true,
		"validation_required":     true,
		"refresh_outcome_unknown": true,
		"refresh_failed":          true,
	}
)

func managedRefreshProvider(provider string) bool {
	_, ok := refreshstate.FamilyForProvider(provider)
	return ok
}

func normalizedRefreshCode(code string) string {
	return strings.ToLower(strings.TrimSpace(code))
}

func storedRejectionCode(code string, status int) string {
	code = normalizedRefreshCode(code)
	if refreshstate.IsAllowedCode(code) {
		return code
	}
	if status == http.StatusUnauthorized {
		return "unauthorized"
	}
	return "invalid_grant"
}

// RefreshRejectionCode returns a persisted whitelist code when err is an
// explicit provider refusal of this refresh grant.
func RefreshRejectionCode(provider string, err error) (string, bool) {
	kind, code := ClassifyRefreshRejection(provider, err)
	return code, kind == RefreshRejectionCredential
}

// ClassifyRefreshRejection is the single classifier shared by the refresh
// journal writers and the manager's terminal-refresh handling.
func ClassifyRefreshRejection(provider string, err error) (RefreshRejectionKind, string) {
	if err == nil || !managedRefreshProvider(provider) || codex.IsRefreshPreSendError(err) {
		return RefreshRejectionNone, ""
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return RefreshRejectionNone, ""
	}
	if _, ok := unwrapPreFlightContextError(err); ok {
		return RefreshRejectionNone, ""
	}
	type localRefreshError interface{ IsLocalRefreshError() bool }
	var local localRefreshError
	if errors.As(err, &local) && local != nil && local.IsLocalRefreshError() {
		return RefreshRejectionNone, ""
	}
	var terminal antigravity.TerminalOAuthGrantError
	if errors.As(err, &terminal) {
		code := normalizedRefreshCode(string(terminal))
		if applicationRejectionCodes[code] {
			return RefreshRejectionApplication, code
		}
		if code == "" || nonRejectionRefreshCodes[code] {
			return RefreshRejectionNone, ""
		}
		if isLoginRejectionCode(code) {
			return RefreshRejectionCredential, storedRejectionCode(code, http.StatusUnauthorized)
		}
	}
	status := statusCodeFromError(err)
	if status == 0 {
		status = refreshStatusFromMessage(err.Error())
	}
	if status != 0 && status != http.StatusBadRequest && status != http.StatusUnauthorized && status != http.StatusForbidden {
		return RefreshRejectionNone, ""
	}
	body := extractErrorBody(err)
	if body == "" {
		body = err.Error()
	}
	code, structured := structuredRefreshCodeFor(provider, err)
	if !structured && (status == 0 || status == http.StatusBadRequest) {
		code = leadingRefreshCode(err.Error())
	}
	if isNonRejectionRefreshFailure(err, status, code, body) {
		return RefreshRejectionNone, ""
	}
	if applicationRejectionCodes[code] {
		return RefreshRejectionApplication, code
	}
	if isLoginRejectionCode(code) {
		return RefreshRejectionCredential, storedRejectionCode(code, status)
	}
	// A structured 401 refuses this login even when its code is not a listed one.
	if structured && status == http.StatusUnauthorized {
		return RefreshRejectionCredential, "unauthorized"
	}
	return RefreshRejectionNone, ""
}

func refreshStatusFromMessage(message string) int {
	lower := strings.ToLower(message)
	const marker = "failed with status "
	idx := strings.Index(lower, marker)
	if idx < 0 {
		return 0
	}
	rest := lower[idx+len(marker):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 || end >= len(rest) || rest[end] != ':' {
		return 0
	}
	status, errAtoi := strconv.Atoi(rest[:end])
	if errAtoi != nil || status < 100 || status > 599 {
		return 0
	}
	return status
}

func managedProviderAnswer(message string) string {
	message = strings.TrimSpace(message)
	for {
		lower := strings.ToLower(message)
		const attemptsPrefix = "token refresh failed after "
		if !strings.HasPrefix(lower, attemptsPrefix) {
			break
		}
		idx := strings.Index(message, ": ")
		if idx < 0 {
			break
		}
		header := lower[:idx]
		if !strings.HasSuffix(header, " attempt") && !strings.HasSuffix(header, " attempts") {
			break
		}
		message = strings.TrimSpace(message[idx+2:])
	}
	return providerAnswer(message)
}

// refreshErrorCodeFromBody returns the provider's structured error code when
// the body contains one, including codes outside the rejection whitelist.
func refreshErrorCodeFromBody(body string) (string, bool) {
	answer := managedProviderAnswer(body)
	if answer == "" || !ojson.Valid(answer) {
		return "", false
	}
	code := ""
	for _, path := range []string{"error", "error.code", "error.type", "error.status", "code", "type", "status"} {
		node := ojson.Get(answer, path)
		if !node.Exists() || node.Type != ojson.String {
			continue
		}
		candidate := normalizedRefreshCode(node.String())
		if candidate == "" {
			continue
		}
		code = candidate
		break
	}
	if code == "" {
		return "", false
	}
	if code == "invalid_grant" {
		subtype := normalizedRefreshCode(ojson.Get(answer, "error_subtype").String())
		if subtype == "" {
			subtype = normalizedRefreshCode(ojson.Get(answer, "error.error_subtype").String())
		}
		if subtype == "invalid_rapt" {
			return "invalid_rapt", true
		}
	}
	return code, true
}

func structuredRefreshCodeFor(provider string, err error) (string, bool) {
	if err == nil || !managedRefreshProvider(provider) {
		return "", false
	}
	var terminal antigravity.TerminalOAuthGrantError
	if errors.As(err, &terminal) {
		if code := normalizedRefreshCode(string(terminal)); code != "" {
			return code, true
		}
	}
	rawCode := normalizedRefreshCode(errorCodeFromError(err))
	if rawCode == antigravityTerminalOAuthGrantCode {
		body := extractErrorBody(err)
		if body == "" {
			body = err.Error()
		}
		if code := underlyingAntigravityTerminalCode(body); code != "" {
			return code, true
		}
		return rawCode, true
	}
	if rawCode != "" {
		return rawCode, true
	}
	body := extractErrorBody(err)
	if body == "" {
		body = err.Error()
	}
	if code, ok := refreshErrorCodeFromBody(body); ok {
		return code, true
	}
	return "", false
}

func underlyingAntigravityTerminalCode(text string) string {
	trimmed := strings.TrimSpace(text)
	prefix := antigravityTerminalOAuthGrantCode + ":"
	for strings.HasPrefix(strings.ToLower(trimmed), prefix) {
		trimmed = strings.TrimSpace(trimmed[len(prefix):])
	}
	return leadingRefreshCode(trimmed)
}

func isManagedInvalidGrantRefreshError(provider string, err error) bool {
	if !managedRefreshProvider(provider) {
		return isInvalidGrantRefreshError(err)
	}
	if code, structured := structuredRefreshCodeFor(provider, err); structured {
		return normalizedRefreshCode(code) == "invalid_grant"
	}
	return isInvalidGrantRefreshError(err)
}

func leadingRefreshCode(text string) string {
	lower := strings.ToLower(strings.TrimSpace(text))
	for _, code := range []string{"invalid_grant", "invalid_rapt", "token_revoked", "refresh_token_revoked", "refresh_token_expired", "refresh_token_invalidated", "refresh_token_reused", "invalid_client", "unauthorized_client"} {
		if !strings.HasPrefix(lower, code) {
			continue
		}
		rest := lower[len(code):]
		if rest == "" || strings.HasPrefix(rest, ":") || strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, "\t") || strings.HasPrefix(rest, "\n") {
			return code
		}
	}
	return ""
}

func isNonRejectionRefreshFailure(err error, status int, code, body string) bool {
	if nonRejectionRefreshCodes[code] {
		return true
	}
	if strings.EqualFold(code, "account_on_hold") || IsClaudeAccountOnHoldOAuthBody(body) || IsClaudeAccountOnHoldOAuthBody(err.Error()) {
		return true
	}
	type accountOnHoldMarker interface{ IsAccountOnHold() bool }
	var hold accountOnHoldMarker
	if errors.As(err, &hold) && hold != nil && hold.IsAccountOnHold() {
		return true
	}
	if isTypedValidationRequiredError(err) {
		return true
	}
	type tosMarker interface{ IsTerminalTOSViolation() bool }
	var marker tosMarker
	if errors.As(err, &marker) && marker != nil && marker.IsTerminalTOSViolation() {
		return true
	}
	if isStructuredAntigravityTOSPayload(status, body) || isStructuredAntigravityTOSPayload(status, err.Error()) {
		return true
	}
	return false
}

type recordedRefreshRejectionError struct {
	provider string
	code     string
}

// RecordedRefreshRejectionError returns an error with the same refusal
// classification as the recorded provider rejection.
func RecordedRefreshRejectionError(provider, code string) error {
	return &recordedRefreshRejectionError{provider: strings.ToLower(strings.TrimSpace(provider)), code: storedRejectionCode(code, http.StatusBadRequest)}
}

func (e *recordedRefreshRejectionError) Error() string {
	if e == nil {
		return ""
	}
	if e.provider == "antigravity" {
		return e.code
	}
	return fmt.Sprintf(`{"error":%q}`, e.code)
}

func (e *recordedRefreshRejectionError) ErrorCode() string {
	if e == nil {
		return ""
	}
	return e.code
}

func (e *recordedRefreshRejectionError) StatusCode() int {
	if e == nil {
		return 0
	}
	if e.provider == "antigravity" || e.code == "unauthorized" {
		return http.StatusUnauthorized
	}
	return http.StatusBadRequest
}

func (e *recordedRefreshRejectionError) Unwrap() error {
	if e == nil || e.provider != "antigravity" {
		return nil
	}
	return antigravity.TerminalOAuthGrantError(e.code)
}

// AuthRefreshStateDir resolves the credential folder holding .refresh-state.
func AuthRefreshStateDir(auth *Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Attributes != nil {
		if backend := strings.TrimSpace(auth.Attributes[AttributeSourceBackend]); backend != "" && !strings.EqualFold(backend, AuthSourceFile) {
			return ""
		}
		path := strings.TrimSpace(auth.Attributes[AttributePath])
		if path == "" && auth.AuthSourceKind() == AuthSourceFile {
			candidate := strings.TrimSpace(auth.Attributes[AttributeSource])
			if candidate != "" && !strings.HasPrefix(strings.ToLower(candidate), AuthSourceConfig+":") {
				path = candidate
			}
		}
		if path != "" {
			if abs, errAbs := filepath.Abs(path); errAbs == nil {
				path = abs
			}
			return filepath.Dir(filepath.Clean(path))
		}
	}
	if fileName := strings.TrimSpace(auth.FileName); fileName != "" && filepath.IsAbs(fileName) {
		return filepath.Dir(filepath.Clean(fileName))
	}
	return ""
}

// CredentialRefreshStateStore returns the shared store for the credential.
func CredentialRefreshStateStore(auth *Auth) *refreshstate.Store {
	if dir := AuthRefreshStateDir(auth); dir != "" {
		return refreshstate.ForDir(dir)
	}
	scope := ""
	if auth != nil {
		scope = strings.TrimSpace(auth.ID)
	}
	return refreshstate.ForMemory(scope)
}

// CheckCredentialRefreshStateFor blocks a refresh when the grant is recorded
// rejected or rotated, when a Claude refresh was left in progress, when a
// refreshed credential is still unsaved, or when the record cannot be read.
func CheckCredentialRefreshStateFor(provider string, auth *Auth, refreshToken string) error {
	if auth != nil && auth.CredentialSaveFailed {
		return CredentialSaveFailedError()
	}
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	result := CredentialRefreshStateStore(auth).Check(family, refreshToken)
	switch result.Status {
	case refreshstate.StatusRejected:
		return RecordedRefreshRejectionError(provider, result.Code)
	case refreshstate.StatusRotated:
		return RecordedRefreshRejectionError(provider, "invalid_grant")
	case refreshstate.StatusRefreshing:
		if !refreshInProgressBlocks(provider) {
			return nil
		}
		if result.Active {
			return ErrRefreshActive
		}
		return RecordedRefreshRejectionError(provider, "invalid_grant")
	case refreshstate.StatusUnreadable:
		return ErrRefreshStateUnreadable
	default:
		return nil
	}
}

// CheckCredentialRefreshState checks the credential's current refresh grant.
func CheckCredentialRefreshState(auth *Auth) error {
	if auth == nil {
		return nil
	}
	return CheckCredentialRefreshStateFor(auth.Provider, auth, authRefreshToken(auth))
}

// RecordCredentialRefreshRejectionFor persists an explicit rejection for the
// refresh grant that was sent.
func RecordCredentialRefreshRejectionFor(provider string, auth *Auth, refreshToken string, err error) bool {
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok || strings.TrimSpace(refreshToken) == "" {
		return false
	}
	if _, synthetic := errors.AsType[*recordedRefreshRejectionError](err); synthetic {
		return false
	}
	code, rejected := RefreshRejectionCode(provider, err)
	if !rejected {
		return false
	}
	_ = CredentialRefreshStateStore(auth).RecordRejected(family, refreshToken, code, time.Now())
	return true
}

// ClearCredentialRefreshStateFor removes the record for one refresh grant.
func ClearCredentialRefreshStateFor(provider string, auth *Auth, refreshToken string) {
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok || strings.TrimSpace(refreshToken) == "" {
		return
	}
	_ = CredentialRefreshStateStore(auth).Clear(family, refreshToken)
}

// RecordCredentialRefreshStartedFor registers an in-progress refresh for local
// file-backed credentials before the provider request is sent.
func RecordCredentialRefreshStartedFor(provider string, auth *Auth, refreshToken string) error {
	if auth == nil || AuthRefreshStateDir(auth) == "" {
		return nil
	}
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	return CredentialRefreshStateStore(auth).RecordRefreshing(family, refreshToken, time.Now())
}

// RecordCredentialRefreshRotatedFor marks the old refresh grant as rotated
// before the new credential is returned to the caller.
func RecordCredentialRefreshRotatedFor(provider string, auth *Auth, oldToken, newToken string) error {
	if auth == nil || AuthRefreshStateDir(auth) == "" {
		return nil
	}
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok || strings.TrimSpace(oldToken) == "" || strings.TrimSpace(newToken) == "" {
		return nil
	}
	next := refreshstate.Fingerprint(family, newToken)
	return CredentialRefreshStateStore(auth).RecordRotated(family, oldToken, next, time.Now())
}

// ClearCredentialRefreshInProgressFor withdraws an in-progress registration,
// leaving terminal rotated or rejected records untouched.
func ClearCredentialRefreshInProgressFor(provider string, auth *Auth, refreshToken string) error {
	if auth == nil || AuthRefreshStateDir(auth) == "" {
		return nil
	}
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	return CredentialRefreshStateStore(auth).ClearRefreshing(family, refreshToken)
}

// ClearCredentialRefreshState removes the record for the credential's current
// refresh grant after a successful login. Grants it replaced stay recorded, so
// an old copy of the login file is still not sent.
func ClearCredentialRefreshState(auth *Auth) {
	if auth == nil {
		return
	}
	ClearCredentialRefreshStateFor(auth.Provider, auth, authRefreshToken(auth))
}

// ClearDeletedCredentialRefreshState removes the record for a deleted
// credential together with the grants it replaced.
func ClearDeletedCredentialRefreshState(auth *Auth) {
	if auth == nil {
		return
	}
	family, ok := refreshstate.FamilyForProvider(auth.Provider)
	if token := authRefreshToken(auth); ok && token != "" {
		_ = CredentialRefreshStateStore(auth).ClearRelated(family, token)
	}
}

func refreshRejectionRecordStatus(auth *Auth) refreshstate.Status {
	if auth == nil {
		return refreshstate.StatusAbsent
	}
	family, ok := refreshstate.FamilyForProvider(auth.Provider)
	if !ok {
		return refreshstate.StatusAbsent
	}
	token := authRefreshToken(auth)
	if strings.TrimSpace(token) == "" {
		return refreshstate.StatusAbsent
	}
	return CredentialRefreshStateStore(auth).Check(family, token).Status
}

func keepSameRejectedRefresh(updated *Auth, sameRejected bool) bool {
	if !sameRejected || !managedRefreshProvider(updated.Provider) {
		return sameRejected
	}
	return refreshRejectionRecordStatus(updated) != refreshstate.StatusAbsent
}

// ApplyRecordedRefreshRejection applies the persisted rejection state to an
// auth record being registered, loaded or updated.
func ApplyRecordedRefreshRejection(auth *Auth, now time.Time) bool {
	if auth == nil {
		return false
	}
	provider := auth.Provider
	family, ok := refreshstate.FamilyForProvider(provider)
	if !ok {
		return false
	}
	token := authRefreshToken(auth)
	if strings.TrimSpace(token) == "" {
		return false
	}
	result := CredentialRefreshStateStore(auth).Check(family, token)
	switch result.Status {
	case refreshstate.StatusRejected:
		if auth.RequiresSignIn && auth.RejectedRefreshToken == token && auth.RefreshError != nil && isRefusedRefreshFor(auth.Provider, auth.RefreshError) {
			return false
		}
		ApplyCredentialRefreshFailure(auth, RecordedRefreshRejectionError(provider, result.Code), now, RefreshFailureOptions{})
		return true
	case refreshstate.StatusRotated:
		return applyRecordedRotationBlock(auth, provider, token, now)
	case refreshstate.StatusRefreshing:
		if result.Active || !refreshInProgressBlocks(provider) {
			return false
		}
		return applyRecordedRotationBlock(auth, provider, token, now)
	default:
		return false
	}
}

func applyRecordedRotationBlock(auth *Auth, provider, token string, now time.Time) bool {
	if auth.RequiresSignIn && auth.RejectedRefreshToken == token && hasRejectedActiveAccessToken(auth) {
		return false
	}
	ApplyCredentialRefreshFailure(auth, RecordedRefreshRejectionError(provider, "invalid_grant"), now, RefreshFailureOptions{ActiveAccessRejected: true})
	return true
}

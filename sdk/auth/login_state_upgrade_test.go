package auth_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// This fixture was written by the old-version (bd50793e) BuildGoogleUltraLoginAuth
// and FileTokenStore.Save path using a fake token response, identity, and DPoP key.
// The short-lived access token was saved with expires_in=1 and is already expired.
const (
	legacyGoogleUltraFileName = "google-ultra-legacy-ultra@example.test.json"
	legacyGoogleUltraSHA256   = "8d18ba246947bfa33531f127f3e472c04e702ac65aefe911e5e0def7d66fe1f3"
	legacyGoogleUltraDPoPD    = "l5GJzGETQvdu9ESMfl0vosR_t3dWpkWY3jImaxyQKHw"
	legacyGoogleUltraDPoPX    = "POUiO77Q7QryLR-W6SJATmvdNu_mwJY0Pv5QMeUQBuQ"
	legacyGoogleUltraDPoPY    = "zmdYuG2_aZTRIoO2ROj75UC5MWe1OFAswH1pc3fhRRk"
)

const legacyGoogleUltraFileJSON = `{
  "access_token": "old-google-ultra-access-token",
  "account_id": "legacy-ultra-account-1",
  "disabled": false,
  "dpop": {
    "jwk": {
      "crv": "P-256",
      "d": "l5GJzGETQvdu9ESMfl0vosR_t3dWpkWY3jImaxyQKHw",
      "kty": "EC",
      "x": "POUiO77Q7QryLR-W6SJATmvdNu_mwJY0Pv5QMeUQBuQ",
      "y": "zmdYuG2_aZTRIoO2ROj75UC5MWe1OFAswH1pc3fhRRk"
    }
  },
  "email": "legacy-ultra@example.test",
  "expired": "2026-12-29T02:00:40Z",
  "expires_in": 1,
  "last_refresh": "2026-12-29T02:00:39Z",
  "refresh_token": "old-google-ultra-refresh-token",
  "scope": "https://www.googleapis.com/auth/generative-language.peruserquota",
  "subscription_type": "google-ai-ultra",
  "timestamp": 1798509639797,
  "token_type": "Bearer",
  "type": "google-ultra"
}`

type guUpgradeFakeService struct {
	mu       sync.Mutex
	calls    int
	body     string
	sawDPoP  bool
	lastBody string
}

func (s *guUpgradeFakeService) RoundTrip(req *http.Request) (*http.Response, error) {
	var raw []byte
	if req.Body != nil {
		raw, _ = io.ReadAll(req.Body)
	}
	s.mu.Lock()
	s.calls++
	s.lastBody = string(raw)
	s.sawDPoP = strings.TrimSpace(req.Header.Get("DPoP")) != ""
	s.mu.Unlock()
	if req.Method != http.MethodPost {
		return guTestResponse(req, http.StatusMethodNotAllowed, `{"error":"method_not_allowed"}`), nil
	}
	return guTestResponse(req, http.StatusOK, `{"access_token":"new-google-ultra-access-token","refresh_token":"new-google-ultra-refresh-token","expires_in":3600,"token_type":"Bearer","scope":"https://www.googleapis.com/auth/generative-language.peruserquota"}`), nil
}

func guTestResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func (s *guUpgradeFakeService) snapshot() (calls int, sawDPoP bool, lastBody string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls, s.sawDPoP, s.lastBody
}

func guTestConfig() *internalconfig.Config {
	return &internalconfig.Config{
		GoogleUltra: internalconfig.GoogleUltraConfig{
			ClientID:      "test-google-ultra-client-id",
			ClientSecret:  "test-google-ultra-client-secret",
			ClientVersion: "test-client/1.0",
		},
	}
}

func TestGoogleUltraOldSavedLoginUpgradesWithoutRelogin(t *testing.T) {
	sum := sha256.Sum256([]byte(legacyGoogleUltraFileJSON))
	if fmt.Sprintf("%x", sum) != legacyGoogleUltraSHA256 {
		t.Fatalf("embedded old-save fixture changed: sha256=%x, want %s", sum, legacyGoogleUltraSHA256)
	}
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, legacyGoogleUltraFileName)
	if errWrite := os.WriteFile(legacyPath, []byte(legacyGoogleUltraFileJSON), 0o600); errWrite != nil {
		t.Fatalf("write old saved login file: %v", errWrite)
	}

	store := sdkauth.NewFileTokenStore()
	store.SetBaseDir(dir)
	loaded, errList := store.List(context.Background())
	if errList != nil || len(loaded) != 1 {
		t.Fatalf("new version load old file = (%d entries, %v), want 1", len(loaded), errList)
	}
	first := loaded[0]
	if first.Provider != "google-ultra" || first.RequiresSignIn || first.Disabled || first.Status != coreauth.StatusActive {
		t.Fatalf("loaded state = provider %q sign_in %v disabled %v status %q", first.Provider, first.RequiresSignIn, first.Disabled, first.Status)
	}
	if got := sdkauth.GoogleUltraRefreshToken(first); got != "old-google-ultra-refresh-token" {
		t.Fatalf("loaded refresh token = %q", got)
	}
	if exp, ok := first.AccessTokenExpirationTime(); !ok || !exp.Before(time.Now()) {
		t.Fatalf("old short-lived token should already be expired: exp=%v ok=%v", exp, ok)
	}

	svc := &guUpgradeFakeService{}
	res, errRefresh := sdkauth.RefreshCredential(context.Background(), guTestConfig(), first, &http.Client{Transport: svc})
	if errRefresh != nil || !res.Acquired || res.Auth == nil {
		t.Fatalf("upgrade refresh = (acquired=%v auth=%v, err=%v), want one successful refresh", res.Acquired, res.Auth != nil, errRefresh)
	}
	calls, sawDPoP, lastBody := svc.snapshot()
	if calls != 1 || !sawDPoP || !strings.Contains(lastBody, "refresh_token=old-google-ultra-refresh-token") {
		t.Fatalf("fake auth service calls=%d dpop=%v body=%q, want one DPoP refresh using old token", calls, sawDPoP, lastBody)
	}

	updated := res.Auth
	if updated.RequiresSignIn || !updated.HasValidAccessToken(time.Now()) {
		t.Fatalf("refreshed auth not usable: sign_in=%v valid=%v", updated.RequiresSignIn, updated.HasValidAccessToken(time.Now()))
	}
	if got := updated.Metadata["access_token"]; got != "new-google-ultra-access-token" {
		t.Fatalf("refreshed access_token = %v", got)
	}
	if got := updated.Metadata["refresh_token"]; got != "new-google-ultra-refresh-token" {
		t.Fatalf("refreshed refresh_token = %v", got)
	}
	savedPath, errSave := store.Save(context.Background(), updated)
	if errSave != nil || savedPath != legacyPath {
		t.Fatalf("save refreshed auth = (%q, %v), want %q", savedPath, errSave, legacyPath)
	}

	rawSaved, errRead := os.ReadFile(legacyPath)
	if errRead != nil {
		t.Fatalf("read saved auth: %v", errRead)
	}
	doc := ojson.ParseBytes(rawSaved)
	if got := doc.Get("dpop").Get("jwk").Get("d").String(); got != legacyGoogleUltraDPoPD {
		t.Fatalf("saved dpop private key = %q, want preserved %q", got, legacyGoogleUltraDPoPD)
	}
	if got := doc.Get("dpop").Get("jwk").Get("x").String(); got != legacyGoogleUltraDPoPX {
		t.Fatalf("saved dpop x = %q, want %q", got, legacyGoogleUltraDPoPX)
	}
	if got := doc.Get("dpop").Get("jwk").Get("y").String(); got != legacyGoogleUltraDPoPY {
		t.Fatalf("saved dpop y = %q, want %q", got, legacyGoogleUltraDPoPY)
	}

	reloaded, errReload := store.List(context.Background())
	if errReload != nil || len(reloaded) != 1 {
		t.Fatalf("reload after save = (%d entries, %v), want 1", len(reloaded), errReload)
	}
	again := reloaded[0]
	if again.RequiresSignIn || again.Disabled || again.Status != coreauth.StatusActive {
		t.Fatalf("reloaded state = sign_in %v disabled %v status %q", again.RequiresSignIn, again.Disabled, again.Status)
	}
	if !again.HasValidAccessToken(time.Now()) {
		t.Fatal("reloaded credential is not usable after save")
	}
	if got := again.Metadata["access_token"]; got != "new-google-ultra-access-token" {
		t.Fatalf("reloaded access_token = %v", got)
	}
	if got := sdkauth.GoogleUltraRefreshToken(again); got != "new-google-ultra-refresh-token" {
		t.Fatalf("reloaded refresh token = %q", got)
	}
	if got := again.Metadata["email"]; got != "legacy-ultra@example.test" {
		t.Fatalf("reloaded email = %v", got)
	}
	if got := again.Metadata["account_id"]; got != "legacy-ultra-account-1" {
		t.Fatalf("reloaded account_id = %v", got)
	}
	rotated := refreshstate.ForDir(dir).Check(refreshstate.FamilyGemini, "old-google-ultra-refresh-token")
	if rotated.Status != refreshstate.StatusRotated || rotated.Next != refreshstate.Fingerprint(refreshstate.FamilyGemini, "new-google-ultra-refresh-token") {
		t.Fatalf("successful upgrade refresh state = %+v, want rotated old grant", rotated)
	}
}

type agMgrMode struct {
	status      int
	body        string
	contentType string
	err         error
}

type agMgrFakeTransport struct {
	mu    sync.Mutex
	calls int
	mode  agMgrMode
}

func (s *agMgrFakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.ReadAll(req.Body)
	}
	s.mu.Lock()
	s.calls++
	mode := s.mode
	s.mu.Unlock()
	if mode.err != nil {
		return nil, mode.err
	}
	status := mode.status
	if status == 0 {
		status = http.StatusOK
	}
	contentType := mode.contentType
	if contentType == "" {
		contentType = "application/json"
	}
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     http.Header{"Content-Type": []string{contentType}},
		Body:       io.NopCloser(strings.NewReader(mode.body)),
		Request:    req,
	}, nil
}

func (s *agMgrFakeTransport) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

type agTimeoutError struct{}

func (agTimeoutError) Error() string {
	return `Post "https://oauth2.googleapis.com/token": dial tcp 127.0.0.1:443: i/o timeout`
}
func (agTimeoutError) Timeout() bool   { return true }
func (agTimeoutError) Temporary() bool { return true }

type agRefreshSnapshot struct {
	errText             string
	status              coreauth.Status
	disabled            bool
	requiresSignIn      bool
	unavailable         bool
	lastCode            string
	lastStatus          int
	lastMessage         string
	statusMessage       string
	nextRefresh         time.Time
	refreshCode         string
	refreshMessage      string
	refreshHTTPStatus   int
	calls               int
	extraDirEntries     []string
	refreshErrorPresent bool
	lastErrorPresent    bool
}

func runAntigravityRefresh(t *testing.T, token string, mode agMgrMode) (agRefreshSnapshot, time.Time) {
	t.Helper()
	dir := t.TempDir()
	loginPath := filepath.Join(dir, "antigravity-legacy@example.test.json")
	content := fmt.Sprintf(`{"type":"antigravity","email":"legacy@example.test","access_token":"old-antigravity-access-token","refresh_token":%q,"expired":"2000-01-01T00:00:00Z","project_id":"legacy-project"}`, token)
	if errWrite := os.WriteFile(loginPath, []byte(content), 0o600); errWrite != nil {
		t.Fatalf("write login file: %v", errWrite)
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
		t.Fatalf("no-record folder unexpectedly has .refresh-state: %v", errStat)
	}
	rt := &agMgrFakeTransport{mode: mode}
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
	store := sdkauth.NewFileTokenStore()
	store.SetBaseDir(dir)
	manager := coreauth.NewManager(store, &coreauth.FillFirstSelector{}, nil)
	manager.RegisterExecutor(executor.NewAntigravityExecutor(&internalconfig.Config{}))
	if errLoad := manager.Load(context.Background()); errLoad != nil {
		t.Fatalf("load manager: %v", errLoad)
	}
	auths := manager.List()
	if len(auths) != 1 {
		t.Fatalf("loaded auth count = %d, want 1", len(auths))
	}
	id := auths[0].ID
	start := time.Now()
	_, errForce := manager.ForceRefreshAuth(ctx, id)
	after, ok := manager.GetByID(id)
	if !ok || after == nil {
		t.Fatal("auth missing after forced refresh")
	}

	snap := agRefreshSnapshot{
		status:              after.Status,
		disabled:            after.Disabled,
		requiresSignIn:      after.RequiresSignIn,
		unavailable:         after.Unavailable,
		statusMessage:       after.StatusMessage,
		nextRefresh:         after.NextRefreshAfter,
		calls:               rt.count(),
		lastErrorPresent:    after.LastError != nil,
		refreshErrorPresent: after.RefreshError != nil,
	}
	if errForce != nil {
		snap.errText = errForce.Error()
	}
	if after.LastError != nil {
		snap.lastCode = after.LastError.Code
		snap.lastStatus = after.LastError.HTTPStatus
		snap.lastMessage = after.LastError.Message
	}
	if after.RefreshError != nil {
		snap.refreshCode = after.RefreshError.Code
		snap.refreshMessage = after.RefreshError.Message
		snap.refreshHTTPStatus = after.RefreshError.HTTPStatus
	}
	entries, errDir := os.ReadDir(dir)
	if errDir != nil {
		t.Fatalf("read auth dir: %v", errDir)
	}
	for _, entry := range entries {
		if entry.Name() != filepath.Base(loginPath) {
			snap.extraDirEntries = append(snap.extraDirEntries, entry.Name())
		}
	}
	return snap, start
}

func TestAntigravityNoRecordOtherErrorsMatchOldVersion(t *testing.T) {
	// Fixed expectations below were produced by an independent probe running
	// against old version bd50793e in a --network none container.
	cases := []struct {
		name string
		mode agMgrMode
		want agRefreshSnapshot
	}{
		{
			name: "400_invalid_request",
			mode: agMgrMode{status: http.StatusBadRequest, body: `{"error":"invalid_request","error_description":"Invalid request"}`},
			want: agRefreshSnapshot{
				errText: "invalid_request: Invalid request", status: coreauth.StatusError, unavailable: true,
				lastStatus: http.StatusBadRequest, lastMessage: "invalid_request: Invalid request",
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: "invalid_request: Invalid request", refreshHTTPStatus: http.StatusBadRequest,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "403_html",
			mode: agMgrMode{status: http.StatusForbidden, contentType: "text/html", body: `<html><body>Forbidden</body></html>`},
			want: agRefreshSnapshot{
				errText: "<html><body>Forbidden</body></html>", status: coreauth.StatusError, unavailable: true,
				lastStatus: http.StatusForbidden, lastMessage: "<html><body>Forbidden</body></html>",
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: "<html><body>Forbidden</body></html>", refreshHTTPStatus: http.StatusForbidden,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "408",
			mode: agMgrMode{status: http.StatusRequestTimeout, body: `{"error":"timeout"}`},
			want: agRefreshSnapshot{
				errText: "timeout", status: coreauth.StatusError, unavailable: true,
				lastStatus: http.StatusRequestTimeout, lastMessage: "timeout",
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: "timeout", refreshHTTPStatus: http.StatusRequestTimeout,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "429",
			mode: agMgrMode{status: http.StatusTooManyRequests, body: `{"error":"rate_limit_exceeded"}`},
			want: agRefreshSnapshot{
				errText: "rate_limit_exceeded", status: coreauth.StatusError, unavailable: true,
				lastStatus: http.StatusTooManyRequests, lastMessage: "rate_limit_exceeded",
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: "rate_limit_exceeded", refreshHTTPStatus: http.StatusTooManyRequests,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "500",
			mode: agMgrMode{status: http.StatusInternalServerError, body: `{"error":"server_error"}`},
			want: agRefreshSnapshot{
				errText: "server_error", status: coreauth.StatusError, unavailable: true,
				lastStatus: http.StatusInternalServerError, lastMessage: "server_error",
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: "server_error", refreshHTTPStatus: http.StatusInternalServerError,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "503",
			mode: agMgrMode{status: http.StatusServiceUnavailable, body: `{"error":"service_unavailable"}`},
			want: agRefreshSnapshot{
				errText: "service_unavailable", status: coreauth.StatusError, unavailable: true,
				lastStatus: http.StatusServiceUnavailable, lastMessage: "service_unavailable",
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: "service_unavailable", refreshHTTPStatus: http.StatusServiceUnavailable,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "connection_interrupted",
			mode: agMgrMode{err: io.ErrUnexpectedEOF},
			want: agRefreshSnapshot{
				errText: `Post "https://oauth2.googleapis.com/token": unexpected EOF`, status: coreauth.StatusError, unavailable: true,
				lastStatus: 0, lastMessage: `Post "[redacted-url]": unexpected EOF`,
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: `Post "[redacted-url]": unexpected EOF`, refreshHTTPStatus: 0,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "timeout",
			mode: agMgrMode{err: agTimeoutError{}},
			want: agRefreshSnapshot{
				errText: `Post "https://oauth2.googleapis.com/token": Post "https://oauth2.googleapis.com/token": dial tcp 127.0.0.1:443: i/o timeout`, status: coreauth.StatusError, unavailable: true,
				lastStatus: 0, lastMessage: `Post "[redacted-url]": Post "[redacted-url]": dial tcp 127.0.0.1:443: i/o timeout`,
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: `Post "[redacted-url]": Post "[redacted-url]": dial tcp 127.0.0.1:443: i/o timeout`, refreshHTTPStatus: 0,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "unreadable_200",
			mode: agMgrMode{status: http.StatusOK, body: `not a json answer`},
			want: agRefreshSnapshot{
				errText: "invalid character 'o' in literal null (expecting 'u')", status: coreauth.StatusError, unavailable: true,
				lastStatus: 0, lastMessage: "invalid character 'o' in literal null (expecting 'u')",
				statusMessage: "token expired", refreshCode: "refresh_failed", refreshMessage: "invalid character 'o' in literal null (expecting 'u')", refreshHTTPStatus: 0,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "account_on_hold",
			mode: agMgrMode{status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"account_on_hold","error_uri":"https://claude.ai/restricted?ref=1"}`},
			want: agRefreshSnapshot{
				errText: "invalid_grant: account_on_hold", status: coreauth.StatusError, unavailable: true,
				lastCode: "invalid_grant", lastStatus: http.StatusBadRequest, lastMessage: "invalid_grant: account_on_hold",
				statusMessage: "token expired", refreshCode: "invalid_grant", refreshMessage: "invalid_grant: account_on_hold", refreshHTTPStatus: http.StatusBadRequest,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, start := runAntigravityRefresh(t, "probe1f-mgr-"+tc.name, tc.mode)
			next := got.nextRefresh
			got.nextRefresh = time.Time{}
			delta := next.Sub(start)
			if next.IsZero() || delta < 4*time.Minute+55*time.Second || delta > 5*time.Minute+2*time.Second {
				t.Fatalf("next refresh after = %s (zero=%v), want about 5m0s", delta, next.IsZero())
			}
			if got.errText != tc.want.errText ||
				got.status != tc.want.status ||
				got.disabled != tc.want.disabled ||
				got.requiresSignIn != tc.want.requiresSignIn ||
				got.unavailable != tc.want.unavailable ||
				got.lastCode != tc.want.lastCode ||
				got.lastStatus != tc.want.lastStatus ||
				got.lastMessage != tc.want.lastMessage ||
				got.statusMessage != tc.want.statusMessage ||
				got.refreshCode != tc.want.refreshCode ||
				got.refreshMessage != tc.want.refreshMessage ||
				got.refreshHTTPStatus != tc.want.refreshHTTPStatus ||
				got.calls != tc.want.calls ||
				got.lastErrorPresent != tc.want.lastErrorPresent ||
				got.refreshErrorPresent != tc.want.refreshErrorPresent ||
				len(got.extraDirEntries) != 0 {
				t.Fatalf("got  %+v\nwant %+v\nnext=%v extra=%v", got, tc.want, next.Sub(start), got.extraDirEntries)
			}
		})
	}
}

func TestAntigravityIntentionalRejectionChanges(t *testing.T) {
	// These three refusals are intentionally changed by the new version; they are
	// listed separately from the unchanged non-rejection errors above.
	cases := []struct {
		name string
		mode agMgrMode
		want agRefreshSnapshot
	}{
		{
			name: "invalid_grant_400",
			mode: agMgrMode{status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"Bad Request"}`},
			want: agRefreshSnapshot{
				errText: "invalid_grant: Bad Request", status: coreauth.StatusError, requiresSignIn: true, unavailable: true,
				lastCode: "invalid_grant", lastStatus: http.StatusBadRequest, lastMessage: "invalid_grant: Bad Request",
				statusMessage: "unauthorized (refresh token invalid)", refreshCode: "invalid_grant", refreshMessage: "invalid_grant: Bad Request", refreshHTTPStatus: http.StatusBadRequest,
				calls: 1, extraDirEntries: []string{".refresh-state"}, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "invalid_client_400",
			mode: agMgrMode{status: http.StatusBadRequest, body: `{"error":"invalid_client","error_description":"Unauthorized"}`},
			want: agRefreshSnapshot{
				errText: "invalid_client", status: coreauth.StatusError, requiresSignIn: true, unavailable: true,
				lastCode: "unauthorized", lastStatus: http.StatusUnauthorized, lastMessage: "invalid_client",
				statusMessage: "unauthorized", refreshCode: "invalid_client", refreshMessage: "invalid_client", refreshHTTPStatus: http.StatusUnauthorized,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
		{
			name: "unauthorized_client_400",
			mode: agMgrMode{status: http.StatusBadRequest, body: `{"error":"unauthorized_client","error_description":"Unauthorized"}`},
			want: agRefreshSnapshot{
				errText: "unauthorized_client", status: coreauth.StatusError, requiresSignIn: true, unavailable: true,
				lastCode: "unauthorized", lastStatus: http.StatusUnauthorized, lastMessage: "unauthorized_client",
				statusMessage: "unauthorized", refreshCode: "unauthorized_client", refreshMessage: "unauthorized_client", refreshHTTPStatus: http.StatusUnauthorized,
				calls: 1, lastErrorPresent: true, refreshErrorPresent: true,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, start := runAntigravityRefresh(t, "probe1f-mgr-intent-"+tc.name, tc.mode)
			if !got.nextRefresh.IsZero() {
				t.Fatalf("next refresh after = %s, want zero", got.nextRefresh.Sub(start))
			}
			got.nextRefresh = time.Time{}
			if got.errText != tc.want.errText ||
				got.status != tc.want.status ||
				got.disabled != tc.want.disabled ||
				got.requiresSignIn != tc.want.requiresSignIn ||
				got.unavailable != tc.want.unavailable ||
				got.lastCode != tc.want.lastCode ||
				got.lastStatus != tc.want.lastStatus ||
				got.lastMessage != tc.want.lastMessage ||
				got.statusMessage != tc.want.statusMessage ||
				got.refreshCode != tc.want.refreshCode ||
				got.refreshMessage != tc.want.refreshMessage ||
				got.refreshHTTPStatus != tc.want.refreshHTTPStatus ||
				got.calls != tc.want.calls ||
				got.lastErrorPresent != tc.want.lastErrorPresent ||
				got.refreshErrorPresent != tc.want.refreshErrorPresent ||
				strings.Join(got.extraDirEntries, ",") != strings.Join(tc.want.extraDirEntries, ",") {
				t.Fatalf("got  %+v extra=%v\nwant %+v extra=%v", got, got.extraDirEntries, tc.want, tc.want.extraDirEntries)
			}
		})
	}
}

package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

type reviewRefreshErr struct {
	status int
	body   string
}

func (e reviewRefreshErr) Error() string {
	return fmt.Sprintf("token refresh failed with status %d: %s", e.status, e.body)
}
func (e reviewRefreshErr) StatusCode() int      { return e.status }
func (e reviewRefreshErr) ResponseBody() []byte { return []byte(e.body) }

type reviewTerminalAppErr struct {
	code   string
	status int
}

func (e reviewTerminalAppErr) Error() string   { return e.code }
func (e reviewTerminalAppErr) StatusCode() int { return e.status }
func (e reviewTerminalAppErr) Unwrap() error {
	return antigravity.TerminalOAuthGrantError(e.code)
}

func TestClassifyRefreshRejectionReviewCases(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		cases := []struct {
			name     string
			status   int
			body     string
			wantKind RefreshRejectionKind
			wantCode string
		}{
			{"401_html", http.StatusUnauthorized, `<html><body>login to wifi</body></html>`, RefreshRejectionNone, ""},
			{"401_empty", http.StatusUnauthorized, ``, RefreshRejectionNone, ""},
			{"401_plain_text", http.StatusUnauthorized, `proxy requires authentication`, RefreshRejectionNone, ""},
			{"401_structured_invalid_grant", http.StatusUnauthorized, `{"error":"invalid_grant"}`, RefreshRejectionCredential, "invalid_grant"},
			{"401_structured_token_revoked", http.StatusUnauthorized, `{"error":"token_revoked"}`, RefreshRejectionCredential, "token_revoked"},
			{"401_structured_invalid_client", http.StatusUnauthorized, `{"error":"invalid_client"}`, RefreshRejectionApplication, "invalid_client"},
			{"401_structured_invalid_request_mentions_invalid_grant", http.StatusUnauthorized, `{"error":"invalid_request","error_description":"mention invalid_grant"}`, RefreshRejectionCredential, "unauthorized"},
			{"401_structured_unlisted_code", http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error"}}`, RefreshRejectionCredential, "unauthorized"},
			{"400_html_mentions_invalid_grant", http.StatusBadRequest, `<html>invalid_grant refresh token expired</html>`, RefreshRejectionNone, ""},
			{"400_invalid_request_mentions_invalid_grant", http.StatusBadRequest, `{"error":"invalid_request","error_description":"missing parameter for invalid_grant test"}`, RefreshRejectionNone, ""},
			{"400_structured_invalid_grant", http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Bad Request"}`, RefreshRejectionCredential, "invalid_grant"},
			{"400_invalid_grant_other_subtype", http.StatusBadRequest, `{"error":"invalid_grant","error_subtype":"rapt_required"}`, RefreshRejectionCredential, "invalid_grant"},
			{"400_invalid_grant_invalid_rapt_subtype", http.StatusBadRequest, `{"error":"invalid_grant","error_subtype":"invalid_rapt"}`, RefreshRejectionCredential, "invalid_rapt"},
			{"400_structured_invalid_client", http.StatusBadRequest, `{"error":"invalid_client"}`, RefreshRejectionApplication, "invalid_client"},
			{"403_html", http.StatusForbidden, `<html>blocked</html>`, RefreshRejectionNone, ""},
			{"403_structured_invalid_grant", http.StatusForbidden, `{"error":"invalid_grant"}`, RefreshRejectionCredential, "invalid_grant"},
		}
		for _, tc := range cases {
			t.Run(provider+"/"+tc.name, func(t *testing.T) {
				kind, code := ClassifyRefreshRejection(provider, reviewRefreshErr{tc.status, tc.body})
				if kind != tc.wantKind || code != tc.wantCode {
					t.Fatalf("ClassifyRefreshRejection() = (%d, %q), want (%d, %q)", kind, code, tc.wantKind, tc.wantCode)
				}
			})
		}
	}
}

func TestClassifyAntigravitySanitizedApplicationRejection(t *testing.T) {
	for _, code := range []string{"invalid_client", "unauthorized_client"} {
		for _, message := range []string{code, antigravityTerminalOAuthGrantCode + ": " + code} {
			t.Run(code+"/"+message, func(t *testing.T) {
				kind, got := ClassifyRefreshRejection("antigravity", &Error{
					Code:       antigravityTerminalOAuthGrantCode,
					Message:    message,
					HTTPStatus: http.StatusUnauthorized,
				})
				if kind != RefreshRejectionApplication || got != code {
					t.Fatalf("ClassifyRefreshRejection() = (%d, %q), want (application, %q)", kind, got, code)
				}
			})
		}
	}
	kind, got := ClassifyRefreshRejection("antigravity", &Error{
		Code:       antigravityTerminalOAuthGrantCode,
		Message:    "invalid_grant",
		HTTPStatus: http.StatusUnauthorized,
	})
	if kind != RefreshRejectionCredential || got != "invalid_grant" {
		t.Fatalf("invalid_grant sanitized = (%d, %q), want (credential, invalid_grant)", kind, got)
	}
}

func TestUnstructured401AndInvalidRequestDoNotRecord(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		t.Run(provider+"/401_html", func(t *testing.T) {
			dir := t.TempDir()
			token := "unstructured-401-html-" + provider
			auth := rejManagerAuth(dir, provider, token, true)
			err := reviewRefreshErr{http.StatusUnauthorized, `<html><body>login to wifi</body></html>`}
			if RecordCredentialRefreshRejectionFor(provider, auth, token, err) {
				t.Fatal("unstructured 401 was recorded")
			}
			decision := ApplyCredentialRefreshFailure(auth, err, time.Now(), RefreshFailureOptions{})
			if !decision.Terminal || !auth.RequiresSignIn {
				t.Fatalf("unstructured 401 no longer stops this run: terminal=%v requires_sign_in=%v", decision.Terminal, auth.RequiresSignIn)
			}
			if auth.RefreshError == nil || auth.RefreshError.Code != "unauthorized" || auth.RefreshError.HTTPStatus != http.StatusUnauthorized ||
				auth.RefreshError.Message != sanitizeRenewalMessage(err.Error()) {
				t.Fatalf("unstructured 401 state changed: %+v", auth.RefreshError)
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("unstructured 401 created .refresh-state: %v", errStat)
			}
		})
		t.Run(provider+"/400_invalid_request_mentions_invalid_grant", func(t *testing.T) {
			dir := t.TempDir()
			token := "invalid-request-400-" + provider
			auth := rejManagerAuth(dir, provider, token, true)
			err := &Error{
				HTTPStatus: http.StatusBadRequest,
				Message:    `token refresh failed with status 400: {"error":"invalid_request","error_description":"missing parameter for invalid_grant test"}`,
			}
			if RecordCredentialRefreshRejectionFor(provider, auth, token, err) {
				t.Fatal("400 structured invalid_request was recorded as a login rejection")
			}
			decision := ApplyCredentialRefreshFailure(auth, err, time.Now(), RefreshFailureOptions{})
			if decision.Terminal || auth.RequiresSignIn || isLoginRejected(auth, time.Now()) {
				t.Fatalf("400 invalid_request treated as rejection: terminal=%v requires_sign_in=%v login_rejected=%v error=%+v",
					decision.Terminal, auth.RequiresSignIn, isLoginRejected(auth, time.Now()), auth.RefreshError)
			}
			if auth.RefreshError == nil || auth.RefreshError.Code != "invalid_request" {
				t.Fatalf("RefreshError = %+v, want structured code invalid_request", auth.RefreshError)
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("400 invalid_request created .refresh-state: %v", errStat)
			}
		})
	}
}

type baselineOtherErr struct {
	status int
	msg    string
}

func (e baselineOtherErr) Error() string   { return e.msg }
func (e baselineOtherErr) StatusCode() int { return e.status }

func TestOtherProvidersRefreshOutcomesMatchBaseline(t *testing.T) {
	makeErr := func(status int, msg string) error { return baselineOtherErr{status, msg} }
	type row struct {
		name        string
		err         error
		wantCodex   string
		wantDefault string
	}
	codeBody := func(code string) string {
		return fmt.Sprintf(`{"error":"%s","error_description":"d"}`, code)
	}
	after3 := func(status int, body string) error {
		return fmt.Errorf("token refresh failed after 3 attempts: %w",
			fmt.Errorf("token refresh failed with status %d: %s", status, body))
	}
	rows := []row{
		{
			name:        "invalid_grant-400-otherErr",
			err:         makeErr(400, codeBody("invalid_grant")),
			wantCodex:   "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=true rejected=true",
			wantDefault: "term=false signIn=false unavail=true status=error msg=invalid grant (retrying) code=/400 next=1m0s refused=true rejected=true",
		},
		{
			name:        "invalid_grant-401-otherErr",
			err:         makeErr(401, codeBody("invalid_grant")),
			wantCodex:   "term=true signIn=true unavail=true status=error msg=unauthorized code=unauthorized/401 next=zero refused=true rejected=true",
			wantDefault: "term=true signIn=true unavail=true status=error msg=unauthorized code=unauthorized/401 next=zero refused=true rejected=true",
		},
		{
			name:        "invalid_grant-403-otherErr",
			err:         makeErr(403, codeBody("invalid_grant")),
			wantCodex:   "term=false signIn=false unavail=true status=error msg=token expired code=/403 next=5m0s refused=false rejected=false",
			wantDefault: "term=false signIn=false unavail=true status=error msg=token expired code=/403 next=5m0s refused=false rejected=false",
		},
		{
			name:        "invalid_rapt-400-otherErr",
			err:         makeErr(400, codeBody("invalid_rapt")),
			wantCodex:   "term=false signIn=false unavail=true status=error msg=token expired code=/400 next=5m0s refused=true rejected=false",
			wantDefault: "term=false signIn=false unavail=true status=error msg=token expired code=/400 next=5m0s refused=true rejected=false",
		},
		{
			name:        "invalid_rapt-403-otherErr",
			err:         makeErr(403, codeBody("invalid_rapt")),
			wantCodex:   "term=false signIn=false unavail=true status=error msg=token expired code=/403 next=5m0s refused=false rejected=false",
			wantDefault: "term=false signIn=false unavail=true status=error msg=token expired code=/403 next=5m0s refused=false rejected=false",
		},
		{
			name:        "refresh_token_revoked-403-otherErr",
			err:         makeErr(403, codeBody("refresh_token_revoked")),
			wantCodex:   "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=true rejected=false",
			wantDefault: "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=true rejected=false",
		},
		{
			name:        "refresh_token_expired-403-otherErr",
			err:         makeErr(403, codeBody("refresh_token_expired")),
			wantCodex:   "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=true rejected=false",
			wantDefault: "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=true rejected=false",
		},
		{
			name:        "token_revoked-403-otherErr",
			err:         makeErr(403, codeBody("token_revoked")),
			wantCodex:   "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=true rejected=false",
			wantDefault: "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=true rejected=false",
		},
		{
			name:        "invalid_client-400-otherErr",
			err:         makeErr(400, codeBody("invalid_client")),
			wantCodex:   "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=false rejected=false",
			wantDefault: "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=false rejected=false",
		},
		{
			name:        "unauthorized_client-401-otherErr",
			err:         makeErr(401, codeBody("unauthorized_client")),
			wantCodex:   "term=true signIn=true unavail=true status=error msg=unauthorized code=unauthorized/401 next=zero refused=false rejected=false",
			wantDefault: "term=true signIn=true unavail=true status=error msg=unauthorized code=unauthorized/401 next=zero refused=false rejected=false",
		},
		{
			name:        "invalid_grant-400-after3",
			err:         after3(400, codeBody("invalid_grant")),
			wantCodex:   "term=true signIn=true unavail=true status=error msg=unauthorized (refresh token invalid) code=unauthorized/401 next=zero refused=true rejected=true",
			wantDefault: "term=false signIn=false unavail=true status=error msg=invalid grant (retrying) code=/0 next=1m0s refused=false rejected=true",
		},
		{
			name:        "timeout-after3",
			err:         errors.New("token refresh failed after 3 attempts: token refresh request failed: dial tcp: i/o timeout"),
			wantCodex:   "term=false signIn=false unavail=true status=error msg=token expired code=/0 next=5m0s refused=false rejected=false",
			wantDefault: "term=false signIn=false unavail=true status=error msg=token expired code=/0 next=5m0s refused=false rejected=false",
		},
	}
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	providers := []string{"codex", "xai", "kimi", "meta", "copilot", "devin", "custom-plugin"}
	for _, r := range rows {
		for _, provider := range providers {
			t.Run(provider+"/"+r.name, func(t *testing.T) {
				a := &Auth{
					ID: "other-provider-row", Provider: provider, Status: StatusActive,
					Metadata: map[string]any{
						"type": provider, "refresh_token": "r", "access_token": "a",
						"expired": "2000-01-01T00:00:00Z",
					},
				}
				d := ApplyCredentialRefreshFailure(a, r.err, now, RefreshFailureOptions{})
				code, status := "", 0
				if a.LastError != nil {
					code, status = a.LastError.Code, a.LastError.HTTPStatus
				}
				next := "zero"
				if !a.NextRefreshAfter.IsZero() {
					next = a.NextRefreshAfter.Sub(now).String()
				}
				got := fmt.Sprintf("term=%v signIn=%v unavail=%v status=%s msg=%s code=%s/%d next=%s refused=%v rejected=%v",
					d.Terminal, a.RequiresSignIn, a.Unavailable, a.Status, a.StatusMessage,
					code, status, next, isRefusedRefresh(a.LastError), isLoginRejected(a, now))
				want := r.wantDefault
				if provider == "codex" {
					want = r.wantCodex
				}
				if got != want {
					t.Fatalf("outcome mismatch:\n got: %s\nwant: %s", got, want)
				}
			})
		}
	}
}

func TestOtherProviderSharedHelpersStayAtBaseline(t *testing.T) {
	for _, code := range []string{"refresh_token_revoked", "invalid_rapt", "unauthorized_client"} {
		if isKnownSafeOAuthErrorCode(code) {
			t.Fatalf("isKnownSafeOAuthErrorCode(%q) = true, want baseline false", code)
		}
	}
	if !isKnownSafeOAuthErrorCode("invalid_grant") {
		t.Fatal("isKnownSafeOAuthErrorCode(invalid_grant) = false, want baseline true")
	}
	if isInvalidGrantBody(`token refresh failed after 3 attempts: {"error":"invalid_grant"}`) {
		t.Fatal("providerAnswer stripped the after-N-attempts prefix for a non-managed parser")
	}
}

func TestAntigravityTerminalApplicationRejectionCodeSurvives(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
	}{
		{"invalid_client", http.StatusUnauthorized},
		{"unauthorized_client", http.StatusBadRequest},
	} {
		t.Run(tc.code, func(t *testing.T) {
			err := reviewTerminalAppErr{code: tc.code, status: tc.status}
			res := ResultErrorFromError(err)
			if res == nil || res.Code != tc.code {
				t.Fatalf("ResultErrorFromError() = %+v, want application code %s", res, tc.code)
			}
			dir := t.TempDir()
			token := "stored-app-" + tc.code
			auth := rejManagerAuth(dir, "antigravity", token, true)
			auth.RequiresSignIn = true
			auth.RejectedRefreshToken = token
			auth.RefreshError = &Error{
				Code:       antigravityTerminalOAuthGrantCode,
				Message:    tc.code,
				HTTPStatus: http.StatusUnauthorized,
			}
			exec := &rejManagerExecutor{id: "antigravity", accept: true}
			m := NewManager(nil, &RoundRobinSelector{}, nil)
			m.RegisterExecutor(exec)
			if _, errReg := m.Register(context.Background(), auth); errReg != nil {
				t.Fatal(errReg)
			}
			cur, ok := m.GetByID(auth.ID)
			if !ok || cur == nil || cur.RefreshError == nil || cur.RefreshError.Code != antigravityTerminalOAuthGrantCode {
				t.Fatalf("seeded state not preserved: %+v", cur)
			}
			ctx := m.withExecutionAuthRefresh(context.Background(), executionAuthRefreshOptions{})
			ctx = WithRejectedAccessToken(ctx, "model-rejected-access-token")
			_, errRefresh := RefreshExecutionAuth(ctx, cur.Clone(), func(context.Context, *Auth) (*Auth, error) {
				t.Fatal("refresh callback must not run for a stored rejection")
				return nil, nil
			})
			if errRefresh == nil {
				t.Fatal("RefreshExecutionAuth returned nil error for stored rejection")
			}
			if got := errorCodeFromError(errRefresh); got != tc.code {
				t.Fatalf("RefreshExecutionAuth error code = %q (%v), want %q", got, errRefresh, tc.code)
			}
			cur, _ = m.GetByID(auth.ID)
			if cur == nil || cur.RefreshError == nil || cur.RefreshError.Code != tc.code {
				t.Fatalf("manager RefreshError = %+v, want application code %s", cur, tc.code)
			}
			if !cur.RequiresSignIn || isLoginRejected(cur, time.Now()) {
				t.Fatalf("application rejection became login rejected: requires_sign_in=%v login_rejected=%v error=%+v",
					cur.RequiresSignIn, isLoginRejected(cur, time.Now()), cur.RefreshError)
			}
			if _, errStat := os.Stat(filepath.Join(dir, ".refresh-state")); !os.IsNotExist(errStat) {
				t.Fatalf("application rejection created .refresh-state: %v", errStat)
			}
			if m.shouldRefresh(cur, time.Now().Add(2*time.Hour)) {
				t.Fatal("application rejection remained scheduled for refresh")
			}
			accepting := &rejManagerExecutor{id: "antigravity", accept: true}
			m2 := NewManager(nil, &RoundRobinSelector{}, nil)
			m2.RegisterExecutor(accepting)
			if _, errReg := m2.Register(context.Background(), rejManagerAuth(dir, "antigravity", token, true)); errReg != nil {
				t.Fatal(errReg)
			}
			if _, errForce := m2.ForceRefreshAuth(context.Background(), auth.ID); errForce != nil {
				t.Fatalf("restart force refresh after application rejection: %v", errForce)
			}
			if accepting.Calls() != 1 {
				t.Fatalf("restart refresh calls = %d, want 1", accepting.Calls())
			}
		})
	}
}

package auth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func assertNoRefreshingRecord(t *testing.T, dir string) {
	t.Helper()
	entries, errRead := os.ReadDir(filepath.Join(dir, refreshstate.StateDirName))
	if os.IsNotExist(errRead) {
		return
	}
	if errRead != nil {
		t.Fatalf("read state dir: %v", errRead)
	}
	for _, entry := range entries {
		raw, errReadFile := os.ReadFile(filepath.Join(dir, refreshstate.StateDirName, entry.Name()))
		if errReadFile != nil {
			t.Fatalf("read state record %s: %v", entry.Name(), errReadFile)
		}
		if ojson.GetBytes(raw, "state").String() == refreshstate.StateRefreshing {
			t.Fatalf("leftover refreshing record %s: %s", entry.Name(), raw)
		}
	}
}

func TestPreSendRegistrationWriteFailureBlocksWithoutSendingAndRecovers(t *testing.T) {
	for _, tc := range []struct {
		provider string
		family   string
	}{
		{"claude", "claude"},
		{"antigravity", "gemini"},
		{"google-ultra", "gemini"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			dir := t.TempDir()
			token := "pre-send-" + tc.provider
			svc := &rejFakeService{flavor: tc.provider, request: rejMode{status: http.StatusOK}}
			client := &http.Client{Transport: svc}
			restore := refreshstate.SetHooksForTest(refreshstate.Hooks{
				Write: func(string, []byte, os.FileMode) error {
					return errors.New("registration locked")
				},
			})
			_, err := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, tc.provider, token, true), client)
			restore()
			if err == nil {
				t.Fatal("refresh with failing registration returned nil error")
			}
			if svc.count() != 0 {
				t.Fatalf("provider calls with failing registration = %d, want 0", svc.count())
			}
			if _, rejected := coreauth.RefreshRejectionCode(tc.provider, err); rejected {
				t.Fatalf("registration failure classified as rejection: %v", err)
			}
			var authErr *coreauth.Error
			if !errors.As(err, &authErr) || authErr == nil || authErr.Code != "credential_save_failed" {
				t.Fatalf("registration failure code = %#v, want credential_save_failed (%v)", authErr, err)
			}
			if res := refreshstate.ForDir(dir).Check(tc.family, token); res.Status != refreshstate.StatusAbsent {
				t.Fatalf("state after failed registration = %+v, want absent", res)
			}

			res, errRecover := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, tc.provider, token, true), client)
			if errRecover != nil || !res.Acquired || res.Auth == nil {
				t.Fatalf("refresh after registration writable = (%+v, %v), want acquired", res, errRecover)
			}
			if svc.count() != 1 {
				t.Fatalf("provider calls after registration writable = %d, want 1", svc.count())
			}
			if resState := refreshstate.ForDir(dir).Check(tc.family, token); resState.Status != refreshstate.StatusRotated {
				t.Fatalf("state after successful rotation = %+v, want rotated", resState)
			}
			assertNoRefreshingRecord(t, dir)
		})
	}
}

func TestRefreshOutcomeTableLeavesFinalDiskState(t *testing.T) {
	cases := []struct {
		name          string
		provider      string
		family        string
		mode          rejMode
		wantStatus    refreshstate.Status
		wantNextToken string
		wantErr       bool
	}{
		{name: "success_new_refresh_rotated", provider: "claude", family: "claude", mode: rejMode{status: http.StatusOK}, wantStatus: refreshstate.StatusRotated, wantNextToken: "new-refresh"},
		{name: "success_same_refresh_antigravity", provider: "antigravity", family: "gemini", mode: rejMode{status: http.StatusOK, body: `{"access_token":"new-access","refresh_token":"same-token-antigravity","expires_in":3600,"token_type":"Bearer"}`}, wantStatus: refreshstate.StatusAbsent},
		{name: "success_same_refresh_google_ultra", provider: "google-ultra", family: "gemini", mode: rejMode{status: http.StatusOK, body: `{"access_token":"new-access","refresh_token":"same-token-google-ultra","expires_in":3600,"token_type":"Bearer","scope":"https://www.googleapis.com/auth/generative-language.peruserquota"}`}, wantStatus: refreshstate.StatusAbsent},
		{name: "explicit_rejection", provider: "claude", family: "claude", mode: rejMode{status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"Bad Request"}`}, wantStatus: refreshstate.StatusRejected, wantErr: true},
		{name: "transient_500", provider: "claude", family: "claude", mode: rejMode{status: http.StatusInternalServerError, body: `{"error":"invalid_grant"}`}, wantStatus: refreshstate.StatusAbsent, wantErr: true},
		{name: "unknown_429", provider: "antigravity", family: "gemini", mode: rejMode{status: http.StatusTooManyRequests, body: `{"error":"invalid_grant"}`}, wantStatus: refreshstate.StatusAbsent, wantErr: true},
		{name: "canceled", provider: "google-ultra", family: "gemini", mode: rejMode{err: context.Canceled}, wantStatus: refreshstate.StatusAbsent, wantErr: true},
		{name: "unreadable_response", provider: "claude", family: "claude", mode: rejMode{status: http.StatusOK, body: `not a structured oauth answer`}, wantStatus: refreshstate.StatusAbsent, wantErr: true},
		{name: "application_rejected", provider: "antigravity", family: "gemini", mode: rejMode{status: http.StatusBadRequest, body: `{"error":"invalid_client"}`}, wantStatus: refreshstate.StatusAbsent, wantErr: true},
		{name: "account_on_hold", provider: "claude", family: "claude", mode: rejMode{status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"account_on_hold","error_uri":"https://claude.ai/restricted?ref=1"}`}, wantStatus: refreshstate.StatusAbsent, wantErr: true},
		{name: "tos_violation", provider: "antigravity", family: "gemini", mode: rejMode{status: http.StatusForbidden, body: `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"blocked","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION"}]}}`}, wantStatus: refreshstate.StatusAbsent, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			token := "same-token-" + tc.provider
			if tc.name == "explicit_rejection" || tc.name == "transient_500" || tc.name == "unreadable_response" || tc.name == "success_new_refresh_rotated" || tc.name == "account_on_hold" {
				token = "table-" + tc.name
			}
			svc := &rejFakeService{flavor: tc.provider, request: tc.mode}
			client := &http.Client{Transport: svc}
			_, err := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, tc.provider, token, true), client)
			if tc.wantErr && err == nil {
				t.Fatal("failing refresh returned nil error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("refresh error = %v", err)
			}
			res := refreshstate.ForDir(dir).Check(tc.family, token)
			if res.Status != tc.wantStatus {
				t.Fatalf("final state = %+v, want status %v", res, tc.wantStatus)
			}
			if tc.wantStatus == refreshstate.StatusRotated {
				wantNext := refreshstate.Fingerprint(tc.family, tc.wantNextToken)
				if res.Next != wantNext {
					t.Fatalf("rotated next = %q, want %q", res.Next, wantNext)
				}
			}
			assertNoRefreshingRecord(t, dir)
		})
	}
}

func TestRefreshPanicClearsRefreshingRegistration(t *testing.T) {
	dir := t.TempDir()
	const token = "panic-token"
	auth := rejTestAuth(t, dir, "claude", token, true)
	func() {
		defer func() {
			if recovered := recover(); recovered == nil {
				t.Fatal("expected panic from exchange")
			}
		}()
		_, _ = RefreshClaude(context.Background(), rejTestConfig(), auth, nil, func(context.Context, *coreauth.Auth, string) (*claudeauth.ClaudeTokenData, error) {
			panic("exchange exploded")
		})
	}()
	if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyClaude, token); res.Status != refreshstate.StatusAbsent {
		t.Fatalf("state after panic = %+v, want absent", res)
	}
	assertNoRefreshingRecord(t, dir)
}

func TestRefreshCancelAndUnreadableClearRefreshingRegistration(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "cancel", err: context.Canceled},
		{name: "unreadable", err: errors.New("response could not be read")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			const token = "cancel-unreadable-token"
			auth := rejTestAuth(t, dir, "claude", token, true)
			_, err := RefreshClaude(context.Background(), rejTestConfig(), auth, nil, func(context.Context, *coreauth.Auth, string) (*claudeauth.ClaudeTokenData, error) {
				return nil, tc.err
			})
			if err == nil {
				t.Fatal("expected failure")
			}
			if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyClaude, token); res.Status != refreshstate.StatusAbsent {
				t.Fatalf("state after %s = %+v, want absent", tc.name, res)
			}
		})
	}
}

func TestUnreadableRefreshResponseClearsRefreshingOnDisk(t *testing.T) {
	dir := t.TempDir()
	const token = "unreadable-live-token"
	svc := &rejFakeService{flavor: "claude", request: rejMode{status: http.StatusOK, body: `not a structured oauth answer`}}
	client := &http.Client{Transport: svc}
	_, err := RefreshCredential(context.Background(), rejTestConfig(), rejTestAuth(t, dir, "claude", token, true), client)
	if err == nil {
		t.Fatal("unreadable response returned nil error")
	}
	if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyClaude, token); res.Status != refreshstate.StatusAbsent {
		t.Fatalf("state after unreadable response = %+v, want absent", res)
	}
	assertNoRefreshingRecord(t, dir)
}

// Two login files can hold the same grant. The second refresh waits its turn
// instead of being sent or being taken for a refused login.
func TestSameClaudeGrantIsNotSentTwiceAtOnce(t *testing.T) {
	dir := t.TempDir()
	login := func(name string) *coreauth.Auth {
		path := filepath.Join(dir, name)
		return &coreauth.Auth{ID: name, Provider: "claude", Attributes: map[string]string{coreauth.AttributePath: path}, Metadata: map[string]any{"refresh_token": "shared-grant"}}
	}
	sent := 0
	var errSecond error
	var exchange func(context.Context, *coreauth.Auth, string) (*claudeauth.ClaudeTokenData, error)
	exchange = func(ctx context.Context, _ *coreauth.Auth, _ string) (*claudeauth.ClaudeTokenData, error) {
		if sent++; sent == 1 {
			_, errSecond = RefreshClaude(ctx, nil, login("b.json"), nil, exchange)
		}
		return &claudeauth.ClaudeTokenData{AccessToken: "at", RefreshToken: "shared-grant-2"}, nil
	}
	if _, errFirst := RefreshClaude(context.Background(), nil, login("a.json"), nil, exchange); errFirst != nil {
		t.Fatal(errFirst)
	}
	kind, _ := coreauth.ClassifyRefreshRejection("claude", errSecond)
	if sent != 1 || errSecond == nil || kind != coreauth.RefreshRejectionNone || coreauth.IsCredentialSaveFailedError(errSecond) {
		t.Fatalf("sent=%d second=%v kind=%v, want one send and a plain wait", sent, errSecond, kind)
	}
}

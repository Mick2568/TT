package claude_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestRotatedRecordAfterRestartUsesLoginCodeOnEveryInterface(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		t.Run(provider, func(t *testing.T) {
			dir := t.TempDir()
			const token = "rotated-interface-token"
			family, _ := refreshstate.FamilyForProvider(provider)
			store := refreshstate.ForDir(dir)
			t.Cleanup(store.Close)
			if err := store.RecordRefreshing(family, token, time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := store.RecordRotated(family, token, refreshstate.Fingerprint(family, "rotated-next-token"), time.Now()); err != nil {
				t.Fatal(err)
			}
			auth := liveLogin("rotated-"+provider, provider)
			auth.Metadata["refresh_token"] = token
			auth.Attributes = map[string]string{"path": dir + "/" + provider + ".json", "source": dir + "/" + provider + ".json"}
			for name, got := range askEveryInterface(t, provider, auth) {
				if got.status != http.StatusServiceUnavailable || got.code != loginRejectedCode || got.calls != 0 {
					t.Errorf("%s = %+v, want 503 %s without upstream calls", name, got, loginRejectedCode)
				}
			}
		})
	}
}

func TestCredentialSaveFailedReturns503OnEveryInterface(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra", "codex"} {
		t.Run(provider, func(t *testing.T) {
			auth := liveLogin("save-failed-"+provider, provider)
			auth.CredentialSaveFailed = true
			for name, got := range askEveryInterface(t, provider, auth) {
				if got.status != http.StatusServiceUnavailable || got.code != "credential_save_failed" || got.calls != 0 {
					t.Errorf("%s = %+v, want 503 credential_save_failed without upstream calls", name, got)
				}
				if got.code == loginRejectedCode {
					t.Errorf("%s must not report %s", name, loginRejectedCode)
				}
			}
		})
	}
}

func TestPreSendRegistrationFailureExpiredUsesCredentialSaveFailedCode(t *testing.T) {
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		t.Run(provider, func(t *testing.T) {
			auth := applyRefreshFailure(expiredLogin("presend-save-"+provider, provider), coreauth.CredentialSaveFailedError())
			for name, got := range askEveryInterface(t, provider, auth) {
				if got.status != http.StatusServiceUnavailable || got.code != "credential_save_failed" || got.calls != 0 {
					t.Errorf("%s = %+v, want 503 credential_save_failed without upstream calls", name, got)
				}
				if got.code == loginRejectedCode {
					t.Errorf("%s must not report %s", name, loginRejectedCode)
				}
			}
		})
	}
}

func TestCredentialSaveFailedAuthWithUnexpiredTokenStillBlocked(t *testing.T) {
	auth := liveLogin("save-failed-live", "claude")
	auth.CredentialSaveFailed = true
	now := time.Now()
	if coreauth.IsAuthAvailableForModel(auth, "", now) {
		t.Fatal("CredentialSaveFailed auth must not be available for selection")
	}
}

func TestQuotaCooldownKeepsItsReasonAfterUnsavableRegistration(t *testing.T) {
	auth := applyRefreshFailure(liveLogin("save-failed-quota", "claude"), coreauth.CredentialSaveFailedError())
	auth.Status, auth.Unavailable = coreauth.StatusActive, false
	until := time.Now().Add(time.Hour)
	auth.NextRetryAfter = until
	auth.Quota = coreauth.QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: until}
	for name, got := range askEveryInterface(t, "claude", auth) {
		if got.calls != 0 || got.code == "credential_save_failed" {
			t.Errorf("%s = %+v, want the quota reason", name, got)
		}
	}
}

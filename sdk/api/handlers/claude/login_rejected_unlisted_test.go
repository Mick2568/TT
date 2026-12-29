package claude_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/googleultra"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type cannedTransport struct {
	status int
	body   string
}

func (c cannedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: c.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(c.body)), Request: r}, nil
}

// A structured 401 asks for a new login even when its code is not a known one,
// and so does a Google Ultra renewal that lost its permission.
func TestUnlistedRefusalsAskForSignInOnEveryInterface(t *testing.T) {
	refresh := func(t *testing.T, provider, token string, reply cannedTransport) error {
		t.Helper()
		auth := &coreauth.Auth{ID: "unlisted-" + token, Provider: provider, Metadata: map[string]any{"type": provider, "refresh_token": token}}
		cfg := &config.Config{}
		if provider == "google-ultra" {
			cfg.GoogleUltra.ClientID, cfg.GoogleUltra.ClientSecret, cfg.GoogleUltra.ClientVersion = "id", "secret", "1"
			_, jwk, errKey := googleultra.GenerateDPoPKey()
			if errKey != nil {
				t.Fatal(errKey)
			}
			auth.Metadata["dpop"] = googleultra.DPoPToMetadataMap(&googleultra.DPoPConfig{JWK: jwk})
		}
		_, err := sdkauth.RefreshCredential(context.Background(), cfg, auth, &http.Client{Transport: reply})
		if err == nil {
			t.Fatal("refusal was accepted")
		}
		return err
	}
	check := func(t *testing.T, provider string, err error) {
		t.Helper()
		auth := applyRefreshFailure(expiredLogin(strings.ReplaceAll(t.Name(), "/", "-"), provider), err)
		if !auth.RequiresSignIn {
			t.Fatal("login not stopped")
		}
		for name, got := range askEveryInterface(t, provider, auth) {
			if got.status != http.StatusServiceUnavailable || got.code != loginRejectedCode {
				t.Errorf("%s: status=%d code=%q", name, got.status, got.code)
			}
		}
	}
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		for name, body := range map[string]string{
			"invalid_token":        `{"error":"invalid_token"}`,
			"authentication_error": `{"type":"error","error":{"type":"authentication_error","message":"x"}}`,
			"unauthenticated":      `{"error":{"code":401,"status":"UNAUTHENTICATED","message":"x"}}`,
		} {
			t.Run(provider+"/"+name, func(t *testing.T) {
				check(t, provider, refresh(t, provider, t.Name(), cannedTransport{http.StatusUnauthorized, body}))
			})
		}
	}
	t.Run("google-ultra/lost_permission", func(t *testing.T) {
		check(t, "google-ultra", refresh(t, "google-ultra", t.Name(), cannedTransport{http.StatusOK, `{"access_token":"a","expires_in":3600,"scope":"openid"}`}))
	})
	for _, provider := range []string{"claude", "antigravity", "google-ultra"} {
		t.Run(provider+"/html_400_is_not_a_refusal", func(t *testing.T) {
			err := refresh(t, provider, t.Name(), cannedTransport{http.StatusBadRequest, `<html>invalid_grant</html>`})
			auth := applyRefreshFailure(expiredLogin(strings.ReplaceAll(t.Name(), "/", "-"), provider), err)
			if auth.RequiresSignIn {
				t.Error("login stopped by a page that is not a structured refusal")
			}
			for name, got := range askEveryInterface(t, provider, auth) {
				if got.code == loginRejectedCode {
					t.Errorf("%s: status=%d code=%q", name, got.status, got.code)
				}
			}
		})
	}
}

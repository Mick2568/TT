package auth

import (
	"strings"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func checkCredentialRefreshAllowed(provider string, auth *coreauth.Auth, refreshToken string) error {
	if errRecord := coreauth.CheckCredentialRefreshStateFor(provider, auth, refreshToken); errRecord != nil {
		return errRecord
	}
	if auth == nil || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	if !auth.RequiresSignIn || strings.TrimSpace(auth.RejectedRefreshToken) != strings.TrimSpace(refreshToken) {
		return nil
	}
	if auth.RefreshError != nil {
		return auth.RefreshError.Clone()
	}
	return coreauth.RecordedRefreshRejectionError(provider, "unauthorized")
}

func recordCredentialRefreshRejection(provider string, auth *coreauth.Auth, refreshToken string, err error) {
	coreauth.RecordCredentialRefreshRejectionFor(provider, auth, refreshToken, err)
}

func clearCredentialRefreshStateAfterLogin(auth *coreauth.Auth) {
	coreauth.ClearCredentialRefreshState(auth)
}

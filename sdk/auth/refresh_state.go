package auth

import (
	"strings"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type cachedRefreshRejectionError struct {
	err *coreauth.Error
}

func (e cachedRefreshRejectionError) Error() string {
	if e.err == nil {
		return ""
	}
	return e.err.Message
}

func (e cachedRefreshRejectionError) ErrorCode() string {
	if e.err == nil {
		return ""
	}
	return e.err.Code
}

func (e cachedRefreshRejectionError) StatusCode() int {
	if e.err == nil {
		return 0
	}
	return e.err.HTTPStatus
}

func (e cachedRefreshRejectionError) Unwrap() error {
	if e.err == nil {
		return nil
	}
	return e.err
}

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
		return cachedRefreshRejectionError{err: auth.RefreshError}
	}
	return coreauth.RecordedRefreshRejectionError(provider, "unauthorized")
}

func recordCredentialRefreshRejection(provider string, auth *coreauth.Auth, refreshToken string, err error) {
	coreauth.RecordCredentialRefreshRejectionFor(provider, auth, refreshToken, err)
}

func clearCredentialRefreshStateAfterLogin(auth *coreauth.Auth) {
	coreauth.ClearCredentialRefreshState(auth)
}

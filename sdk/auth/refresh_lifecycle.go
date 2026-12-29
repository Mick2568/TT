package auth

import (
	"errors"
	"strings"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type credentialRefreshLifecycle struct {
	provider string
	auth     *coreauth.Auth
	oldToken string
	tracking bool
	done     bool
}

func beginCredentialRefresh(provider string, auth *coreauth.Auth, refreshToken string) (*credentialRefreshLifecycle, error) {
	if errState := checkCredentialRefreshAllowed(provider, auth, refreshToken); errState != nil {
		return nil, errState
	}
	lc := &credentialRefreshLifecycle{provider: provider, auth: auth, oldToken: refreshToken}
	if auth != nil && strings.TrimSpace(refreshToken) != "" && coreauth.AuthRefreshStateDir(auth) != "" {
		if errReg := coreauth.RecordCredentialRefreshStartedFor(provider, auth, refreshToken); errReg != nil {
			if errors.Is(errReg, coreauth.ErrRefreshActive) {
				return nil, errReg
			}
			return nil, coreauth.CredentialSaveFailedError()
		}
		lc.tracking = true
	}
	return lc, nil
}

func (l *credentialRefreshLifecycle) abort() {
	if l == nil || !l.tracking || l.done {
		return
	}
	l.done = true
	_ = coreauth.ClearCredentialRefreshInProgressFor(l.provider, l.auth, l.oldToken)
}

func (l *credentialRefreshLifecycle) fail(err error) {
	if l == nil || l.done {
		return
	}
	l.done = true
	if coreauth.RecordCredentialRefreshRejectionFor(l.provider, l.auth, l.oldToken, err) {
		return
	}
	_ = coreauth.ClearCredentialRefreshInProgressFor(l.provider, l.auth, l.oldToken)
}

func (l *credentialRefreshLifecycle) succeed(newToken string) {
	if l == nil || l.done {
		return
	}
	l.done = true
	newToken = strings.TrimSpace(newToken)
	if newToken != "" && newToken != l.oldToken {
		_ = coreauth.RecordCredentialRefreshRotatedFor(l.provider, l.auth, l.oldToken, newToken)
		return
	}
	_ = coreauth.ClearCredentialRefreshInProgressFor(l.provider, l.auth, l.oldToken)
}

package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

type tokenEndpointError struct {
	status int
	body   string
}

func (e *tokenEndpointError) Error() string {
	return fmt.Sprintf("token refresh failed with status %d: %s", e.status, e.body)
}
func (e *tokenEndpointError) StatusCode() int      { return e.status }
func (e *tokenEndpointError) ResponseBody() []byte { return []byte(e.body) }

// A login that local storage stops must be tried again within 30 seconds, for
// every provider, because no request reaches a stopped login to trigger it. Any
// failure outside this machine keeps the ordinary interval.
func TestStoppedLoginIsRetriedSoonAfterSaveFailure(t *testing.T) {
	provider := func(status int, body string) error {
		return &tokenEndpointError{status: status, body: body}
	}
	for _, id := range []string{"claude", "antigravity", "google-ultra", "codex"} {
		for _, tc := range []struct {
			name     string
			lifetime time.Duration
			rejected bool
			err      error
			soon     bool
		}{
			{"expired", -time.Hour, false, CredentialSaveFailedError(), true},
			{"about to stop serving", 4 * time.Minute, false, CredentialSaveFailedError(), true},
			{"refused by the provider", time.Hour, true, CredentialSaveFailedError(), true},
			{"still serving", time.Hour, false, CredentialSaveFailedError(), false},
			{"expired, record unreadable", -time.Hour, false, ErrRefreshStateUnreadable, true},
			{"expired, unreachable", -time.Hour, false, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, false},
			{"expired, timed out", -time.Hour, false, context.DeadlineExceeded, false},
			{"expired, refresh already running", -time.Hour, false, ErrRefreshActive, false},
			{"expired, 429", -time.Hour, false, provider(http.StatusTooManyRequests, `{"error":"rate_limited"}`), false},
			{"expired, 500", -time.Hour, false, provider(http.StatusInternalServerError, `{"error":"server_error"}`), false},
			{"expired, 503", -time.Hour, false, provider(http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`), false},
			{"expired, 503 with our code", -time.Hour, false, provider(http.StatusServiceUnavailable, `{"error":"credential_save_failed"}`), false},
			{"about to stop serving, 503", 4 * time.Minute, false, provider(http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`), false},
		} {
			t.Run(id+"/"+tc.name, func(t *testing.T) {
				m := NewManager(nil, &RoundRobinSelector{}, nil)
				m.RegisterExecutor(&csfExecutor{id: id, refresh: func(*Auth) (*Auth, error) { return nil, tc.err }})
				login := &Auth{ID: "retry-" + id, Provider: id, Status: StatusActive, Metadata: map[string]any{
					"access_token": "access", "refresh_token": "refresh", "expired": time.Now().Add(tc.lifetime).Format(time.RFC3339)}}
				if _, errRegister := m.Register(context.Background(), login); errRegister != nil {
					t.Fatal(errRegister)
				}
				refused := ""
				if tc.rejected {
					refused = "access"
				}
				before := time.Now()
				if _, errRefresh := m.refreshAuthForRequest(withForceRefresh(context.Background()), login.ID, refused); errRefresh == nil {
					t.Fatal("refresh succeeded")
				}
				current, _ := m.GetByID(login.ID)
				next, ok := m.nextRefreshCheckAt(time.Now(), current, refreshCheckInterval)
				if !ok {
					t.Fatalf("no retry is scheduled: %+v", current)
				}
				// A token that still serves for four minutes is checked again when it expires.
				ordinary := refreshFailureBackoff
				if tc.lifetime > 0 {
					ordinary = min(ordinary, tc.lifetime)
				}
				wait := next.Sub(before)
				if tc.soon && wait > 30*time.Second {
					t.Errorf("next retry after %s, want within 30 seconds", wait)
				}
				if !tc.soon && wait < ordinary-2*time.Second {
					t.Errorf("next retry after %s, want the ordinary %s", wait, ordinary)
				}
				// Antigravity stops using a token five minutes before it expires.
				unusable := tc.lifetime < 0 || tc.rejected || (id == "antigravity" && tc.lifetime < 5*time.Minute)
				if stopped := credentialSaveFailedForAuth(current, time.Now(), RefreshPolicy{}); stopped != (tc.soon && unusable) {
					t.Errorf("reported as credential_save_failed = %t", stopped)
				}
			})
		}
	}
}

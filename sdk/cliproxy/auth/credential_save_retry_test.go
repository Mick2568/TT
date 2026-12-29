package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A login that local storage stops must be tried again within 30 seconds, for
// every provider, because no request reaches a stopped login to trigger it.
func TestStoppedLoginIsRetriedSoonAfterSaveFailure(t *testing.T) {
	ordinary := errors.New("connection refused")
	for _, provider := range []string{"claude", "antigravity", "google-ultra", "codex"} {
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
			{"expired, other failure", -time.Hour, false, ordinary, false},
		} {
			t.Run(provider+"/"+tc.name, func(t *testing.T) {
				m := NewManager(nil, &RoundRobinSelector{}, nil)
				m.RegisterExecutor(&csfExecutor{id: provider, refresh: func(*Auth) (*Auth, error) { return nil, tc.err }})
				login := &Auth{ID: "retry-" + provider, Provider: provider, Status: StatusActive, Metadata: map[string]any{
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
				if wait := next.Sub(before); (wait <= 30*time.Second) != tc.soon {
					t.Errorf("next retry after %s, want within 30 seconds: %t", wait, tc.soon)
				}
			})
		}
	}
}

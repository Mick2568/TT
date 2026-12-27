package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// flakyPersistStore fails Save while broken and records the tokens it accepted.
type flakyPersistStore struct {
	persistFailureStore
	mu     sync.Mutex
	broken bool
	mirror string // rewritten by every failing save, like the local copy of a remote store
	writes int
	saved  chan string
}

func (s *flakyPersistStore) Save(_ context.Context, auth *Auth) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		if s.mirror != "" {
			s.writes++
			_ = os.WriteFile(s.mirror, make([]byte, s.writes), 0o600)
		}
		return "", errors.New("disk unavailable")
	}
	s.saved <- auth.Metadata["access_token"].(string)
	return "", nil
}

func (s *flakyPersistStore) setBroken(broken bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.broken = broken
}

func (s *flakyPersistStore) savedTokens() (tokens []string) {
	for {
		select {
		case token := <-s.saved:
			tokens = append(tokens, token)
		default:
			return tokens
		}
	}
}

func setPersistRetryDelays(t *testing.T, minDelay, maxDelay time.Duration) {
	t.Helper()
	originalMin, originalMax := persistRetryMinDelay, persistRetryMaxDelay
	t.Cleanup(func() { persistRetryMinDelay, persistRetryMaxDelay = originalMin, originalMax })
	persistRetryMinDelay, persistRetryMaxDelay = minDelay, maxDelay
}

// failedPersist leaves one credential whose latest token could not be saved.
func failedPersist(t *testing.T, path string) (*Manager, *flakyPersistStore, *Auth) {
	t.Helper()
	store := &flakyPersistStore{saved: make(chan string, 16)}
	m := NewManager(store, nil, nil)
	t.Cleanup(func() { m.FlushPendingPersists(context.Background()) })
	auth := &Auth{ID: "retry-auth", Provider: "claude", Metadata: map[string]any{"access_token": "old"}}
	if path != "" {
		auth.Attributes = map[string]string{AttributePath: path}
	}
	if _, err := m.Register(WithSkipPersist(context.Background()), auth); err != nil {
		t.Fatal(err)
	}
	store.setBroken(true)
	updateToken(t, m, "refreshed")
	return m, store, auth
}

func updateToken(t *testing.T, m *Manager, token string) {
	t.Helper()
	current, _ := m.GetByID("retry-auth")
	current.Metadata["access_token"] = token
	if _, err := m.Update(context.Background(), current); err != nil {
		t.Fatal(err)
	}
}

func TestPersistRetrySavesInBackgroundUntilItSucceeds(t *testing.T) {
	setPersistRetryDelays(t, time.Millisecond, 4*time.Millisecond)
	_, store, _ := failedPersist(t, "")
	store.setBroken(false)
	select {
	case token := <-store.saved:
		if token != "refreshed" {
			t.Fatalf("saved token = %q", token)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("credential was never saved")
	}
}

func TestPersistRetryBacksOffUpToLimit(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, 3*time.Hour)
	m, _, _ := failedPersist(t, "")
	for _, want := range []time.Duration{2 * time.Hour, 3 * time.Hour, 3 * time.Hour} {
		m.retryPersist(context.Background(), "retry-auth")
		if got := m.persistRetries.pending["retry-auth"].delay; got != want {
			t.Fatalf("delay = %v, want %v", got, want)
		}
	}
}

func TestPersistRetryFlushSavesLatestCredential(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	m, store, _ := failedPersist(t, "")
	updateToken(t, m, "newest")
	store.setBroken(false)
	m.FlushPendingPersists(context.Background())
	if got := store.savedTokens(); len(got) != 1 || got[0] != "newest" {
		t.Fatalf("saved tokens = %v, want [newest]", got)
	}
}

func TestPersistRetryStopsAfterSuccessfulSaveOrRemoval(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	for name, act := range map[string]func(*Manager, *flakyPersistStore){
		"later save": func(m *Manager, store *flakyPersistStore) {
			store.setBroken(false)
			updateToken(t, m, "newest")
			store.savedTokens()
		},
		"removed": func(m *Manager, store *flakyPersistStore) {
			m.Remove(context.Background(), "retry-auth")
			store.setBroken(false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, store, _ := failedPersist(t, "")
			act(m, store)
			m.FlushPendingPersists(context.Background())
			if got := store.savedTokens(); len(got) != 0 {
				t.Fatalf("unexpected saves: %v", got)
			}
		})
	}
}

func TestPersistRetryFlushIgnoresExpiredShutdownContext(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	m, store, _ := failedPersist(t, "")
	store.setBroken(false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.FlushPendingPersists(ctx)
	if got := store.savedTokens(); len(got) != 1 || got[0] != "refreshed" {
		t.Fatalf("saved tokens = %v, want [refreshed]", got)
	}
}

func TestPersistRetrySurvivesOwnMirrorRewrites(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	path := filepath.Join(t.TempDir(), "auth.json")
	m, store, _ := failedPersist(t, path)
	store.mirror = path
	for range 3 {
		updateToken(t, m, "refreshed")
		m.retryPersist(context.Background(), "retry-auth")
	}
	store.setBroken(false)
	m.FlushPendingPersists(context.Background())
	if got := store.savedTokens(); len(got) != 1 || got[0] != "refreshed" {
		t.Fatalf("saved tokens = %v, want [refreshed]", got)
	}
}

// A second failed save must not accept an external rewrite as its own baseline.
func TestPersistRetryKeepsBaselineAcrossRepeatedFailures(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	path := filepath.Join(t.TempDir(), "auth.json")
	if err := os.WriteFile(path, []byte(`{"access_token":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, store, _ := failedPersist(t, path)
	if err := os.WriteFile(path, []byte(`{"access_token":"external"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	updateToken(t, m, "refreshed again")
	store.setBroken(false)
	m.FlushPendingPersists(context.Background())
	if got := store.savedTokens(); len(got) != 0 {
		t.Fatalf("unexpected saves: %v", got)
	}
}

func TestPersistRetryLeavesChangedOrDeletedFileAlone(t *testing.T) {
	setPersistRetryDelays(t, time.Hour, time.Hour)
	for name, change := range map[string]func(string) error{
		"deleted":   os.Remove,
		"rewritten": func(path string) error { return os.WriteFile(path, []byte(`{"access_token":"external"}`), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "auth.json")
			if err := os.WriteFile(path, []byte(`{"access_token":"old"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			m, store, _ := failedPersist(t, path)
			if err := change(path); err != nil {
				t.Fatal(err)
			}
			store.setBroken(false)
			m.FlushPendingPersists(context.Background())
			if got := store.savedTokens(); len(got) != 0 {
				t.Fatalf("unexpected saves: %v", got)
			}
		})
	}
}

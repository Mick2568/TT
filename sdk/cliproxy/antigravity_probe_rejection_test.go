package cliproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestAntigravityModelProbeAICodeExchangeUsesRejectionJournal(t *testing.T) {
	resetAntigravityAICodeProbeCaches()
	t.Cleanup(resetAntigravityAICodeProbeCaches)
	dir := t.TempDir()
	path := filepath.Join(dir, "antigravity.json")
	if err := os.WriteFile(path, []byte(`{"type":"antigravity","refresh_token":"rt-probe-journal"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const token = "rt-probe-journal"
	auth := &coreauth.Auth{
		ID:         "probe-journal",
		Provider:   "antigravity",
		Attributes: map[string]string{"path": path, "source": path},
		Metadata:   map[string]any{"type": "antigravity", "refresh_token": token},
	}
	var hits atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"Bad Request"}`)
	}))
	t.Cleanup(tokenSrv.Close)
	origEndpoint := antigravityAICodeTokenEndpoint
	antigravityAICodeTokenEndpoint = tokenSrv.URL
	t.Cleanup(func() { antigravityAICodeTokenEndpoint = origEndpoint })

	credKey := antigravityAICodeProbeCredentialKey(auth, token)
	for i := 0; i < 3; i++ {
		if _, _, errTok := acquireAntigravityAICodeAccessTokenWithMetadata(t.Context(), auth, credKey, token, "direct", auth.Metadata); errTok == nil {
			t.Fatal("acquireAntigravityAICodeAccessTokenWithMetadata returned nil error")
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("token endpoint hits = %d, want 1", hits.Load())
	}
	if res := refreshstate.ForDir(dir).Check(refreshstate.FamilyGemini, token); res.Status != refreshstate.StatusRejected || res.Code != "invalid_grant" {
		t.Fatalf("record = %+v, want rejected invalid_grant", res)
	}

	t.Run("recorded_rejection_blocks_before_send", func(t *testing.T) {
		resetAntigravityAICodeProbeCaches()
		dir2 := t.TempDir()
		path2 := filepath.Join(dir2, "antigravity.json")
		if err := os.WriteFile(path2, []byte(`{"type":"antigravity","refresh_token":"rt-probe-seeded"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		const seededToken = "rt-probe-seeded"
		auth2 := &coreauth.Auth{
			ID:         "probe-seeded",
			Provider:   "antigravity",
			Attributes: map[string]string{"path": path2, "source": path2},
			Metadata:   map[string]any{"type": "antigravity", "refresh_token": seededToken},
		}
		if err := refreshstate.ForDir(dir2).RecordRejected(refreshstate.FamilyGemini, seededToken, "invalid_grant", time.Now()); err != nil {
			t.Fatal(err)
		}
		var seededHits atomic.Int32
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seededHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv2.Close)
		antigravityAICodeTokenEndpoint = srv2.URL
		t.Cleanup(func() { antigravityAICodeTokenEndpoint = origEndpoint })
		credKey2 := antigravityAICodeProbeCredentialKey(auth2, seededToken)
		if _, _, errTok := acquireAntigravityAICodeAccessTokenWithMetadata(t.Context(), auth2, credKey2, seededToken, "direct", auth2.Metadata); errTok == nil {
			t.Fatal("recorded rejection returned nil error")
		}
		if seededHits.Load() != 0 {
			t.Fatalf("recorded rejection reached token endpoint %d times", seededHits.Load())
		}
	})
}

package middleware

import "testing"

func TestShouldLogRequestSkipsOAuthCallbacks(t *testing.T) {
	for _, path := range []string{"/codex/callback", "/anthropic/callback", "/antigravity/callback", "/callback"} {
		if shouldLogRequest(path) {
			t.Errorf("%s must not be written to request logs: its URL carries the authorization code", path)
		}
	}
	if !shouldLogRequest("/v1/messages") {
		t.Error("/v1/messages must still be logged")
	}
}

package auth

import "testing"

func TestInvalidGrantBodyBehindOurOwnPrefixes(t *testing.T) {
	const body = `{"error":"invalid_grant"}`
	for message, want := range map[string]bool{
		body: true,
		"token refresh failed with status 400: " + body:                                      true,
		"OpenAI OAuth token request failed (400): " + body:                                   true,
		"xai token request failed with status 400: " + body:                                  true,
		"meta executor: mint API key failed: meta auth: mint key failed (HTTP 400): " + body: true,
		"messages.0: " + body: false,
		`{"error":{"message":"token refresh failed with status 400: {\"error\":\"invalid_grant\"}"}}`: false,
	} {
		if got := isInvalidGrantBody(message); got != want {
			t.Errorf("%s = %t, want %t", message, got, want)
		}
	}
}

package auth

import "testing"

func TestMergeRefreshedAuthKeepsASuccessRecordedMeanwhile(t *testing.T) {
	login := func(token, reissued string) *Auth {
		return &Auth{ID: "a", Provider: "claude", Metadata: map[string]any{"access_token": token}, reissuedAccessToken: reissued}
	}
	base := login("new", "new")
	if got := MergeRefreshedAuth(base, login("new", ""), login("new", "new")).reissuedAccessToken; got != "" {
		t.Errorf("a refresh that kept the token restored the mark %q", got)
	}
	if got := MergeRefreshedAuth(base, login("new", ""), login("newer", "newer")).reissuedAccessToken; got != "newer" {
		t.Errorf("mark = %q, want the replacing token", got)
	}
}

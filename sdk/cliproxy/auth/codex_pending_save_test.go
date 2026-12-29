package auth

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// Saving a new credential late must not undo what happened to the file meanwhile.
func TestCodexPendingSaveRespectsTheFile(t *testing.T) {
	siwc := func(version string) map[string]any {
		return map[string]any{"access_token": "sa" + version, "refresh_token": "sr" + version}
	}
	login := func(version string, extra map[string]any) map[string]any {
		out := map[string]any{"type": "codex", "email": "old@example.test", "access_token": "a" + version, "refresh_token": "r" + version, "siwc": siwc("1"), "disabled": false}
		for key, value := range extra {
			out[key] = value
		}
		return out
	}
	other := map[string]any{"type": "codex", "email": "new@example.test", "access_token": "other", "refresh_token": "other"}
	apiKey := map[string]any{"type": "codex", "auth_kind": "api_key", "api_key": "example-key"}
	plainKey := map[string]any{"type": "codex", "api_key": "example-key"}
	for name, tc := range map[string]struct{ disk, want map[string]any }{
		"unchanged":                    {login("1", nil), login("2", map[string]any{"note": "edited"})},
		"disabled by hand":             {login("1", map[string]any{"disabled": true}), login("2", map[string]any{"note": "edited", "disabled": true})},
		"newer second grant":           {login("1", map[string]any{"siwc": siwc("9")}), login("2", map[string]any{"note": "edited", "siwc": siwc("9")})},
		"another login without a SIWC": {other, other},
		"switched to an API key":       {apiKey, apiKey},
		"only an API key":              {plainKey, plainKey},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "login.json")
			raw, errMarshal := json.Marshal(tc.disk)
			if errMarshal != nil {
				t.Fatal(errMarshal)
			}
			if errWrite := os.WriteFile(path, raw, 0o600); errWrite != nil {
				t.Fatal(errWrite)
			}
			before := login("1", nil)
			pending := &Auth{ID: "login.json", Provider: "codex", CredentialSaveFailed: true, Metadata: login("2", map[string]any{"note": "edited"}),
				CodexRefreshPatch: codex.NewCredentialRefreshPatchWithDiskBaseline(before, before, login("2", nil), true, false)}
			if _, errPersist := PersistCodexAuthFile(context.Background(), path, pending); errPersist != nil {
				t.Fatal(errPersist)
			}
			saved, errRead := os.ReadFile(path)
			if errRead != nil {
				t.Fatal(errRead)
			}
			var got map[string]any
			if errDecode := json.Unmarshal(saved, &got); errDecode != nil {
				t.Fatal(errDecode)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("saved %v, want %v", got, tc.want)
			}
			if wantDisabled, _ := tc.want["disabled"].(bool); pending.Disabled != wantDisabled {
				t.Errorf("disabled in memory = %t, want %t", pending.Disabled, wantDisabled)
			}
		})
	}
}

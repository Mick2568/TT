package auth

import (
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestAntigravityRejectedLoginModelExclusionPriority(t *testing.T) {
	const model = "gemini-3-flash"
	cfg := &config.Config{OAuthExcludedModels: map[string][]string{"antigravity": {model}}}
	plain := &Auth{Provider: "antigravity"}
	excludes := &Auth{Provider: "antigravity", Attributes: map[string]string{"excluded_models": model}}
	overrides := &Auth{Provider: "antigravity", Attributes: map[string]string{"excluded_models": "gemini-other"}}
	for name, tc := range map[string]struct {
		auths []*Auth
		cfg   *config.Config
		want  bool
	}{
		"global exclusion applies":           {[]*Auth{plain}, cfg, false},
		"account exclusions replace global":  {[]*Auth{overrides}, cfg, true},
		"one account still offers the model": {[]*Auth{excludes, plain}, &config.Config{}, true},
		"every account excludes the model":   {[]*Auth{excludes, excludes}, &config.Config{}, false},
	} {
		if got := (&Manager{}).antigravityAccountsOfferModel(tc.auths, tc.cfg, model); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

func TestAntigravityRejectedLoginModelNames(t *testing.T) {
	auths := []*Auth{{Provider: "antigravity"}}
	for model, want := range map[string]bool{
		"gemini-3-flash":             true,
		"gemini-3-flash(high)":       true,
		"gemini-4-hydrogen":          true,
		"gemini-4-hydrogen-low":      true,
		"claude-opus-4-6-thinking":   true,
		"gemini-does-not-exist":      false,
		"gemini-3-flsh":              false,
		"gemini-3.5-flsh-lite":       false,
		"gemini-4-hydrogn-low":       false,
		"antigravity/gemini-3-flash": false,
		"auto":                       false,
		"":                           false,
	} {
		if got := (&Manager{}).antigravityAccountsOfferModel(auths, &config.Config{}, model); got != want {
			t.Errorf("%q: got %v, want %v", model, got, want)
		}
	}
}

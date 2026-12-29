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
		if got := antigravityRejectedLoginOwnsModel(tc.auths, tc.cfg, model); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

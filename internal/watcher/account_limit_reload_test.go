package watcher

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestConfigReloadRejectsInvalidAccountLimitAndKeepsPrevious(t *testing.T) {
	configPath, authDir := newIssue6631ConfigFile(t)
	writeCfg := func(limit string) error {
		raw := fmt.Sprintf("auth-dir: %q\nclaude-account-limit: %s\n", filepath.ToSlash(authDir), limit)
		return os.WriteFile(configPath, []byte(raw), 0o600)
	}
	if err := writeCfg("1"); err != nil {
		t.Fatal(err)
	}
	var applied []int
	w := &Watcher{
		configPath: configPath,
		authDir:    authDir,
		reloadCallback: func(cfg *config.Config) {
			applied = append(applied, cfg.ClaudeAccountLimit)
		},
	}
	w.ReloadConfigIfChanged()
	if len(applied) != 1 || applied[0] != 1 {
		t.Fatalf("applied after initial load = %v, want [1]", applied)
	}
	if err := writeCfg("-1"); err != nil {
		t.Fatal(err)
	}
	w.ReloadConfigIfChanged()
	if len(applied) != 1 {
		t.Fatalf("invalid negative limit was applied: %v", applied)
	}
	if err := writeCfg("\"bad\""); err != nil {
		t.Fatal(err)
	}
	w.ReloadConfigIfChanged()
	if len(applied) != 1 {
		t.Fatalf("invalid non-integer limit was applied: %v", applied)
	}
	w.clientsMutex.RLock()
	got := 0
	if w.config != nil {
		got = w.config.ClaudeAccountLimit
	}
	w.clientsMutex.RUnlock()
	if got != 1 {
		t.Fatalf("previous config limit after invalid reload = %d, want 1", got)
	}
	if err := writeCfg("0"); err != nil {
		t.Fatal(err)
	}
	w.ReloadConfigIfChanged()
	if len(applied) != 2 || applied[1] != 0 {
		t.Fatalf("applied after valid reload = %v, want [1 0]", applied)
	}
}

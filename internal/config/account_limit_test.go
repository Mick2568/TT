package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAccountLimitConfigDefaultsAndBothLayouts(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want [3]int
	}{
		{name: "default unlimited", raw: "port: 8317\n", want: [3]int{0, 0, 0}},
		{
			name: "legacy flat",
			raw:  "claude-account-limit: 1\ngpt-account-limit: 2\ngemini-account-limit: 3\n",
			want: [3]int{1, 2, 3},
		},
		{
			name: "v8 nested",
			raw:  "config-version: 8\naccount-limits:\n  claude: 4\n  gpt: 5\n  gemini: 6\n",
			want: [3]int{4, 5, 6},
		},
		{
			name: "v8 wins over legacy",
			raw:  "config-version: 8\nclaude-account-limit: 1\naccount-limits:\n  claude: 7\n",
			want: [3]int{7, 0, 0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseConfigBytes([]byte(tc.raw))
			if err != nil {
				t.Fatalf("ParseConfigBytes() error = %v", err)
			}
			got := [3]int{cfg.ClaudeAccountLimit, cfg.GPTAccountLimit, cfg.GeminiAccountLimit}
			if got != tc.want {
				t.Fatalf("account limits = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAccountLimitConfigRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		key  string
	}{
		{name: "legacy negative claude", raw: "claude-account-limit: -1\n", key: "claude-account-limit"},
		{name: "legacy negative gpt", raw: "gpt-account-limit: -2\n", key: "gpt-account-limit"},
		{name: "legacy negative gemini", raw: "gemini-account-limit: -3\n", key: "gemini-account-limit"},
		{name: "legacy string claude", raw: "claude-account-limit: \"one\"\n", key: "claude-account-limit"},
		{name: "legacy float gpt", raw: "gpt-account-limit: 1.5\n", key: "gpt-account-limit"},
		{name: "legacy bool gemini", raw: "gemini-account-limit: true\n", key: "gemini-account-limit"},
		{name: "v8 negative claude", raw: "config-version: 8\naccount-limits:\n  claude: -1\n", key: "claude"},
		{name: "v8 string gpt", raw: "config-version: 8\naccount-limits:\n  gpt: \"two\"\n", key: "gpt"},
		{name: "v8 float gemini", raw: "config-version: 8\naccount-limits:\n  gemini: 1.5\n", key: "gemini"},
		{name: "v8 null claude", raw: "config-version: 8\naccount-limits:\n  claude: null\n", key: "claude"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfigBytes([]byte(tc.raw))
			if err == nil {
				t.Fatal("ParseConfigBytes() succeeded, want error")
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.key) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), tc.key)
			}
		})
	}
}

func TestInvalidAccountLimitRejectsStartupLoadAndKeepsErrorNamed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("gemini-account-limit: -5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig() succeeded, want negative account limit error")
	}
	if !strings.Contains(err.Error(), "gemini-account-limit") {
		t.Fatalf("LoadConfig() error = %q, want gemini-account-limit named", err.Error())
	}
}

func TestExampleConfigDocumentsAccountLimits(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "account-limits:") || !strings.Contains(text, "claude-account-limit") {
		t.Fatal("config.example.yaml must document account limits")
	}
	cfg, err := ParseConfigBytes(data)
	if err != nil {
		t.Fatalf("example config does not load: %v", err)
	}
	if cfg.ClaudeAccountLimit != 0 || cfg.GPTAccountLimit != 0 || cfg.GeminiAccountLimit != 0 {
		t.Fatalf("example account limits = %d/%d/%d, want 0/0/0", cfg.ClaudeAccountLimit, cfg.GPTAccountLimit, cfg.GeminiAccountLimit)
	}
}

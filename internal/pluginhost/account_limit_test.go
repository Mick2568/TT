package pluginhost

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func pluginClaudeLogin(account, token string) []byte {
	return []byte(`{"type":"claude","email":"` + account + `@example.test","organization_uuid":"org-1","account_uuid":"` + account + `","access_token":"` + token + `"}`)
}

// Both ways a plugin can store a login refuse a second account and still
// accept a new login of the one already there.
func TestPluginLoginsRespectAccountLimit(t *testing.T) {
	hostSave := func(host *Host, name string, data []byte) error {
		req, errMarshal := json.Marshal(pluginapi.HostAuthSaveRequest{Name: name, JSON: data})
		if errMarshal != nil {
			return errMarshal
		}
		_, errCall := host.callFromPlugin(context.Background(), pluginabi.MethodHostAuthSave, req)
		return errCall
	}
	commandLine := func(host *Host, name string, data []byte) error {
		_, errSave := host.persistCommandLineAuths(context.Background(), []pluginapi.AuthData{{Provider: "claude", ID: name, FileName: name, StorageJSON: data}})
		return errSave
	}
	for name, save := range map[string]func(*Host, string, []byte) error{"host.auth.save": hostSave, "command line": commandLine} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			previous := sdkAuth.GetTokenStore()
			sdkAuth.RegisterTokenStore(sdkAuth.NewFileTokenStore())
			t.Cleanup(func() { sdkAuth.RegisterTokenStore(previous) })
			host := New()
			host.runtimeConfig = &config.Config{AuthDir: dir, ClaudeAccountLimit: 1}
			host.SetAuthManager(coreauth.NewManager(nil, nil, nil))
			if errFirst := save(host, "first.json", pluginClaudeLogin("account-1", "one")); errFirst != nil {
				t.Fatalf("first login: %v", errFirst)
			}
			if errSecond := save(host, "second.json", pluginClaudeLogin("account-2", "two")); !coreauth.IsAccountLimitExceededError(errSecond) {
				t.Fatalf("second account error = %v, want account_limit_exceeded", errSecond)
			}
			if _, errStat := os.Stat(filepath.Join(dir, "second.json")); !os.IsNotExist(errStat) {
				t.Fatalf("second account was written: %v", errStat)
			}
			if errSame := save(host, "first.json", pluginClaudeLogin("account-1", "three")); errSame != nil {
				t.Fatalf("same account again: %v", errSame)
			}
		})
	}
}

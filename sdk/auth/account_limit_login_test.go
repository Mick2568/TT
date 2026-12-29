package auth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func testLoginCtx(cfg *config.Config) context.Context {
	return coreauth.WithAuthCreationIntent(coreauth.WithAccountLimitConfig(context.Background(), cfg))
}

func claudeLoginRecord(id, org, account, token string) *coreauth.Auth {
	return &coreauth.Auth{
		ID: id, FileName: id, Provider: "claude",
		Metadata: map[string]any{
			"type": "claude", "email": id + "@example.test",
			"organization_uuid": org, "account_uuid": account,
			"access_token": token, "refresh_token": "refresh-" + token,
		},
	}
}

func codexLoginRecord(id, workspace, user, plan, token string) *coreauth.Auth {
	claims := `{"https://api.openai.com/auth":{"chatgpt_account_id":"` + workspace + `","chatgpt_user_id":"` + user + `"}}`
	idToken := "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
	return &coreauth.Auth{
		ID: id, FileName: id, Provider: "codex",
		Metadata: map[string]any{
			"type": "codex", "email": id + "@example.test", "account_id": workspace,
			"plan_type": plan, "id_token": idToken, "access_token": token,
		},
	}
}

func writeSeedLogin(t *testing.T, dir string, record *coreauth.Auth) {
	t.Helper()
	store := NewFileTokenStore()
	store.SetBaseDir(dir)
	if _, err := store.Save(context.Background(), record); err != nil {
		t.Fatalf("seed login save %s: %v", record.ID, err)
	}
}

func listJSONFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			out = append(out, entry.Name())
		}
	}
	return out
}

func TestFileTokenStoreSaveLoginEnforcesLimitAndAllowsSameAccount(t *testing.T) {
	dir := t.TempDir()
	writeSeedLogin(t, dir, claudeLoginRecord("claude-a.json", "org-1", "acct-1", "old"))
	before, err := os.ReadFile(filepath.Join(dir, "claude-a.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AuthDir: dir, ClaudeAccountLimit: 1}
	store := NewFileTokenStore()
	store.SetBaseDir(dir)

	other := claudeLoginRecord("claude-b.json", "org-2", "acct-2", "new")
	if _, err := store.Save(testLoginCtx(cfg), other); !coreauth.IsAccountLimitExceededError(err) {
		t.Fatalf("second account save error = %v, want account limit error", err)
	}
	if files := listJSONFiles(t, dir); len(files) != 1 || files[0] != "claude-a.json" {
		t.Fatalf("files after rejected save = %v, want only claude-a.json", files)
	}
	after, err := os.ReadFile(filepath.Join(dir, "claude-a.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("rejected save modified the original account file")
	}

	unknown := &coreauth.Auth{ID: "unknown.json", FileName: "unknown.json", Provider: "claude", Metadata: map[string]any{"type": "claude", "access_token": "x"}}
	if _, err := store.Save(testLoginCtx(cfg), unknown); !coreauth.IsAccountLimitExceededError(err) {
		t.Fatalf("unconfirmed identity save error = %v, want account limit error", err)
	}
	if files := listJSONFiles(t, dir); len(files) != 1 {
		t.Fatalf("files after unknown save = %v, want 1", files)
	}

	same := claudeLoginRecord("claude-a.json", "org-1", "acct-1", "relogin")
	if _, err := store.Save(testLoginCtx(cfg), same); err != nil {
		t.Fatalf("same account relogin rejected: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "claude-a.json"))
	if !strings.Contains(string(raw), "relogin") {
		t.Fatalf("same account relogin did not update file: %s", raw)
	}

	unlimited := &config.Config{AuthDir: dir}
	if _, err := store.Save(testLoginCtx(unlimited), claudeLoginRecord("claude-c.json", "org-3", "acct-3", "u")); err != nil {
		t.Fatalf("unlimited save rejected: %v", err)
	}
}

func TestFileTokenStoreSaveCodexPlanChangeSameAccountAllowed(t *testing.T) {
	dir := t.TempDir()
	writeSeedLogin(t, dir, codexLoginRecord("codex-plus.json", "ws-1", "user-1", "plus", "old"))
	cfg := &config.Config{AuthDir: dir, GPTAccountLimit: 1}
	store := NewFileTokenStore()
	store.SetBaseDir(dir)
	// Different plan and filename, same workspace and user: same account.
	if _, err := store.Save(testLoginCtx(cfg), codexLoginRecord("codex-pro.json", "ws-1", "user-1", "pro", "new")); err != nil {
		t.Fatalf("codex plan change rejected: %v", err)
	}
	// Different workspace is a different account and must be rejected.
	if _, err := store.Save(testLoginCtx(cfg), codexLoginRecord("codex-other.json", "ws-2", "user-1", "plus", "new")); !coreauth.IsAccountLimitExceededError(err) {
		t.Fatalf("different codex workspace error = %v, want account limit error", err)
	}
	if files := listJSONFiles(t, dir); len(files) != 2 {
		t.Fatalf("codex files = %v, want plus and pro files", files)
	}
}

func TestFileTokenStoreNonLoginUpdatesAreNotBlocked(t *testing.T) {
	dir := t.TempDir()
	writeSeedLogin(t, dir, claudeLoginRecord("claude-a.json", "org-1", "acct-1", "old"))
	cfg := &config.Config{AuthDir: dir, ClaudeAccountLimit: 1}
	store := NewFileTokenStore()
	store.SetBaseDir(dir)

	// Refresh persistence and field edits do not carry login intent/config.
	updated := claudeLoginRecord("claude-a.json", "org-1", "acct-1", "refreshed")
	if _, err := store.Save(context.Background(), updated); err != nil {
		t.Fatalf("refresh-style save blocked: %v", err)
	}
	disabled := claudeLoginRecord("claude-a.json", "org-1", "acct-1", "refreshed")
	disabled.Disabled = true
	disabled.Status = coreauth.StatusDisabled
	if _, err := store.Save(context.Background(), disabled); err != nil {
		t.Fatalf("disable save blocked: %v", err)
	}
	if _, err := store.Save(context.Background(), updated); err != nil {
		t.Fatalf("re-enable save blocked: %v", err)
	}
	_ = cfg
}

func TestConcurrentDifferentAccountLoginsOnlyOneSucceeds(t *testing.T) {
	for round := 0; round < 20; round++ {
		dir := t.TempDir()
		cfg := &config.Config{AuthDir: dir, ClaudeAccountLimit: 1}
		storeA, storeB := NewFileTokenStore(), NewFileTokenStore()
		storeA.SetBaseDir(dir)
		storeB.SetBaseDir(dir)
		errs := make([]error, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, tc := range []struct {
			store *FileTokenStore
			rec   *coreauth.Auth
		}{
			{storeA, claudeLoginRecord("race-a.json", "org-a", "acct-a", "a")},
			{storeB, claudeLoginRecord("race-b.json", "org-b", "acct-b", "b")},
		} {
			wg.Add(1)
			go func(i int, tc struct {
				store *FileTokenStore
				rec   *coreauth.Auth
			}) {
				defer wg.Done()
				<-start
				_, errs[i] = tc.store.Save(testLoginCtx(cfg), tc.rec)
			}(i, tc)
		}
		close(start)
		wg.Wait()
		successes := 0
		for i, err := range errs {
			if err == nil {
				successes++
			} else if !coreauth.IsAccountLimitExceededError(err) {
				t.Fatalf("round %d call %d error = %v, want account limit error", round, i, err)
			}
		}
		if successes != 1 {
			t.Fatalf("round %d successes = %d, want 1 (errors=%v)", round, successes, errs)
		}
		if files := listJSONFiles(t, dir); len(files) != 1 {
			t.Fatalf("round %d files = %v, want 1", round, files)
		}
	}
}

type limitTestAuthenticator struct {
	provider string
	record   *coreauth.Auth
}

func (a *limitTestAuthenticator) Provider() string { return a.provider }
func (a *limitTestAuthenticator) Login(context.Context, *config.Config, *LoginOptions) (*coreauth.Auth, error) {
	return a.record, nil
}
func (a *limitTestAuthenticator) RefreshLead() *time.Duration { return nil }

func TestManagerLoginCommandLineEnforcesLimitAndAllowsSameAccount(t *testing.T) {
	dir := t.TempDir()
	writeSeedLogin(t, dir, claudeLoginRecord("claude-a.json", "org-1", "acct-1", "old"))
	cfg := &config.Config{AuthDir: dir, ClaudeAccountLimit: 1}
	store := NewFileTokenStore()
	store.SetBaseDir(dir)

	other := claudeLoginRecord("claude-b.json", "org-2", "acct-2", "new")
	mgr := NewManager(store, &limitTestAuthenticator{provider: "claude", record: other})
	if _, _, err := mgr.Login(context.Background(), "claude", cfg, nil); !coreauth.IsAccountLimitExceededError(err) {
		t.Fatalf("CLI login second account error = %v, want account limit error", err)
	}
	if files := listJSONFiles(t, dir); len(files) != 1 || files[0] != "claude-a.json" {
		t.Fatalf("CLI rejected login left files %v", files)
	}

	same := claudeLoginRecord("claude-a.json", "org-1", "acct-1", "relogin")
	mgr = NewManager(store, &limitTestAuthenticator{provider: "claude", record: same})
	if _, _, err := mgr.Login(context.Background(), "claude", cfg, nil); err != nil {
		t.Fatalf("CLI same account relogin rejected: %v", err)
	}
}

func TestAntigravityLoginRejectsSecondAccount(t *testing.T) {
	dir := t.TempDir()
	store := NewFileTokenStore()
	store.SetBaseDir(dir)
	login := func(email, subject string) error {
		_, err := SaveAntigravityLogin(t.Context(), store, &config.Config{AuthDir: dir, GeminiAccountLimit: 1}, newAntigravityLoginFixture(email, subject), "", nil, nil)
		return err
	}
	if err := login("a@example.test", "10001"); err != nil {
		t.Fatalf("first login: %v", err)
	}
	if err := login("b@example.test", "10002"); !coreauth.IsAccountLimitExceededError(err) {
		t.Fatalf("second account error = %v, want account limit error", err)
	}
	if files := listJSONFiles(t, dir); len(files) != 1 {
		t.Fatalf("files after rejected login = %v", files)
	}
	if err := login("a@example.test", "10001"); err != nil {
		t.Fatalf("same account rejected: %v", err)
	}
}

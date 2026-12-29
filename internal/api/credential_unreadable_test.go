package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// managedLoginExecutor refreshes with the provider's real refresh code. Only the
// token endpoint and the model answer are stand-ins.
type managedLoginExecutor struct{ lab *gptSaveLab }

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (e managedLoginExecutor) Identifier() string { return e.lab.provider }

func (e managedLoginExecutor) Refresh(ctx context.Context, login *auth.Auth) (*auth.Auth, error) {
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost {
			return nil, errors.New("profile lookup is not part of this test")
		}
		return e.lab.tokens.token(r)
	})}
	result, errRefresh := sdkauth.RefreshCredential(ctx, e.lab.server.cfg, login, client)
	return result.Auth, errRefresh
}

func (e managedLoginExecutor) Execute(context.Context, *auth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.lab.inference.Add(1)
	return cliproxyexecutor.Response{Payload: []byte(`{"id":"ok"}`)}, nil
}

func (e managedLoginExecutor) ExecuteStream(context.Context, *auth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	e.lab.inference.Add(1)
	chunks := make(chan cliproxyexecutor.StreamChunk, 1)
	chunks <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {\"id\":\"ok\"}\n\n")}
	close(chunks)
	return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
}

func (e managedLoginExecutor) CountTokens(context.Context, *auth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, errors.New("unused")
}

func (e managedLoginExecutor) HttpRequest(context.Context, *auth.Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func newManagedSaveLab(t *testing.T, provider, family string) *gptSaveLab {
	t.Helper()
	lab := newGPTSaveLab(t)
	lab.provider, lab.family = provider, family
	lab.manager.RegisterExecutor(managedLoginExecutor{lab})
	return lab
}

var managedLogins = []struct{ provider, family, record string }{
	{"claude", "claude", refreshstate.FamilyClaude},
	{"antigravity", "gemini", refreshstate.FamilyGemini},
}

// recordFolder creates the folder that holds refresh records.
func (l *gptSaveLab) recordFolder(t *testing.T) string {
	t.Helper()
	folder := filepath.Join(l.dir, refreshstate.StateDirName)
	if errMkdir := os.MkdirAll(folder, 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	return folder
}

// retrySoon checks that the next attempt is due within 30 seconds and runs it now.
func (l *gptSaveLab) retrySoon(t *testing.T, name string) {
	t.Helper()
	login, _ := l.manager.GetByID(name)
	if wait := time.Until(login.NextRefreshAfter); login.NextRefreshAfter.IsZero() || wait > 30*time.Second {
		t.Errorf("next attempt after %s (%v), want within 30 seconds", wait, login.NextRefreshAfter)
	}
	_ = l.forceRefresh(name)
}

// An expired login whose refresh record cannot be read is stopped, reported and
// resumed without help, and nothing is sent meanwhile.
func TestExpiredLoginStopsWhileRefreshRecordUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows still reports a missing record as missing in a folder that denies reads")
	}
	for _, login := range managedLogins {
		t.Run(login.provider, func(t *testing.T) {
			lab := newManagedSaveLab(t, login.provider, login.family)
			lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
			restore := denyReads(t, lab.recordFolder(t))
			lab.startAutoRefresh()
			lab.waitForHealth(t, 20*time.Second, http.StatusServiceUnavailable, "credential_save_failed")
			lab.wantReplies(t, "503 credential_save_failed")
			if sent := lab.tokens.sent.Load(); sent != 0 {
				t.Errorf("token requests = %d while the record was unreadable, want 0", sent)
			}
			restore()
			lab.waitForHealth(t, 30*time.Second, http.StatusOK, "")
			lab.wantReplies(t, "200")
			if sent := lab.tokens.sent.Load(); sent != 1 {
				t.Errorf("token requests = %d, want exactly 1", sent)
			}
		})
	}
}

// A refused or replaced grant whose record is unreadable at startup is not used,
// and asks for a new sign-in as soon as the record can be read again.
func TestRecordedRefusalSurvivesUnreadableRecord(t *testing.T) {
	for _, login := range managedLogins {
		for _, state := range []string{"rejected", "rotated"} {
			t.Run(login.provider+"/"+state, func(t *testing.T) {
				lab := newManagedSaveLab(t, login.provider, login.family)
				const token = "refresh-expired.json"
				writer := refreshstate.ForDir(lab.dir)
				errRecord := writer.RecordRejected(login.record, token, "invalid_grant", time.Now())
				if state == "rotated" {
					errRecord = writer.RecordRotated(login.record, token, refreshstate.Fingerprint(login.record, "next"), time.Now())
				}
				writer.Close()
				if errRecord != nil {
					t.Fatal(errRecord)
				}
				record := filepath.Join(lab.recordFolder(t), refreshstate.Fingerprint(login.record, token))
				saved, errRead := os.ReadFile(record)
				if errRead != nil {
					t.Fatal(errRead)
				}
				restore := denyReads(t, record)
				lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
				_ = lab.forceRefresh("expired.json")
				lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
				lab.wantReplies(t, "503 credential_save_failed")
				restore()
				lab.retrySoon(t, "expired.json")
				lab.wantHealth(t, http.StatusServiceUnavailable, "login_required")
				lab.wantReplies(t, "503 upstream_authentication_required")
				if sent := lab.tokens.sent.Load(); sent != 0 {
					t.Errorf("token requests = %d, want 0", sent)
				}
				if after, errAfter := os.ReadFile(record); errAfter != nil || string(after) != string(saved) {
					t.Errorf("record = %s, %v, want it unchanged: %s", after, errAfter, saved)
				}
			})
		}
	}
}

// A login already known to be refused keeps that reason when its record later
// becomes unreadable.
func TestKnownRefusalKeepsItsReasonWhileRecordUnreadable(t *testing.T) {
	for _, login := range managedLogins {
		t.Run(login.provider, func(t *testing.T) {
			lab := newManagedSaveLab(t, login.provider, login.family)
			lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
			lab.tokens.answer = func(r *http.Request) (*http.Response, error) {
				return tokenReply(r, http.StatusBadRequest, `{"error":"invalid_grant"}`), nil
			}
			_ = lab.forceRefresh("expired.json")
			lab.wantHealth(t, http.StatusServiceUnavailable, "login_required")
			sent := lab.tokens.sent.Load()
			restore := denyReads(t, filepath.Join(lab.recordFolder(t), refreshstate.Fingerprint(login.record, "refresh-expired.json")))
			for range 2 {
				_ = lab.forceRefresh("expired.json")
				lab.wantHealth(t, http.StatusServiceUnavailable, "login_required")
				lab.wantReplies(t, "503 upstream_authentication_required")
				restore()
			}
			if again := lab.tokens.sent.Load() - sent; again != 0 {
				t.Errorf("a refused grant was sent %d more times", again)
			}
		})
	}
}

// GPT keeps its claims in another folder and also reads the login file itself.
func TestGPTExpiredLoginStopsWhileLoginUnreadable(t *testing.T) {
	for _, blocked := range []string{"login folder", "login file", "claim folder"} {
		t.Run(blocked, func(t *testing.T) {
			if runtime.GOOS == "windows" && blocked != "login file" {
				t.Skip("Windows opens files by path in a folder that denies reads")
			}
			lab := newGPTSaveLab(t)
			target := lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
			switch blocked {
			case "login folder":
				target = lab.dir
			case "claim folder":
				target = filepath.Join(lab.dir, ".codex-refresh")
				if errMkdir := os.Mkdir(target, 0o700); errMkdir != nil {
					t.Fatal(errMkdir)
				}
			}
			restore := denyReads(t, target)
			_ = lab.forceRefresh("expired.json")
			lab.wantHealth(t, http.StatusServiceUnavailable, "credential_save_failed")
			lab.wantReplies(t, "503 credential_save_failed")
			if sent := lab.tokens.sent.Load(); sent != 0 {
				t.Errorf("token requests = %d while unreadable, want 0", sent)
			}
			restore()
			lab.retrySoon(t, "expired.json")
			lab.wantHealth(t, http.StatusOK, "")
			lab.wantReplies(t, "200")
			if sent := lab.tokens.sent.Load(); sent != 1 {
				t.Errorf("token requests = %d, want exactly 1", sent)
			}
		})
	}
}

// The claim proves the grant was already used, so an unreadable result asks for a
// new sign-in and never sends the grant again.
func TestGPTUsedGrantWithUnreadableResultIsNotSentAgain(t *testing.T) {
	for _, receipt := range []string{`{"rejected":"invalid_grant"}`, codex.PendingRefreshReceipt} {
		t.Run(receipt, func(t *testing.T) {
			lab := newGPTSaveLab(t)
			lab.addLogin(t, "expired.json", time.Now().Add(-time.Hour))
			key := fmt.Sprintf("%x", sha256.Sum256([]byte(codex.ClientID+"\x00refresh-expired.json")))
			journal := &codex.FileRefreshJournal{Dir: lab.dir}
			if claimed, errClaim := journal.RefreshClaim(context.Background(), key); !claimed || errClaim != nil {
				t.Fatal(claimed, errClaim)
			}
			if errComplete := journal.RefreshComplete(context.Background(), key, []byte(receipt)); errComplete != nil {
				t.Fatal(errComplete)
			}
			restore := denyReads(t, filepath.Join(lab.dir, ".codex-refresh", key, "receipt"))
			for range 2 {
				_ = lab.forceRefresh("expired.json")
				lab.wantHealth(t, http.StatusServiceUnavailable, "login_required")
				restore()
			}
			if sent := lab.tokens.sent.Load(); sent != 0 {
				t.Errorf("token requests = %d, want 0", sent)
			}
		})
	}
}

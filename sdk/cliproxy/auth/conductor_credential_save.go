package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/refreshstate"
	log "github.com/sirupsen/logrus"
)

func appendUniqueToken(tokens []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return tokens
	}
	for _, existing := range tokens {
		if existing == value {
			return tokens
		}
	}
	return append(tokens, value)
}

func metadataRefreshTokens(meta map[string]any) []string {
	if meta == nil {
		return nil
	}
	var tokens []string
	if value, ok := meta["refresh_token"].(string); ok {
		tokens = appendUniqueToken(tokens, value)
	}
	if value, ok := meta["refreshToken"].(string); ok {
		tokens = appendUniqueToken(tokens, value)
	}
	if siwc, ok := meta["siwc"].(map[string]any); ok {
		if value, okValue := siwc["refresh_token"].(string); okValue {
			tokens = appendUniqueToken(tokens, value)
		}
	}
	return tokens
}

func authMetadataRefreshTokens(auth *Auth) []string {
	if auth == nil {
		return nil
	}
	var tokens []string
	tokens = appendUniqueToken(tokens, authRefreshToken(auth))
	tokens = appendUniqueToken(tokens, authSIWCTokenField(auth, "refresh_token"))
	return tokens
}

// credentialRefreshChanged covers the providers whose unsaved credentials stop
// new requests; other providers keep serving from memory.
func credentialRefreshChanged(previous, current *Auth) bool {
	if previous == nil || current == nil {
		return false
	}
	if !managedRefreshProvider(current.Provider) && !strings.EqualFold(strings.TrimSpace(current.Provider), "codex") {
		return false
	}
	if secretGrantChanged(previous, current) {
		return true
	}
	return current.CodexRefreshPatch != nil && current.CodexRefreshPatch.UpstreamRefreshed()
}

func replacedRefreshTokens(previous, current *Auth) []string {
	if previous == nil || !credentialRefreshChanged(previous, current) {
		return nil
	}
	var tokens []string
	for _, token := range authMetadataRefreshTokens(previous) {
		tokens = appendUniqueToken(tokens, token)
	}
	return tokens
}

func matchesPreviousRefreshToken(meta map[string]any, previous []string) bool {
	if len(previous) == 0 {
		return false
	}
	for _, token := range metadataRefreshTokens(meta) {
		for _, old := range previous {
			if old != "" && token == old {
				return true
			}
		}
	}
	return false
}

func (m *Manager) pendingCredentialSaveTokens(id string) ([]string, bool) {
	if m == nil {
		return nil, false
	}
	queue := &m.persistRetries
	queue.mu.Lock()
	defer queue.mu.Unlock()
	entry := queue.pending[id]
	if entry == nil || len(entry.previousTokens) == 0 {
		return nil, false
	}
	return append([]string(nil), entry.previousTokens...), true
}

func (m *Manager) pendingCredentialSaveStatus(id string, incoming *Auth) (bool, bool) {
	tokens, pending := m.pendingCredentialSaveTokens(id)
	if !pending {
		return false, false
	}
	old := matchesPreviousRefreshToken(incoming.Metadata, tokens)
	return true, old
}

// persistAuthUpdateLocked records whether a credential-bearing update reached
// its store. Callers hold m.mu; persistLocked releases it during store I/O.
func (m *Manager) persistAuthUpdateLocked(ctx context.Context, auth, previous *Auth, mode updateAuthMode) error {
	hadFailedSave := previous != nil && previous.CredentialSaveFailed
	if previous != nil {
		auth.CredentialSaveFailed = hadFailedSave
	}
	replaced := replacedRefreshTokens(previous, auth)
	changedCredential := mode != updateModeReplace && credentialRefreshChanged(previous, auth)
	errPersist := m.persistLocked(ctx, auth, replaced...)
	if errPersist == nil {
		if !shouldSkipPersist(ctx) || !hadFailedSave {
			auth.CredentialSaveFailed = false
		}
		return nil
	}
	if hadFailedSave || changedCredential {
		auth.CredentialSaveFailed = true
	}
	return errPersist
}

// loadedCredentialAuth keeps an unsaved refreshed credential when a reload
// still shows the pre-refresh file, and adopts the file when it changed.
func (m *Manager) loadedCredentialAuth(auth, previous *Auth, now time.Time) *Auth {
	if auth == nil {
		return nil
	}
	pending, oldFile := m.pendingCredentialSaveStatus(auth.ID, auth)
	if pending {
		if oldFile && previous != nil {
			return previous.Clone()
		}
		if !oldFile {
			m.forgetPersistRetry(auth.ID)
		}
	}
	ApplyRecordedRefreshRejection(auth, now)
	return auth
}

// skipStaleFileSnapshot keeps the in-memory refreshed credential when a
// watcher event still carries the pre-refresh file content.
func (m *Manager) skipStaleFileSnapshot(incoming *Auth) bool {
	pending, oldFile := m.pendingCredentialSaveStatus(incoming.ID, incoming)
	if !pending {
		return false
	}
	if oldFile {
		return true
	}
	m.abandonCredentialSave(incoming.ID)
	return false
}

// abandonCredentialSave drops an unsaved credential in favour of the one its
// file now carries. Callers hold the mutation gate but not m.mu.
func (m *Manager) abandonCredentialSave(id string) {
	m.forgetPersistRetry(id)
	m.mu.Lock()
	if current := m.auths[id]; current != nil {
		current.CredentialSaveFailed = false
	}
	m.mu.Unlock()
}

type persistFileOutcome int

const (
	persistFileProceed persistFileOutcome = iota
	persistFileDrop
	persistFileRetryLater
	persistFileExternalCredential
)

func decodeMetadataFile(data []byte) (map[string]any, bool) {
	var meta map[string]any
	if errUnmarshal := json.Unmarshal(data, &meta); errUnmarshal != nil || len(meta) == 0 {
		return nil, false
	}
	return meta, true
}

func classifyPersistRetryFile(path, failedState string, previousTokens []string) (persistFileOutcome, map[string]any) {
	if path == "" {
		return persistFileProceed, nil
	}
	if len(previousTokens) == 0 {
		state, errState := persistFileState(path)
		if errState != nil {
			return persistFileRetryLater, nil
		}
		if state != failedState {
			return persistFileDrop, nil
		}
		return persistFileProceed, nil
	}
	data, errRead := os.ReadFile(path)
	if errors.Is(errRead, os.ErrNotExist) {
		parentInfo, errParent := os.Stat(filepath.Dir(path))
		if errParent == nil && !parentInfo.IsDir() {
			return persistFileRetryLater, nil
		}
		if errParent != nil && !errors.Is(errParent, os.ErrNotExist) {
			return persistFileRetryLater, nil
		}
		if errParent == nil && parentInfo.IsDir() {
			return persistFileDrop, nil
		}
		return persistFileProceed, nil
	}
	if errRead != nil {
		return persistFileRetryLater, nil
	}
	meta, ok := decodeMetadataFile(data)
	if !ok {
		return persistFileRetryLater, nil
	}
	if matchesPreviousRefreshToken(meta, previousTokens) {
		return persistFileProceed, nil
	}
	return persistFileExternalCredential, meta
}

// adoptExternalCredential replaces the credential with the one its file now
// carries, as a file event would. Callers hold the mutation gate and run
// finishAuthUpdate on the result after releasing it.
func (m *Manager) adoptExternalCredential(ctx context.Context, id string, meta map[string]any) (*Auth, bool) {
	m.abandonCredentialSave(id)
	adopted, ok := m.GetByID(id)
	if !ok || adopted == nil {
		return nil, false
	}
	adopted.Metadata, adopted.Storage = meta, nil
	committed, _, persistCooldown, errUpdate := m.updateInternalLocked(WithSkipPersist(ctx), nil, adopted, updateModeReplace)
	if errUpdate != nil {
		log.WithField("auth_id", id).Warnf("failed to adopt the credential in the auth file: %v", errUpdate)
		return nil, false
	}
	return committed, persistCooldown
}

func (m *Manager) clearCredentialSaveFailedLocked(current *Auth) {
	if current == nil {
		return
	}
	current.CredentialSaveFailed = false
	current.Generation++
	current.UpdatedAt = time.Now()
	m.notifyAuthChangeLocked(current.ID)
}

func (m *Manager) flushRefreshStateStores() {
	m.mu.RLock()
	auths := make([]*Auth, 0, len(m.auths))
	for _, auth := range m.auths {
		if auth != nil {
			auths = append(auths, auth.Clone())
		}
	}
	m.mu.RUnlock()
	for _, auth := range auths {
		if _, ok := refreshstate.FamilyForProvider(auth.Provider); !ok || AuthRefreshStateDir(auth) == "" {
			continue
		}
		CredentialRefreshStateStore(auth).Flush()
	}
}

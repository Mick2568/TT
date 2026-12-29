package auth

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Delays between background attempts to save a credential whose save failed.
var (
	persistRetryMinDelay = time.Second
	persistRetryMaxDelay = 30 * time.Second
)

// persistFlushTimeout bounds the last attempt on shutdown.
const persistFlushTimeout = 5 * time.Second

type persistRetry struct {
	timer *time.Timer
	delay time.Duration
	path  string
	// fileState is the backing file as our own failed saves left it.
	fileState string
	// previousTokens identify the pre-refresh refresh tokens still expected on disk.
	previousTokens []string
}

type persistRetryQueue struct {
	mu      sync.Mutex
	pending map[string]*persistRetry
	closed  bool
}

// persistFileState identifies the version of the backing file. It reads only the
// file metadata, which stays available while another process locks the content.
func persistFileState(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	info, errStat := os.Stat(path)
	if errors.Is(errStat, fs.ErrNotExist) {
		return "missing", nil
	}
	if errStat != nil {
		return "unknown", errStat
	}
	return fmt.Sprintf("%d:%d", info.ModTime().UnixNano(), info.Size()), nil
}

// trackPersistResult schedules a retry after a failed save and forgets it once
// any later save of the same credential succeeds. fileBefore is the backing file
// just before this save.
func (m *Manager) trackPersistResult(ctx context.Context, auth *Auth, fileBefore string, errPersist error, previousTokens ...string) {
	if auth == nil || shouldSkipPersist(ctx) {
		return
	}
	if errPersist == nil {
		m.forgetPersistRetry(auth.ID)
		return
	}
	// Metadata entries are caches and are preempted on purpose.
	if isMetadataPersistContext(ctx) {
		return
	}
	path := auth.Attributes[AttributePath]
	state, _ := persistFileState(path)

	queue := &m.persistRetries
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if queue.closed {
		return
	}
	if entry := queue.pending[auth.ID]; entry != nil {
		// Remote stores rewrite the local mirror even when the upload fails. Accept
		// that as ours only if nobody else touched the file in between.
		if entry.fileState == fileBefore {
			entry.fileState = state
		}
		entry.previousTokens = mergePreviousTokens(entry.previousTokens, previousTokens)
		return
	}
	if queue.pending == nil {
		queue.pending = make(map[string]*persistRetry)
	}
	id := auth.ID
	queue.pending[id] = &persistRetry{
		delay:          persistRetryMinDelay,
		path:           path,
		fileState:      state,
		previousTokens: mergePreviousTokens(nil, previousTokens),
		timer:          time.AfterFunc(persistRetryMinDelay, func() { m.retryPersist(context.Background(), id) }),
	}
}

func mergePreviousTokens(base []string, extra []string) []string {
	for _, token := range extra {
		base = appendUniqueToken(base, token)
	}
	return base
}

func (m *Manager) forgetPersistRetry(id string) {
	queue := &m.persistRetries
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if entry := queue.pending[id]; entry != nil {
		entry.timer.Stop()
		delete(queue.pending, id)
	}
}

func (m *Manager) backOffPersistRetry(id string) {
	queue := &m.persistRetries
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if entry := queue.pending[id]; entry != nil && !queue.closed {
		entry.delay = min(entry.delay*2, persistRetryMaxDelay)
		entry.timer.Stop()
		entry.timer.Reset(entry.delay)
	}
}

func (m *Manager) persistRetrySnapshot(id string) (path, failedState string, previousTokens []string, ok bool) {
	queue := &m.persistRetries
	queue.mu.Lock()
	defer queue.mu.Unlock()
	entry := queue.pending[id]
	if entry == nil {
		return "", "", nil, false
	}
	return entry.path, entry.fileState, append([]string(nil), entry.previousTokens...), true
}

// retryPersist saves the credential as it is now, never the copy that failed.
// It gives up when the credential was removed, or when its file was deleted or
// rewritten by someone else since the failure.
func (m *Manager) retryPersist(ctx context.Context, id string) {
	release, errLock := m.lockAuthMutationContext(ctx, id)
	if errLock != nil {
		return
	}
	defer release()

	path, failedState, previousTokens, ok := m.persistRetrySnapshot(id)
	if !ok {
		return
	}
	outcome, diskMeta := classifyPersistRetryFile(path, failedState, previousTokens)
	if outcome == persistFileRetryLater {
		m.backOffPersistRetry(id)
		return
	}
	if outcome == persistFileDrop {
		log.WithField("auth_id", id).Warn("auth file was removed or replaced; dropping the pending save")
		m.forgetPersistRetry(id)
		return
	}
	if outcome == persistFileExternalCredential {
		log.WithField("auth_id", id).Warn("auth file carries a different credential; adopting it")
		adopted, persistCooldown := m.adoptExternalCredential(ctx, id, diskMeta)
		release()
		m.finishAuthUpdate(ctx, adopted, persistCooldown)
		return
	}
	m.completePersistRetry(ctx, id)
}

func (m *Manager) completePersistRetry(ctx context.Context, id string) {
	m.mu.Lock()
	current := m.auths[id]
	if current == nil {
		m.mu.Unlock()
		m.forgetPersistRetry(id)
		return
	}
	if errPersist := m.persistLocked(ctx, current); errPersist != nil {
		log.WithField("auth_id", id).Debugf("retry to persist auth failed: %v", errPersist)
		m.mu.Unlock()
		m.backOffPersistRetry(id)
		return
	}
	var schedulerSnapshot *Auth
	if current.CredentialSaveFailed {
		m.clearCredentialSaveFailedLocked(current)
		schedulerSnapshot = current.Clone()
	}
	m.mu.Unlock()
	if m.scheduler != nil && schedulerSnapshot != nil {
		m.scheduler.upsertAuth(schedulerSnapshot)
	}
	log.WithField("auth_id", id).Info("persisted auth after an earlier save failure")
}

// FlushPendingPersists makes one last attempt to save every credential that is
// still waiting for a retry, then stops scheduling retries. Call it on shutdown.
func (m *Manager) FlushPendingPersists(ctx context.Context) {
	if m == nil {
		return
	}
	queue := &m.persistRetries
	queue.mu.Lock()
	queue.closed = true
	ids := make([]string, 0, len(queue.pending))
	for id, entry := range queue.pending {
		entry.timer.Stop()
		ids = append(ids, id)
	}
	queue.mu.Unlock()

	// Stopping the server may have used up the shutdown deadline.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), persistFlushTimeout)
	defer cancel()
	for _, id := range ids {
		m.retryPersist(ctx, id)
		if m.hasPersistRetry(id) {
			log.WithField("auth_id", id).Warn("auth could not be persisted before shutdown; signing in again may be required")
		}
	}
	m.flushRefreshStateStores()
}

func (m *Manager) hasPersistRetry(id string) bool {
	m.persistRetries.mu.Lock()
	defer m.persistRetries.mu.Unlock()
	return m.persistRetries.pending[id] != nil
}

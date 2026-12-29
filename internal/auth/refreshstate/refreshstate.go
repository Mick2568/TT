// Package refreshstate persists OAuth refresh-token lifecycle records per
// credential folder: explicit rejections, in-progress registrations, and
// rotated (replaced) grants.
package refreshstate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
)

const (
	// StateRejected records an explicit provider refusal.
	StateRejected = "rejected"
	// StateRefreshing records that a refresh was about to be sent.
	StateRefreshing = "refreshing"
	// StateRotated records that the provider issued a new refresh token.
	StateRotated = "rotated"
	// StateDirName is the directory name holding lifecycle records.
	StateDirName = ".refresh-state"

	FamilyClaude = "claude"
	FamilyGemini = "gemini"

	defaultRejectionCode = "invalid_grant"
	retryInitialDelay    = time.Second
	retryMaxDelay        = 30 * time.Second
)

// Status is the outcome of reading a refresh lifecycle record.
type Status int

const (
	StatusAbsent Status = iota
	StatusRejected
	StatusUnreadable
	StatusRefreshing
	StatusRotated
)

// CheckResult describes the stored state for one refresh grant.
type CheckResult struct {
	Status Status
	Code   string
	Next   string
	// Active means this process is sending that refresh right now, as opposed to
	// a registration left behind by an earlier run.
	Active bool
}

// ErrRefreshActive reports that the same grant is already being refreshed.
var ErrRefreshActive = errors.New("credential refresh already in progress")

// Hooks overrides filesystem and retry waiting for tests.
type Hooks struct {
	Read   func(path string) ([]byte, error)
	Write  func(path string, data []byte, perm os.FileMode) error
	Remove func(path string) error
	Wait   func(ctx context.Context, delay time.Duration) bool
}

var (
	hooksMu sync.RWMutex
	hooks   Hooks
)

// SetHooksForTest installs hooks and returns a function that restores the
// previous hooks.
func SetHooksForTest(next Hooks) func() {
	hooksMu.Lock()
	prev := hooks
	hooks = next
	hooksMu.Unlock()
	return func() {
		hooksMu.Lock()
		hooks = prev
		hooksMu.Unlock()
	}
}

func currentHooks() Hooks {
	hooksMu.RLock()
	h := hooks
	hooksMu.RUnlock()
	if h.Read == nil {
		h.Read = os.ReadFile
	}
	if h.Write == nil {
		h.Write = misc.WriteFileAtomic
	}
	if h.Remove == nil {
		h.Remove = os.Remove
	}
	if h.Wait == nil {
		h.Wait = waitRetry
	}
	return h
}

func waitRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

var (
	allowedCodes = map[string]bool{
		"invalid_grant":             true,
		"invalid_rapt":              true,
		"token_revoked":             true,
		"refresh_token_revoked":     true,
		"refresh_token_expired":     true,
		"refresh_token_invalidated": true,
		"refresh_token_reused":      true,
		"unauthorized":              true,
	}
	registryMu sync.Mutex
	registry   = make(map[string]*Store)
)

// FamilyForProvider maps supported provider names to the family used in
// fingerprints. Other providers have no refresh lifecycle journal.
func FamilyForProvider(provider string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude":
		return FamilyClaude, true
	case "antigravity", "google-ultra":
		return FamilyGemini, true
	default:
		return "", false
	}
}

// Fingerprint returns sha256(family + separator + refreshToken) in hex.
func Fingerprint(family, refreshToken string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(family+"\x00"+refreshToken)))
}

// IsAllowedCode reports whether code is in the persisted code whitelist.
func IsAllowedCode(code string) bool {
	return allowedCodes[strings.ToLower(strings.TrimSpace(code))]
}

func normalizeCode(code string) string {
	lower := strings.ToLower(strings.TrimSpace(code))
	if allowedCodes[lower] {
		return lower
	}
	return defaultRejectionCode
}

type recordState struct {
	state string
	code  string
	next  string
	at    time.Time
}

// Store is the process-wide state holder for one credential folder.
type Store struct {
	dir        string
	mu         sync.Mutex
	ioMu       sync.Mutex
	memory     map[string]recordState
	pending    map[string]*pendingRecord
	clears     map[string]*pendingClear
	active     map[string]bool
	closed     bool
	ctx        context.Context
	cancel     context.CancelFunc
	retryGroup sync.WaitGroup
}

type pendingRecord struct {
	record recordState
	cancel context.CancelFunc
}

type pendingClear struct {
	cancel context.CancelFunc
}

// ForDir returns the shared store for dir. An empty dir uses the shared
// memory-only store.
func ForDir(dir string) *Store {
	return sharedStore(normalizeDir(dir), true)
}

// ForMemory returns an isolated memory-only store for one credential scope.
func ForMemory(scope string) *Store {
	return sharedStore("memory\x00"+strings.TrimSpace(scope), false)
}

func normalizeDir(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	if abs, errAbs := filepath.Abs(dir); errAbs == nil {
		dir = abs
	}
	return filepath.Clean(dir)
}

func sharedStore(key string, persistent bool) *Store {
	registryMu.Lock()
	defer registryMu.Unlock()
	if existing := registry[key]; existing != nil && !existing.isClosed() {
		return existing
	}
	store := newStore(key, persistent)
	registry[key] = store
	return store
}

func newStore(key string, persistent bool) *Store {
	ctx, cancel := context.WithCancel(context.Background())
	store := &Store{
		mu:      sync.Mutex{},
		closed:  false,
		ctx:     ctx,
		cancel:  cancel,
		memory:  make(map[string]recordState),
		pending: make(map[string]*pendingRecord),
		clears:  make(map[string]*pendingClear),
		active:  make(map[string]bool),
	}
	if persistent && key != "" {
		store.dir = key
	}
	return store
}

func (s *Store) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Store) path(fingerprint string) string {
	return filepath.Join(s.dir, StateDirName, fingerprint)
}

func resultFromRecord(rec recordState) CheckResult {
	switch rec.state {
	case StateRejected:
		return CheckResult{Status: StatusRejected, Code: normalizeCode(rec.code)}
	case StateRefreshing:
		return CheckResult{Status: StatusRefreshing}
	case StateRotated:
		return CheckResult{Status: StatusRotated, Next: rec.next}
	default:
		return CheckResult{Status: StatusAbsent}
	}
}

// Check reports the stored lifecycle state for the refresh token.
func (s *Store) Check(family, refreshToken string) CheckResult {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return CheckResult{Status: StatusAbsent}
	}
	fingerprint := Fingerprint(family, refreshToken)
	s.mu.Lock()
	if s.active[fingerprint] {
		s.mu.Unlock()
		return CheckResult{Status: StatusRefreshing, Active: true}
	}
	if rec, ok := s.memory[fingerprint]; ok {
		s.mu.Unlock()
		return resultFromRecord(rec)
	}
	if entry := s.pending[fingerprint]; entry != nil {
		rec := entry.record
		s.mu.Unlock()
		return resultFromRecord(rec)
	}
	if s.clears[fingerprint] != nil {
		s.mu.Unlock()
		return CheckResult{Status: StatusAbsent}
	}
	dir := s.dir
	s.mu.Unlock()
	if dir == "" {
		return CheckResult{Status: StatusAbsent}
	}
	h := currentHooks()
	data, errRead := h.Read(filepath.Join(dir, StateDirName, fingerprint))
	if errors.Is(errRead, os.ErrNotExist) {
		return CheckResult{Status: StatusAbsent}
	}
	if errRead != nil {
		return CheckResult{Status: StatusUnreadable}
	}
	rec, ok := parseStateRecord(data)
	if !ok {
		return CheckResult{Status: StatusRejected, Code: defaultRejectionCode}
	}
	return resultFromRecord(rec)
}

func isFingerprint(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func parseStateRecord(data []byte) (recordState, bool) {
	if !ojson.ValidBytes(data) {
		return recordState{}, false
	}
	doc := ojson.ParseBytes(data)
	if !doc.IsObject() {
		return recordState{}, false
	}
	atText := strings.TrimSpace(doc.Get("at").String())
	if atText == "" {
		return recordState{}, false
	}
	at, errParse := time.Parse(time.RFC3339, atText)
	if errParse != nil {
		return recordState{}, false
	}
	state := strings.ToLower(strings.TrimSpace(doc.Get("state").String()))
	switch state {
	case StateRejected:
		code := strings.ToLower(strings.TrimSpace(doc.Get("code").String()))
		if !allowedCodes[code] {
			return recordState{}, false
		}
		return recordState{state: StateRejected, code: code, at: at.UTC()}, true
	case StateRefreshing:
		return recordState{state: StateRefreshing, at: at.UTC()}, true
	case StateRotated:
		next := strings.ToLower(strings.TrimSpace(doc.Get("next").String()))
		if !isFingerprint(next) {
			return recordState{}, false
		}
		return recordState{state: StateRotated, next: next, at: at.UTC()}, true
	default:
		return recordState{}, false
	}
}

func parseRecord(data []byte) (string, bool) {
	rec, ok := parseStateRecord(data)
	if !ok || rec.state != StateRejected {
		return "", false
	}
	return rec.code, true
}

func encodeRecord(code string, at time.Time) []byte {
	return encodeStateRecord(recordState{state: StateRejected, code: normalizeCode(code), at: at})
}

func encodeStateRecord(rec recordState) []byte {
	at := rec.at
	if at.IsZero() {
		at = time.Now()
	}
	doc := ojson.NewDoc(nil)
	_ = doc.Set("state", rec.state)
	if rec.state == StateRejected {
		_ = doc.Set("code", normalizeCode(rec.code))
	}
	if rec.state == StateRotated {
		_ = doc.Set("next", rec.next)
	}
	_ = doc.Set("at", at.UTC().Format(time.RFC3339))
	return doc.Bytes()
}

func (s *Store) currentState(family, refreshToken string) (recordState, Status) {
	res := s.Check(family, refreshToken)
	switch res.Status {
	case StatusRejected:
		return recordState{state: StateRejected, code: res.Code}, res.Status
	case StatusRefreshing:
		return recordState{state: StateRefreshing}, res.Status
	case StatusRotated:
		return recordState{state: StateRotated, next: res.Next}, res.Status
	default:
		return recordState{}, res.Status
	}
}

// RecordRefreshing writes an in-progress registration before a refresh is sent.
// A write failure leaves the previous state untouched and does not schedule a
// retry, because the refresh itself is refused. Claude replaces the grant on
// every refresh, so a second refresh of the same grant gets ErrRefreshActive.
func (s *Store) RecordRefreshing(family, refreshToken string, at time.Time) error {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	_, current := s.currentState(family, refreshToken)
	if current == StatusRejected || current == StatusRotated {
		// Another refresh of this grant finished since the caller checked it.
		return ErrRefreshActive
	}
	if current == StatusUnreadable {
		return errors.New("refresh state unreadable")
	}
	if at.IsZero() {
		at = time.Now()
	}
	rec := recordState{state: StateRefreshing, at: at}
	fingerprint := Fingerprint(family, refreshToken)
	s.mu.Lock()
	if s.active[fingerprint] && family == FamilyClaude {
		s.mu.Unlock()
		return ErrRefreshActive
	}
	if s.dir == "" {
		s.memory[fingerprint] = rec
		s.mu.Unlock()
		return nil
	}
	if s.closed {
		s.mu.Unlock()
		return errors.New("refresh state store is closed")
	}
	s.active[fingerprint] = true
	clearEntry := s.clears[fingerprint]
	delete(s.clears, fingerprint)
	s.mu.Unlock()
	if clearEntry != nil && clearEntry.cancel != nil {
		clearEntry.cancel()
	}
	errWrite := s.writeDirect(fingerprint, rec)
	if errWrite != nil {
		s.endActive(fingerprint)
		if clearEntry != nil {
			s.restoreClearAfterFailedStart(fingerprint)
		}
		return errWrite
	}
	s.mu.Lock()
	if entry := s.pending[fingerprint]; entry != nil && entry.record.state == StateRefreshing {
		delete(s.pending, fingerprint)
	}
	s.mu.Unlock()
	return nil
}

func (s *Store) endActive(fingerprint string) {
	s.mu.Lock()
	delete(s.active, fingerprint)
	s.mu.Unlock()
}

func (s *Store) restoreClearAfterFailedStart(fingerprint string) {
	s.mu.Lock()
	if s.clears[fingerprint] != nil || s.closed {
		s.mu.Unlock()
		return
	}
	entry := &pendingClear{}
	s.clears[fingerprint] = entry
	s.mu.Unlock()
	if errRemove := s.removeIfClearing(fingerprint, entry); errRemove != nil {
		s.startClearRetry(fingerprint, entry)
	}
}

func (s *Store) writeDirect(fingerprint string, rec recordState) error {
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	return currentHooks().Write(s.path(fingerprint), encodeStateRecord(rec), 0o600)
}

// RecordRejected remembers an explicit rejection. When the file cannot be
// written, the record stays in memory and is retried in the background.
func (s *Store) RecordRejected(family, refreshToken, code string, at time.Time) error {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	code = normalizeCode(code)
	if at.IsZero() {
		at = time.Now()
	}
	rec := recordState{state: StateRejected, code: code, at: at}
	return s.recordTransition(family, refreshToken, rec)
}

// RecordRotated marks the old refresh token as replaced by the new one.
func (s *Store) RecordRotated(family, refreshToken, nextFingerprint string, at time.Time) error {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	nextFingerprint = strings.ToLower(strings.TrimSpace(nextFingerprint))
	if !isFingerprint(nextFingerprint) {
		return errors.New("invalid next fingerprint")
	}
	if at.IsZero() {
		at = time.Now()
	}
	rec := recordState{state: StateRotated, next: nextFingerprint, at: at}
	return s.recordTransition(family, refreshToken, rec)
}

func (s *Store) recordTransition(family, refreshToken string, rec recordState) error {
	defer s.endActive(Fingerprint(family, refreshToken))
	_, current := s.currentState(family, refreshToken)
	if current == StatusRotated && rec.state == StateRejected {
		return nil
	}
	if current == StatusRejected && rec.state == StateRotated {
		return nil
	}
	fingerprint := Fingerprint(family, refreshToken)
	s.mu.Lock()
	if s.dir == "" {
		s.memory[fingerprint] = rec
		s.mu.Unlock()
		return nil
	}
	if entry := s.pending[fingerprint]; entry != nil {
		entry.record = rec
		s.mu.Unlock()
		return nil
	}
	if s.closed {
		s.mu.Unlock()
		return errors.New("refresh state store is closed")
	}
	var cancelClear context.CancelFunc
	if entry := s.clears[fingerprint]; entry != nil {
		cancelClear = entry.cancel
		delete(s.clears, fingerprint)
	}
	entry := &pendingRecord{record: rec}
	s.pending[fingerprint] = entry
	s.mu.Unlock()
	if cancelClear != nil {
		cancelClear()
	}
	return s.flushPendingEntry(fingerprint, entry)
}

func (s *Store) flushPendingEntry(fingerprint string, entry *pendingRecord) error {
	s.ioMu.Lock()
	s.mu.Lock()
	active := s.pending[fingerprint] == entry && !s.closed
	rec := entry.record
	s.mu.Unlock()
	if !active {
		s.ioMu.Unlock()
		return nil
	}
	errWrite := currentHooks().Write(s.path(fingerprint), encodeStateRecord(rec), 0o600)
	if errWrite == nil {
		s.mu.Lock()
		if s.pending[fingerprint] == entry {
			delete(s.pending, fingerprint)
		}
		s.mu.Unlock()
		s.ioMu.Unlock()
		return nil
	}
	s.ioMu.Unlock()
	s.startRetry(fingerprint, entry)
	return errWrite
}

func (s *Store) startRetry(fingerprint string, entry *pendingRecord) {
	s.mu.Lock()
	if s.closed || s.pending[fingerprint] != entry || entry.cancel != nil {
		s.mu.Unlock()
		return
	}
	entryCtx, cancel := context.WithCancel(s.ctx)
	entry.cancel = cancel
	s.retryGroup.Add(1)
	s.mu.Unlock()
	go s.retryLoop(entryCtx, fingerprint, entry)
}

func (s *Store) retryLoop(ctx context.Context, fingerprint string, entry *pendingRecord) {
	defer s.retryGroup.Done()
	delay := retryInitialDelay
	for {
		if !currentHooks().Wait(ctx, delay) {
			return
		}
		s.ioMu.Lock()
		s.mu.Lock()
		if s.pending[fingerprint] != entry || s.closed {
			s.mu.Unlock()
			s.ioMu.Unlock()
			return
		}
		rec := entry.record
		s.mu.Unlock()
		errWrite := currentHooks().Write(s.path(fingerprint), encodeStateRecord(rec), 0o600)
		if errWrite == nil {
			s.mu.Lock()
			if s.pending[fingerprint] == entry {
				delete(s.pending, fingerprint)
			}
			s.mu.Unlock()
			s.ioMu.Unlock()
			return
		}
		s.ioMu.Unlock()
		delay *= 2
		if delay > retryMaxDelay {
			delay = retryMaxDelay
		}
	}
}

// Pending reports whether a record write for this grant has not yet been
// written to disk.
func (s *Store) Pending(family, refreshToken string) bool {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return false
	}
	fingerprint := Fingerprint(family, refreshToken)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending[fingerprint] != nil
}

// Clear removes any record and cancels pending retries for it.
func (s *Store) Clear(family, refreshToken string) error {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	return s.clearFingerprint(Fingerprint(family, refreshToken))
}

// ClearRefreshing removes only an in-progress registration. Rotated and
// rejected records are terminal and are never downgraded or cleared here.
func (s *Store) ClearRefreshing(family, refreshToken string) error {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	_, current := s.currentState(family, refreshToken)
	if current != StatusRefreshing {
		return nil
	}
	return s.clearFingerprint(Fingerprint(family, refreshToken))
}

func (s *Store) clearFingerprint(fingerprint string) error {
	s.mu.Lock()
	delete(s.active, fingerprint)
	delete(s.memory, fingerprint)
	var cancel context.CancelFunc
	if entry := s.pending[fingerprint]; entry != nil {
		cancel = entry.cancel
		delete(s.pending, fingerprint)
	}
	dir := s.dir
	if dir == "" {
		s.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return nil
	}
	var oldCancel context.CancelFunc
	if old := s.clears[fingerprint]; old != nil {
		oldCancel = old.cancel
	}
	clearEntry := &pendingClear{}
	s.clears[fingerprint] = clearEntry
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if oldCancel != nil {
		oldCancel()
	}
	errRemove := s.removeIfClearing(fingerprint, clearEntry)
	if errRemove != nil {
		s.startClearRetry(fingerprint, clearEntry)
	}
	return errRemove
}

func (s *Store) removeIfClearing(fingerprint string, entry *pendingClear) error {
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	s.mu.Lock()
	active := s.clears[fingerprint] == entry
	dir := s.dir
	s.mu.Unlock()
	if !active {
		return nil
	}
	errRemove := currentHooks().Remove(filepath.Join(dir, StateDirName, fingerprint))
	if errors.Is(errRemove, os.ErrNotExist) {
		errRemove = nil
	}
	if errRemove == nil {
		s.mu.Lock()
		if s.clears[fingerprint] == entry {
			delete(s.clears, fingerprint)
		}
		s.mu.Unlock()
		_ = os.Remove(filepath.Join(dir, StateDirName))
	}
	return errRemove
}

func (s *Store) startClearRetry(fingerprint string, entry *pendingClear) {
	s.mu.Lock()
	if s.closed || s.clears[fingerprint] != entry || entry.cancel != nil {
		s.mu.Unlock()
		return
	}
	entryCtx, cancel := context.WithCancel(s.ctx)
	entry.cancel = cancel
	s.retryGroup.Add(1)
	s.mu.Unlock()
	go s.retryClearLoop(entryCtx, fingerprint, entry)
}

func (s *Store) retryClearLoop(ctx context.Context, fingerprint string, entry *pendingClear) {
	defer s.retryGroup.Done()
	delay := retryInitialDelay
	for {
		if !currentHooks().Wait(ctx, delay) {
			return
		}
		errRemove := s.removeIfClearing(fingerprint, entry)
		if errRemove == nil {
			return
		}
		delay *= 2
		if delay > retryMaxDelay {
			delay = retryMaxDelay
		}
	}
}

// ClearRelated removes the record for the current grant and all older rotated
// records whose "next" chain leads to it. Unrelated records are not touched.
func (s *Store) ClearRelated(family, refreshToken string) error {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	targets := map[string]bool{Fingerprint(family, refreshToken): true}
	if s.dir != "" {
		s.collectRotatedAncestors(targets)
	}
	var firstErr error
	for fp := range targets {
		if errClear := s.clearFingerprint(fp); errClear != nil && firstErr == nil {
			firstErr = errClear
		}
	}
	return firstErr
}

func (s *Store) collectRotatedAncestors(targets map[string]bool) {
	nextByFP := make(map[string]string)
	s.mu.Lock()
	for fp, entry := range s.pending {
		if entry.record.state == StateRotated {
			nextByFP[fp] = entry.record.next
		}
	}
	s.mu.Unlock()
	stateDir := filepath.Join(s.dir, StateDirName)
	entries, _ := os.ReadDir(stateDir)
	h := currentHooks()
	for _, entry := range entries {
		if entry.IsDir() || !isFingerprint(entry.Name()) {
			continue
		}
		raw, errRead := h.Read(filepath.Join(stateDir, entry.Name()))
		if errRead != nil {
			continue
		}
		rec, ok := parseStateRecord(raw)
		if !ok || rec.state != StateRotated {
			continue
		}
		nextByFP[entry.Name()] = rec.next
	}
	for changed := true; changed; {
		changed = false
		for fp, next := range nextByFP {
			if targets[fp] {
				continue
			}
			if targets[next] {
				targets[fp] = true
				changed = true
			}
		}
	}
}

// Flush makes one last synchronous attempt for every pending write and removal.
func (s *Store) Flush() {
	if s == nil {
		return
	}
	s.mu.Lock()
	writeFP := make([]string, 0, len(s.pending))
	for fp := range s.pending {
		writeFP = append(writeFP, fp)
	}
	clearFP := make([]string, 0, len(s.clears))
	for fp := range s.clears {
		clearFP = append(clearFP, fp)
	}
	s.mu.Unlock()
	for _, fp := range writeFP {
		s.mu.Lock()
		entry := s.pending[fp]
		s.mu.Unlock()
		if entry != nil {
			s.ioMu.Lock()
			s.mu.Lock()
			active := s.pending[fp] == entry && !s.closed
			rec := entry.record
			s.mu.Unlock()
			if active {
				if errWrite := currentHooks().Write(s.path(fp), encodeStateRecord(rec), 0o600); errWrite == nil {
					s.mu.Lock()
					if s.pending[fp] == entry {
						delete(s.pending, fp)
					}
					s.mu.Unlock()
				}
			}
			s.ioMu.Unlock()
		}
	}
	for _, fp := range clearFP {
		s.mu.Lock()
		entry := s.clears[fp]
		s.mu.Unlock()
		if entry != nil {
			_ = s.removeIfClearing(fp, entry)
		}
	}
}

// Close stops background retries for this store.
func (s *Store) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.retryGroup.Wait()
}

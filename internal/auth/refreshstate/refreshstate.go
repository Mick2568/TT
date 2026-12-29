// Package refreshstate persists explicit OAuth refresh-token rejections per
// credential folder so Claude, Antigravity and Google Ultra stop retrying a
// rejected grant until a new login replaces it.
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
	// StateRejected is the only persisted rejection state.
	StateRejected = "rejected"
	// StateDirName is the directory name holding rejection records.
	StateDirName = ".refresh-state"

	FamilyClaude = "claude"
	FamilyGemini = "gemini"

	defaultRejectionCode = "invalid_grant"
	retryInitialDelay    = time.Second
	retryMaxDelay        = 30 * time.Second
)

// Status is the outcome of reading a refresh rejection record.
type Status int

const (
	StatusAbsent Status = iota
	StatusRejected
	StatusUnreadable
)

// CheckResult describes the stored rejection state for one refresh grant.
type CheckResult struct {
	Status Status
	Code   string
}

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
// fingerprints. Other providers have no refresh rejection journal.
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

// Store is the process-wide state holder for one credential folder.
type Store struct {
	dir        string
	mu         sync.Mutex
	ioMu       sync.Mutex
	memory     map[string]string
	pending    map[string]*pendingRecord
	clears     map[string]*pendingClear
	closed     bool
	ctx        context.Context
	cancel     context.CancelFunc
	retryGroup sync.WaitGroup
}

type pendingRecord struct {
	code   string
	at     time.Time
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
		memory:  make(map[string]string),
		pending: make(map[string]*pendingRecord),
		clears:  make(map[string]*pendingClear),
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

// Check reports whether a rejection record exists for the refresh token.
func (s *Store) Check(family, refreshToken string) CheckResult {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return CheckResult{Status: StatusAbsent}
	}
	fingerprint := Fingerprint(family, refreshToken)
	s.mu.Lock()
	if code, ok := s.memory[fingerprint]; ok {
		s.mu.Unlock()
		return CheckResult{Status: StatusRejected, Code: normalizeCode(code)}
	}
	if entry := s.pending[fingerprint]; entry != nil {
		code := entry.code
		s.mu.Unlock()
		return CheckResult{Status: StatusRejected, Code: normalizeCode(code)}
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
	code, ok := parseRecord(data)
	if !ok {
		return CheckResult{Status: StatusRejected, Code: defaultRejectionCode}
	}
	return CheckResult{Status: StatusRejected, Code: code}
}

func parseRecord(data []byte) (string, bool) {
	if !ojson.ValidBytes(data) {
		return "", false
	}
	doc := ojson.ParseBytes(data)
	if !doc.IsObject() {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(doc.Get("state").String()), StateRejected) {
		return "", false
	}
	if strings.TrimSpace(doc.Get("at").String()) == "" {
		return "", false
	}
	code := strings.ToLower(strings.TrimSpace(doc.Get("code").String()))
	if !allowedCodes[code] {
		return "", false
	}
	return code, true
}

func encodeRecord(code string, at time.Time) []byte {
	doc := ojson.NewDoc(nil)
	_ = doc.Set("state", StateRejected)
	_ = doc.Set("code", normalizeCode(code))
	_ = doc.Set("at", at.UTC().Format(time.RFC3339))
	return doc.Bytes()
}

// RecordRejected remembers an explicit rejection. When the file cannot be
// written, the record stays in memory and is retried in the background.
func (s *Store) RecordRejected(family, refreshToken, code string, at time.Time) error {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	fingerprint := Fingerprint(family, refreshToken)
	code = normalizeCode(code)
	if at.IsZero() {
		at = time.Now()
	}
	s.mu.Lock()
	if s.dir == "" {
		s.memory[fingerprint] = code
		s.mu.Unlock()
		return nil
	}
	if entry := s.pending[fingerprint]; entry != nil {
		entry.code = code
		entry.at = at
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
	entry := &pendingRecord{code: code, at: at}
	s.pending[fingerprint] = entry
	s.mu.Unlock()
	if cancelClear != nil {
		cancelClear()
	}
	s.ioMu.Lock()
	s.mu.Lock()
	active := s.pending[fingerprint] == entry && !s.closed
	s.mu.Unlock()
	if !active {
		s.ioMu.Unlock()
		return nil
	}
	errWrite := currentHooks().Write(s.path(fingerprint), encodeRecord(code, at), 0o600)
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
		code, at := entry.code, entry.at
		s.mu.Unlock()
		errWrite := currentHooks().Write(s.path(fingerprint), encodeRecord(code, at), 0o600)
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

// Pending reports whether a rejected record for this grant has not yet been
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

// Clear removes a rejection record and cancels any pending retry for it.
func (s *Store) Clear(family, refreshToken string) error {
	if s == nil || strings.TrimSpace(family) == "" || strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	fingerprint := Fingerprint(family, refreshToken)
	s.mu.Lock()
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

package codex

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/MoeForge/moego/ojson"
)

const revokedRefreshReceipt = `{"rejected":"invalid_grant"}`

// revokeRefreshReceiptFile is replaceable in tests to inject revocation failures.
var revokeRefreshReceiptFile = writeRefreshReceiptFile

type refreshJournalEntry struct {
	key        string
	hasReceipt bool
	nextToken  string
	owner      string
}

// RevokeRefreshReceipts atomically replaces every file-journal receipt chained
// to the credentials in authFileData with a revocation marker and removes
// leftover receipt temp files. Receipts of an earlier sign-in are not linked to
// the current tokens, so those naming the same email and account ID are revoked
// too. SIWC receipts carry no identity and are only found through their chain,
// so receipts from before a SIWC rebind stay behind.
// Files that are not Codex logins are ignored.
func RevokeRefreshReceipts(dir string, authFileData []byte) error {
	if !IsLoginFile(authFileData) {
		return nil
	}
	seeds := codexRefreshSeeds(authFileData)
	refreshJournalFileMu.Lock()
	defer refreshJournalFileMu.Unlock()
	entries, errScan := scanRefreshJournalEntries(dir)
	if errScan != nil {
		return refreshRevokeError("scan", errScan)
	}
	if owner := refreshCredentialOwner(ojson.ParseBytes(authFileData)); owner != "" {
		for key, entry := range entries {
			if entry.owner == owner {
				seeds[ClientID] = append(seeds[ClientID], key)
			}
		}
	}
	clientIDs := make([]string, 0, len(seeds))
	for clientID := range seeds {
		clientIDs = append(clientIDs, clientID)
	}
	sort.Strings(clientIDs)
	revoked := make(map[string]bool)
	for _, clientID := range clientIDs {
		keys := collectRevokedRefreshKeys(entries, clientID, seeds[clientID])
		for _, key := range keys {
			if revoked[key] {
				continue
			}
			if errRevoke := revokeRefreshJournalEntry(dir, key); errRevoke != nil {
				return errRevoke
			}
			revoked[key] = true
		}
	}
	return nil
}

// refreshCredentialOwner requires both fields: members of one workspace share
// its account ID, and one email can belong to several workspaces.
func refreshCredentialOwner(credential ojson.Result) string {
	email := strings.ToLower(strings.TrimSpace(credential.Get("email").String()))
	accountID := strings.TrimSpace(credential.Get("account_id").String())
	if email == "" || accountID == "" {
		return ""
	}
	return email + "\x00" + accountID
}

// IsLoginFile reports whether data is a Codex login file.
func IsLoginFile(data []byte) bool {
	return ojson.ValidBytes(data) && strings.EqualFold(strings.TrimSpace(ojson.GetBytes(data, "type").String()), "codex")
}

func codexRefreshSeeds(data []byte) map[string][]string {
	doc := ojson.ParseBytes(data)
	groups := make(map[string][]string)
	addSeed := func(clientID, token string) {
		clientID = strings.TrimSpace(clientID)
		token = strings.TrimSpace(token)
		if clientID == "" || token == "" {
			return
		}
		key := refreshGrantKey(clientID, token)
		for _, existing := range groups[clientID] {
			if existing == key {
				return
			}
		}
		groups[clientID] = append(groups[clientID], key)
	}
	addSeed(ClientID, doc.Get("refresh_token").String())
	if siwc := doc.Get("siwc"); siwc.IsObject() {
		addSeed(siwc.Get("client_id").String(), siwc.Get("refresh_token").String())
	}
	return groups
}

func scanRefreshJournalEntries(dir string) (map[string]refreshJournalEntry, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	journalDir := filepath.Join(dir, ".codex-refresh")
	items, errRead := os.ReadDir(journalDir)
	if errors.Is(errRead, os.ErrNotExist) {
		return nil, nil
	}
	if errRead != nil {
		return nil, errRead
	}
	entries := make(map[string]refreshJournalEntry)
	for _, item := range items {
		key := item.Name()
		if !item.IsDir() || !isValidRefreshJournalKey(key) {
			continue
		}
		receipt, errReceipt := os.ReadFile(filepath.Join(journalDir, key, "receipt"))
		if errors.Is(errReceipt, os.ErrNotExist) {
			entries[key] = refreshJournalEntry{key: key}
			continue
		}
		if errReceipt != nil {
			return nil, errReceipt
		}
		entry := refreshJournalEntry{key: key, hasReceipt: true}
		// A damaged receipt is revoked when the chain reaches it, but it must
		// not block deleting unrelated accounts.
		if ojson.ValidBytes(receipt) {
			value := ojson.ParseBytes(receipt).Get("value")
			entry.nextToken = value.Get("refresh_token").String()
			entry.owner = refreshCredentialOwner(value)
		}
		entries[key] = entry
	}
	return entries, nil
}

func collectRevokedRefreshKeys(entries map[string]refreshJournalEntry, clientID string, seeds []string) []string {
	next := make(map[string]string)
	prev := make(map[string][]string)
	for key, entry := range entries {
		if !entry.hasReceipt || entry.nextToken == "" {
			continue
		}
		nextKey := refreshGrantKey(clientID, entry.nextToken)
		next[key] = nextKey
		prev[nextKey] = append(prev[nextKey], key)
	}
	distances := make(map[string]int)
	queue := make([]string, 0, len(entries))
	for _, seed := range seeds {
		if _, seen := distances[seed]; !seen {
			distances[seed] = 0
			queue = append(queue, seed)
		}
	}
	for head := 0; head < len(queue); head++ {
		key := queue[head]
		distance := distances[key]
		for _, previous := range prev[key] {
			if _, seen := distances[previous]; seen {
				continue
			}
			distances[previous] = distance + 1
			queue = append(queue, previous)
		}
		if nextKey, ok := next[key]; ok {
			if _, exists := entries[nextKey]; !exists {
				continue
			}
			if _, seen := distances[nextKey]; seen {
				continue
			}
			distances[nextKey] = distance + 1
			queue = append(queue, nextKey)
		}
	}
	keys := make([]string, 0, len(distances))
	for key := range distances {
		if _, exists := entries[key]; exists {
			keys = append(keys, key)
		}
	}
	// Revoke farthest keys first so a partial failure stays reachable from the
	// login token on retry: closer receipts keep their links until the end.
	sort.Slice(keys, func(i, j int) bool {
		if distances[keys[i]] != distances[keys[j]] {
			return distances[keys[i]] > distances[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

func revokeRefreshJournalEntry(dir, key string) error {
	keyDir := filepath.Join(dir, ".codex-refresh", key)
	info, errStat := os.Stat(keyDir)
	if errors.Is(errStat, os.ErrNotExist) {
		return nil
	}
	if errStat != nil {
		return refreshRevokeError("stat receipt directory", errStat)
	}
	if !info.IsDir() {
		return nil
	}
	// Remove temp files first so a failure keeps the original receipt link
	// intact and the next cleanup attempt can still reach this key.
	if errTemp := removeRefreshReceiptTemps(keyDir); errTemp != nil {
		return refreshRevokeError("remove receipt temp files", errTemp)
	}
	if errWrite := revokeRefreshReceiptFile(keyDir, []byte(revokedRefreshReceipt)); errWrite != nil {
		return refreshRevokeError("write revocation marker", errWrite)
	}
	return nil
}

func removeRefreshReceiptTemps(keyDir string) error {
	items, errRead := os.ReadDir(keyDir)
	if errors.Is(errRead, os.ErrNotExist) {
		return nil
	}
	if errRead != nil {
		return errRead
	}
	removed := false
	for _, item := range items {
		if item.IsDir() || !strings.HasPrefix(item.Name(), ".receipt-") {
			continue
		}
		if errRemove := os.Remove(filepath.Join(keyDir, item.Name())); errRemove != nil && !errors.Is(errRemove, os.ErrNotExist) {
			return errRemove
		}
		removed = true
	}
	if !removed {
		return nil
	}
	return syncRefreshDirectory(keyDir)
}

func refreshRevokeError(op string, err error) error {
	return fmt.Errorf("codex refresh credential copies were not fully revoked (%s: %v)", op, refreshJournalCause(err))
}

func refreshJournalCause(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		return pathErr.Err
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) && linkErr.Err != nil {
		return linkErr.Err
	}
	return err
}

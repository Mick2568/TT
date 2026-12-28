package codex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
)

func writeTestReceipt(t *testing.T, dir, clientID, token, nextToken string) string {
	t.Helper()
	key := refreshGrantKey(clientID, token)
	keyDir := filepath.Join(dir, ".codex-refresh", key)
	if errMkdir := os.MkdirAll(keyDir, 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	payload := fmt.Sprintf(`{"value":{"access_token":"access-%s","refresh_token":%q,"expired":"2099-01-01T00:00:00Z"}}`, token, nextToken)
	if errWrite := os.WriteFile(filepath.Join(keyDir, "receipt"), []byte(payload), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return key
}

func readTestReceipt(t *testing.T, dir, key string) string {
	t.Helper()
	data, errRead := os.ReadFile(filepath.Join(dir, ".codex-refresh", key, "receipt"))
	if errRead != nil {
		t.Fatalf("read receipt %s: %v", key, errRead)
	}
	return string(data)
}

func snapshotTestDir(t *testing.T, root string) map[string][]byte {
	t.Helper()
	snapshot := make(map[string][]byte)
	errWalk := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		data, errRead := os.ReadFile(path)
		if errRead != nil {
			return errRead
		}
		rel, errRel := filepath.Rel(root, path)
		if errRel != nil {
			return errRel
		}
		snapshot[rel] = data
		return nil
	})
	if errWalk != nil {
		t.Fatal(errWalk)
	}
	return snapshot
}

func testDirContents(t *testing.T, root string) []byte {
	t.Helper()
	var combined bytes.Buffer
	for path, data := range snapshotTestDir(t, root) {
		combined.WriteString(path)
		combined.WriteByte(0)
		combined.Write(data)
		combined.WriteByte(0)
	}
	return combined.Bytes()
}

func TestRevokeRefreshReceiptsDoesNotCreateReceiptForUnusedLatestToken(t *testing.T) {
	dir := t.TempDir()
	data := []byte(`{"type":"codex","refresh_token":"latest-unused"}`)
	if errRevoke := RevokeRefreshReceipts(dir, data); errRevoke != nil {
		t.Fatalf("revoke unused token: %v", errRevoke)
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".codex-refresh")); !os.IsNotExist(errStat) {
		t.Fatalf("unused token must not create journal directory, stat err = %v", errStat)
	}
}

func TestRevokeRefreshReceiptsIgnoresNonCodexMalformedAndTokenlessFiles(t *testing.T) {
	dir := t.TempDir()
	key := writeTestReceipt(t, dir, ClientID, "v1", "v2")
	before := readTestReceipt(t, dir, key)
	cases := []struct {
		name string
		data []byte
	}{
		{name: "invalid-json", data: []byte(`{not-json`)},
		{name: "not-object", data: []byte(`["codex"]`)},
		{name: "non-codex", data: []byte(`{"type":"claude","refresh_token":"v1"}`)},
		{name: "missing-type", data: []byte(`{"refresh_token":"v1"}`)},
		{name: "missing-token", data: []byte(`{"type":"codex","email":"a@example.com"}`)},
		{name: "empty-token", data: []byte(`{"type":"codex","refresh_token":"  "}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if errRevoke := RevokeRefreshReceipts(dir, tc.data); errRevoke != nil {
				t.Fatalf("unexpected revoke error: %v", errRevoke)
			}
			if got := readTestReceipt(t, dir, key); got != before {
				t.Fatalf("receipt changed for %s: got %q, want %q", tc.name, got, before)
			}
		})
	}
}

func TestRevokeRefreshReceiptsRevokesThreeGenerationChainAndPreservesOtherAccount(t *testing.T) {
	dir := t.TempDir()
	k1 := writeTestReceipt(t, dir, ClientID, "v1", "v2")
	k2 := writeTestReceipt(t, dir, ClientID, "v2", "v3")
	k3 := writeTestReceipt(t, dir, ClientID, "v3", "v4")

	otherKey := writeTestReceipt(t, dir, ClientID, "other-v1", "other-v2")
	otherDir := filepath.Join(dir, ".codex-refresh", otherKey)
	otherTemp := filepath.Join(otherDir, ".receipt-other-stale")
	if errWrite := os.WriteFile(otherTemp, []byte("other-account-temp-credential"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	otherSnapshot := snapshotTestDir(t, otherDir)

	data := []byte(`{"type":"codex","refresh_token":"v4"}`)
	if errRevoke := RevokeRefreshReceipts(dir, data); errRevoke != nil {
		t.Fatalf("revoke chain: %v", errRevoke)
	}
	for _, key := range []string{k1, k2, k3} {
		if got := readTestReceipt(t, dir, key); got != revokedRefreshReceipt {
			t.Fatalf("receipt %s = %q, want %q", key, got, revokedRefreshReceipt)
		}
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".codex-refresh", refreshGrantKey(ClientID, "v4"))); !os.IsNotExist(errStat) {
		t.Fatalf("latest unused token must not get a receipt directory, stat err = %v", errStat)
	}
	afterOther := snapshotTestDir(t, otherDir)
	if len(afterOther) != len(otherSnapshot) {
		t.Fatalf("other account file count changed: got %d, want %d", len(afterOther), len(otherSnapshot))
	}
	for rel, before := range otherSnapshot {
		after, ok := afterOther[rel]
		if !ok || !bytes.Equal(after, before) {
			t.Fatalf("other account file %s changed: before=%q after=%q exists=%v", rel, before, after, ok)
		}
	}
	chainContent := string(testDirContents(t, filepath.Join(dir, ".codex-refresh", k1)))
	for _, token := range []string{"v2", "v3", "v4"} {
		if strings.Contains(chainContent, `"`+token+`"`) {
			t.Fatalf("revoked chain still contains credential token %q: %s", token, chainContent)
		}
	}
}

func TestRevokeRefreshReceiptsFollowsChainForwardFromStaleLoginFile(t *testing.T) {
	dir := t.TempDir()
	k1 := writeTestReceipt(t, dir, ClientID, "v1", "v2")
	k2 := writeTestReceipt(t, dir, ClientID, "v2", "v3")
	k3 := writeTestReceipt(t, dir, ClientID, "v3", "v4")

	data := []byte(`{"type":"codex","refresh_token":"v1"}`)
	if errRevoke := RevokeRefreshReceipts(dir, data); errRevoke != nil {
		t.Fatalf("revoke stale login chain: %v", errRevoke)
	}
	for _, key := range []string{k1, k2, k3} {
		if got := readTestReceipt(t, dir, key); got != revokedRefreshReceipt {
			t.Fatalf("receipt %s = %q, want %q", key, got, revokedRefreshReceipt)
		}
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".codex-refresh", refreshGrantKey(ClientID, "v4"))); !os.IsNotExist(errStat) {
		t.Fatalf("unused next token must not get a receipt directory, stat err = %v", errStat)
	}
}

func TestRevokeRefreshReceiptsRevokesSIWCReceiptChain(t *testing.T) {
	dir := t.TempDir()
	siwcClientID := "oaiapp_issued_client"
	outerKey := writeTestReceipt(t, dir, ClientID, "outer-v1", "outer-v2")
	siwc1 := writeTestReceipt(t, dir, siwcClientID, "siwc-v1", "siwc-v2")
	siwc2 := writeTestReceipt(t, dir, siwcClientID, "siwc-v2", "siwc-v3")
	otherKey := writeTestReceipt(t, dir, "oaiapp_other_client", "siwc-other-v1", "siwc-other-v2")
	otherDir := filepath.Join(dir, ".codex-refresh", otherKey)
	otherBefore := snapshotTestDir(t, otherDir)

	data := []byte(fmt.Sprintf(`{"type":"codex","refresh_token":"outer-v2","siwc":{"refresh_token":"siwc-v3","client_id":%q,"access_token":"siwc-access"}}`, siwcClientID))
	if errRevoke := RevokeRefreshReceipts(dir, data); errRevoke != nil {
		t.Fatalf("revoke SIWC chain: %v", errRevoke)
	}
	for _, key := range []string{outerKey, siwc1, siwc2} {
		if got := readTestReceipt(t, dir, key); got != revokedRefreshReceipt {
			t.Fatalf("receipt %s = %q, want %q", key, got, revokedRefreshReceipt)
		}
	}
	if _, errStat := os.Stat(filepath.Join(dir, ".codex-refresh", refreshGrantKey(siwcClientID, "siwc-v3"))); !os.IsNotExist(errStat) {
		t.Fatalf("latest SIWC token must not get a receipt directory, stat err = %v", errStat)
	}
	otherAfter := snapshotTestDir(t, otherDir)
	if len(otherAfter) != len(otherBefore) {
		t.Fatalf("other SIWC account file count changed: got %d, want %d", len(otherAfter), len(otherBefore))
	}
	for rel, before := range otherBefore {
		after, ok := otherAfter[rel]
		if !ok || !bytes.Equal(after, before) {
			t.Fatalf("other SIWC account file %s changed", rel)
		}
	}
}

func TestRevokeRefreshReceiptsRevokesInProgressClaimAndBlocksCompletion(t *testing.T) {
	dir := t.TempDir()
	journal := &FileRefreshJournal{Dir: dir}
	key := refreshGrantKey(ClientID, "in-progress")
	claimed, errClaim := journal.RefreshClaim(context.Background(), key)
	if !claimed || errClaim != nil {
		t.Fatalf("claim in-progress grant: claimed=%v, err=%v", claimed, errClaim)
	}
	data := []byte(`{"type":"codex","refresh_token":"in-progress"}`)
	if errRevoke := RevokeRefreshReceipts(dir, data); errRevoke != nil {
		t.Fatalf("revoke pending claim: %v", errRevoke)
	}
	if got := readTestReceipt(t, dir, key); got != revokedRefreshReceipt {
		t.Fatalf("pending claim receipt = %q, want %q", got, revokedRefreshReceipt)
	}
	lateReceipt := []byte(`{"value":{"access_token":"late-access","refresh_token":"late-next","expired":"2099-01-01T00:00:00Z"}}`)
	if errComplete := journal.RefreshComplete(context.Background(), key, lateReceipt); errComplete == nil {
		t.Fatal("RefreshComplete must refuse to overwrite a revoked key")
	}
	if got := readTestReceipt(t, dir, key); got != revokedRefreshReceipt {
		t.Fatalf("revoked receipt overwritten: got %q, want %q", got, revokedRefreshReceipt)
	}
	if strings.Contains(string(testDirContents(t, dir)), "late-access") {
		t.Fatal("late receipt credential was written to disk")
	}
	runs := 0
	_, errRefresh := journalRefresh(context.Background(), journal, ClientID, "in-progress", func() (string, error) {
		runs++
		return "should-not-run", nil
	}, func(value ojson.Result) (string, error) { return value.String(), nil })
	if errRefresh == nil || !strings.Contains(errRefresh.Error(), "invalid_grant") {
		t.Fatalf("refresh after revoke = %v, want rejected invalid_grant", errRefresh)
	}
	if runs != 0 {
		t.Fatalf("provider run executed after revoke: runs=%d", runs)
	}
}

func TestRevokeRefreshReceiptsRemovesReceiptTempFiles(t *testing.T) {
	dir := t.TempDir()
	key := writeTestReceipt(t, dir, ClientID, "v1", "v2")
	keyDir := filepath.Join(dir, ".codex-refresh", key)
	for _, name := range []string{".receipt-123", ".receipt-abc"} {
		if errWrite := os.WriteFile(filepath.Join(keyDir, name), []byte("stale-credential-"+name), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
	}
	otherKey := writeTestReceipt(t, dir, ClientID, "other-v1", "other-v2")
	otherTemp := filepath.Join(dir, ".codex-refresh", otherKey, ".receipt-keep")
	if errWrite := os.WriteFile(otherTemp, []byte("other-temp-credential"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	otherBefore, errRead := os.ReadFile(otherTemp)
	if errRead != nil {
		t.Fatal(errRead)
	}
	data := []byte(`{"type":"codex","refresh_token":"v2"}`)
	if errRevoke := RevokeRefreshReceipts(dir, data); errRevoke != nil {
		t.Fatalf("revoke with temp files: %v", errRevoke)
	}
	entries, errReadDir := os.ReadDir(keyDir)
	if errReadDir != nil {
		t.Fatal(errReadDir)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".receipt-") {
			t.Fatalf("temporary receipt file survived revocation: %s", entry.Name())
		}
	}
	if got := readTestReceipt(t, dir, key); got != revokedRefreshReceipt {
		t.Fatalf("receipt = %q, want %q", got, revokedRefreshReceipt)
	}
	if got, errRead := os.ReadFile(otherTemp); errRead != nil || !bytes.Equal(got, otherBefore) {
		t.Fatalf("unrelated temp file changed: got=%q err=%v", got, errRead)
	}
}

func TestRevokeRefreshReceiptsFailureMidwayReturnsSafeErrorAndRetrySucceeds(t *testing.T) {
	dir := t.TempDir()
	k1 := writeTestReceipt(t, dir, ClientID, "v1", "v2")
	k2 := writeTestReceipt(t, dir, ClientID, "v2", "v3")
	k3 := writeTestReceipt(t, dir, ClientID, "v3", "v4")

	originalWrite := revokeRefreshReceiptFile
	t.Cleanup(func() { revokeRefreshReceiptFile = originalWrite })
	failed := false
	revokeRefreshReceiptFile = func(keyDir string, receipt []byte) error {
		if filepath.Base(keyDir) == k2 && !failed {
			failed = true
			return errors.New("injected revocation failure")
		}
		return originalWrite(keyDir, receipt)
	}
	data := []byte(`{"type":"codex","refresh_token":"v4"}`)
	errFirst := RevokeRefreshReceipts(dir, data)
	if errFirst == nil {
		t.Fatal("expected revocation failure")
	}
	message := errFirst.Error()
	if !strings.Contains(message, "credential copies were not fully revoked") {
		t.Fatalf("error message must state credential copies were not cleaned: %q", message)
	}
	for _, secret := range []string{"v1", "v2", "v3", "v4", k1, k2, k3} {
		if strings.Contains(message, secret) {
			t.Fatalf("error message leaked token or full key %q: %q", secret, message)
		}
	}
	if got := readTestReceipt(t, dir, k1); got != revokedRefreshReceipt {
		t.Fatalf("first key should be revoked before injected failure, got %q", got)
	}
	if got := readTestReceipt(t, dir, k2); !strings.Contains(got, `"v3"`) {
		t.Fatalf("failed key should keep its prior receipt for retry, got %q", got)
	}
	if errRetry := RevokeRefreshReceipts(dir, data); errRetry != nil {
		t.Fatalf("retry after partial failure: %v", errRetry)
	}
	for _, key := range []string{k1, k2, k3} {
		if got := readTestReceipt(t, dir, key); got != revokedRefreshReceipt {
			t.Fatalf("receipt %s after retry = %q, want %q", key, got, revokedRefreshReceipt)
		}
	}
	if strings.Contains(string(testDirContents(t, filepath.Join(dir, ".codex-refresh"))), `"v3"`) {
		t.Fatal("credential token survived retry")
	}
}

func writeOwnedTestReceipt(t *testing.T, dir, token, nextToken, email, accountID string) string {
	t.Helper()
	key := writeTestReceipt(t, dir, ClientID, token, nextToken)
	payload := fmt.Sprintf(`{"value":{"access_token":"access-%s","refresh_token":%q,"email":%q,"account_id":%q}}`, token, nextToken, email, accountID)
	if errWrite := os.WriteFile(filepath.Join(dir, ".codex-refresh", key, "receipt"), []byte(payload), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return key
}

func TestRevokeRefreshReceiptsRevokesEarlierSignInOfSameAccountOnly(t *testing.T) {
	dir := t.TempDir()
	earlier := writeOwnedTestReceipt(t, dir, "before-login-v1", "before-login-v2", "a@example.com", "workspace-1")
	kept := map[string]string{}
	for _, key := range []string{
		writeOwnedTestReceipt(t, dir, "colleague-v1", "colleague-v2", "b@example.com", "workspace-1"),
		writeOwnedTestReceipt(t, dir, "other-workspace-v1", "other-workspace-v2", "a@example.com", "workspace-2"),
		writeTestReceipt(t, dir, ClientID, "anonymous-v1", "anonymous-v2"),
	} {
		kept[key] = readTestReceipt(t, dir, key)
	}
	data := []byte(`{"type":"codex","refresh_token":"after-login-v1","email":"A@example.com","account_id":"workspace-1"}`)
	if errRevoke := RevokeRefreshReceipts(dir, data); errRevoke != nil {
		t.Fatal(errRevoke)
	}
	if got := readTestReceipt(t, dir, earlier); got != revokedRefreshReceipt {
		t.Fatalf("earlier sign-in receipt = %q, want revoked", got)
	}
	for key, want := range kept {
		if got := readTestReceipt(t, dir, key); got != want {
			t.Fatalf("another account's receipt changed: got %q, want %q", got, want)
		}
	}
}

func TestRevokeRefreshReceiptsDamagedReceiptBlocksNoOtherAccount(t *testing.T) {
	dir := t.TempDir()
	own := writeTestReceipt(t, dir, ClientID, "v1", "v2")
	linked := writeTestReceipt(t, dir, ClientID, "v2", "v3")
	unrelated := writeTestReceipt(t, dir, ClientID, "other-v1", "other-v2")
	for _, key := range []string{linked, unrelated} {
		if errWrite := os.WriteFile(filepath.Join(dir, ".codex-refresh", key, "receipt"), []byte(`{"value":{"refresh`), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
	}
	if errRevoke := RevokeRefreshReceipts(dir, []byte(`{"type":"codex","refresh_token":"v1"}`)); errRevoke != nil {
		t.Fatal(errRevoke)
	}
	for _, key := range []string{own, linked} {
		if got := readTestReceipt(t, dir, key); got != revokedRefreshReceipt {
			t.Fatalf("receipt = %q, want revoked", got)
		}
	}
	if got := readTestReceipt(t, dir, unrelated); got != `{"value":{"refresh` {
		t.Fatalf("unrelated damaged receipt changed: %q", got)
	}
}

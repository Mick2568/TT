package cmd

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func writeVertexKeyFile(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	raw, err := json.Marshal(map[string]any{
		"type": "service_account", "project_id": "proj-1",
		"client_email": "new-svc@example.test", "private_key": string(pemBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDoVertexImportBlockedAtLimit(t *testing.T) {
	dir := t.TempDir()
	store := sdkAuth.NewFileTokenStore()
	store.SetBaseDir(dir)
	previous := sdkAuth.GetTokenStore()
	sdkAuth.RegisterTokenStore(store)
	t.Cleanup(func() { sdkAuth.RegisterTokenStore(previous) })

	existing := &coreauth.Auth{
		ID: "vertex-existing.json", FileName: "vertex-existing.json", Provider: "vertex", Status: coreauth.StatusActive,
		Metadata: map[string]any{"type": "vertex", "email": "existing@example.test", "project_id": "old-proj"},
	}
	if _, err := store.Save(context.Background(), existing); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AuthDir: dir, GeminiAccountLimit: 1}
	DoVertexImport(cfg, writeVertexKeyFile(t), "")
	if _, err := os.Stat(filepath.Join(dir, "vertex-proj-1.json")); !os.IsNotExist(err) {
		t.Fatalf("blocked vertex import wrote new file (err=%v)", err)
	}
}

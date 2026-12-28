package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func panelHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// getPanel returns the panel response and the number of update requests it caused.
func getPanel(t *testing.T, pin string, panel *string) (*httptest.ResponseRecorder, int32) {
	t.Helper()
	staticDir := t.TempDir()
	t.Setenv("MANAGEMENT_STATIC_PATH", staticDir)
	if panel != nil {
		if err := os.WriteFile(filepath.Join(staticDir, "management.html"), []byte(*panel), 0o600); err != nil {
			t.Fatalf("write panel: %v", err)
		}
	}

	var outbound atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outbound.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	server := newTestServer(t)
	cfg := *server.cfg
	cfg.ProxyURL = proxy.URL
	cfg.RemoteManagement.PanelSHA256 = pin
	server.UpdateClients(&cfg)

	rr := httptest.NewRecorder()
	server.engine.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/management.html", nil))
	if _, err := os.Stat(filepath.Join(staticDir, "management.html")); panel == nil && err == nil {
		t.Fatal("pinned panel must not be downloaded")
	}
	return rr, outbound.Load()
}

func TestPinnedPanelServesOnlyApprovedContent(t *testing.T) {
	approved := "<html>approved panel</html>"
	replaced := "<html>replaced panel</html>"
	tests := []struct {
		name   string
		pin    string
		panel  *string
		status int
	}{
		{"approved", panelHash(approved), &approved, http.StatusOK},
		{"approved with prefix and upper case", "sha256:" + strings.ToUpper(panelHash(approved)), &approved, http.StatusOK},
		{"replaced", panelHash(approved), &replaced, http.StatusNotFound},
		{"missing", panelHash(approved), nil, http.StatusNotFound},
		{"malformed pin", "not-a-hash", &approved, http.StatusNotFound},
		{"blank pin", "  ", &approved, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr, outbound := getPanel(t, tt.pin, tt.panel)
			if rr.Code != tt.status {
				t.Fatalf("status = %d, want %d", rr.Code, tt.status)
			}
			if tt.status == http.StatusOK && rr.Body.String() != approved {
				t.Fatalf("body = %q, want the approved panel", rr.Body.String())
			}
			if tt.status == http.StatusOK && rr.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("pinned panel must not be cached by the browser")
			}
			if tt.status != http.StatusOK && strings.Contains(rr.Body.String(), "panel</html>") {
				t.Fatal("unapproved panel content was served")
			}
			if outbound != 0 {
				t.Fatalf("outbound update requests = %d, want 0", outbound)
			}
		})
	}
}

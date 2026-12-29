package cliproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// offlineProxyURL returns a loopback proxy that refuses every request, so the
// catalog and client version lookups a service starts never leave the machine.
func offlineProxyURL(t *testing.T) string {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL
}

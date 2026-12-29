package cliproxy

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// offlineProxyURL returns a loopback proxy that refuses every request, so the
// catalog and client version lookups a service starts never leave the machine.
func offlineProxyURL(t *testing.T) string {
	t.Helper()
	var refused atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refused.Add(1)
		t.Logf("refused %s %s", r.Method, r.Host)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(func() {
		proxy.Close()
		if refused.Load() == 0 {
			t.Error("startup lookups did not go through the offline proxy")
		}
	})
	return proxy.URL
}

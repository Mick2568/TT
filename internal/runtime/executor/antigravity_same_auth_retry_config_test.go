package executor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const retryInfo429 = `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"slow down","details":[` +
	`{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"},` +
	`{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"0.1s"}]}}`

// runAntigravityOnce sends one client request in the given mode and returns its error.
func runAntigravityOnce(t *testing.T, cfg *config.Config, mode, url string) error {
	t.Helper()
	installFakeTPUSleeper(t, nil)
	exec := NewAntigravityExecutor(cfg)
	auth := newIssue7882Auth("same-auth-retry-"+strings.ReplaceAll(t.Name(), "/", "-"), url)
	t.Cleanup(func() { closeAntigravityAuthIdleTransports(auth) })
	req := cliproxyexecutor.Request{
		Model:   "gemini-4-argon",
		Payload: []byte(`{"request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`),
	}
	opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatAntigravity, ResponseFormat: sdktranslator.FormatAntigravity}
	switch mode {
	case "unary":
		_, err := exec.Execute(context.Background(), auth, req, opts)
		return err
	case "claude unary":
		req.Model = "claude-sonnet-4-6"
		_, err := exec.Execute(context.Background(), auth, req, opts)
		return err
	}
	opts.Stream = true
	result, err := exec.ExecuteStream(context.Background(), auth, req, opts)
	if err != nil {
		return err
	}
	for chunk := range result.Chunks {
		if chunk.Err != nil {
			err = chunk.Err
		}
	}
	return err
}

func TestAntigravityDisableSameAuthRetrySendsUpstreamOnce(t *testing.T) {
	failures := map[string]http.HandlerFunc{
		"429 with a short retry delay": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(retryInfo429))
		},
		"503 overloaded": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":503,"status":"UNAVAILABLE","message":"PREFILL_QUEUE_OVERLOADED"}}`))
		},
		"502 plain text": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("502 Bad Gateway"))
		},
		"200 carrying a 429": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", retryInfo429)
		},
	}
	for _, tc := range []struct {
		name string
		yaml string
		want int32
	}{
		{name: "default", yaml: "{}", want: 4},
		{name: "disabled", yaml: "{disable-same-auth-retry: true}", want: 1},
	} {
		raw := []byte("config-version: 8\noauth:\n  providers:\n    antigravity: " + tc.yaml + "\n")
		if errValidate := config.ValidateV8Config(raw); errValidate != nil {
			t.Fatal(errValidate)
		}
		cfg, errParse := config.ParseConfigBytes(raw)
		if errParse != nil {
			t.Fatal(errParse)
		}
		for failure, handler := range failures {
			for _, mode := range []string{"unary", "claude unary", "stream"} {
				if failure == "200 carrying a 429" && mode == "unary" {
					continue // The non-streaming endpoint does not return SSE.
				}
				t.Run(tc.name+"/"+failure+"/"+mode, func(t *testing.T) {
					var calls atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						handler(w, r)
					}))
					defer server.Close()
					if err := runAntigravityOnce(t, cfg, mode, server.URL); err == nil {
						t.Fatal("expected the upstream failure to reach the client")
					}
					if got := calls.Load(); got != tc.want {
						t.Fatalf("upstream received %d requests, want %d", got, tc.want)
					}
				})
			}
		}
	}
}

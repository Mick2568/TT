package executor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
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

// The whole request path sends once only when the two other settings that can
// send again are off as well.
func TestAntigravityOneClientRequestReachesUpstreamOnceThroughManager(t *testing.T) {
	const longDelay429 = `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"slow down","details":[` +
		`{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"},` +
		`{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"2s"}]}}`
	const quota429 = `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota","details":[` +
		`{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"}]}}`
	for _, stream := range []bool{false, true} {
		for name, body := range map[string]string{"short delay": retryInfo429, "long delay": longDelay429, "quota": quota429} {
			t.Run(fmt.Sprintf("%s/stream=%t", name, stream), func(t *testing.T) {
				if got := antigravityCallsThroughManager(t, body, stream, false); got != 1 {
					t.Fatalf("upstream received %d requests, want 1", got)
				}
			})
		}
	}
	t.Run("credits still send again", func(t *testing.T) {
		if got := antigravityCallsThroughManager(t, quota429, false, true); got != 2 {
			t.Fatalf("upstream received %d requests, want 2", got)
		}
	})
}

func antigravityCallsThroughManager(t *testing.T, body string, stream, credits bool) int32 {
	t.Helper()
	installFakeTPUSleeper(t, nil)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	cfg := &config.Config{}
	cfg.Antigravity.DisableSameAuthRetry = true
	cfg.QuotaExceeded.AntigravityCredits = credits
	manager := cliproxyauth.NewManager(nil, &cliproxyauth.RoundRobinSelector{}, nil)
	manager.SetConfig(cfg)
	manager.SetRetryConfig(0, 5*time.Second, 1)
	manager.RegisterExecutor(NewAntigravityExecutor(cfg))
	id := "send-once-" + strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	const model = "gemini-4-carbon-high"
	auth := newRegisteredAntigravityAuth(server.URL, id, "project-"+id, "refresh-"+id)
	registerAntigravityTestModels(t, id, model)
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatal(errRegister)
	}
	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{"request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`)}
	opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatAntigravity, ResponseFormat: sdktranslator.FormatAntigravity, Stream: stream}
	var err error
	if stream {
		var result *cliproxyexecutor.StreamResult
		if result, err = manager.ExecuteStream(context.Background(), []string{"antigravity"}, req, opts); err == nil {
			for chunk := range result.Chunks {
				if chunk.Err != nil {
					err = chunk.Err
				}
			}
		}
	} else {
		_, err = manager.Execute(context.Background(), []string{"antigravity"}, req, opts)
	}
	if err == nil {
		t.Fatal("expected the upstream failure to reach the client")
	}
	return calls.Load()
}

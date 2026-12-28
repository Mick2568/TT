package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const antigravityUsageTestQuota = `{"groups":[
{"displayName":"Gemini Models","description":"Gemini Flash, Gemini Pro","buckets":[
 {"bucketId":"gemini-weekly","remainingFraction":0.4,"resetTime":"2099-01-02T00:00:00Z"},
 {"bucketId":"gemini-5h","remainingFraction":0.07655,"resetTime":"2099-01-01T00:00:00Z"},
 {"bucketId":"gemini-off","remainingFraction":0,"disabled":true}]},
{"displayName":"Claude and GPT models","buckets":[
 {"bucketId":"3p-weekly","remainingFraction":0.75,"resetTime":"2099-01-03T00:00:00Z"}]}]}`

const antigravityUsageTestAnswer = `{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2},"responseId":"r"},"traceId":"t"}`

func antigravityUsageTestConfig() *config.Config {
	cfg := &config.Config{}
	cfg.PassthroughHeaders = true
	return cfg
}

type antigravityUsageUpstream struct {
	*httptest.Server
	quotaCalls atomic.Int32
	quota      func(w http.ResponseWriter, r *http.Request)
}

func newAntigravityUsageUpstream(t *testing.T, quota string) *antigravityUsageUpstream {
	t.Helper()
	u := &antigravityUsageUpstream{}
	u.quota = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, quota) }
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ":retrieveUserQuotaSummary"):
			u.quotaCalls.Add(1)
			u.quota(w, r)
		case strings.HasSuffix(r.URL.Path, ":streamGenerateContent"):
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Antigravity-Used-Percent", "upstream-junk")
			_, _ = io.WriteString(w, "data: "+antigravityUsageTestAnswer+"\n\n")
		default:
			_, _ = io.WriteString(w, antigravityUsageTestAnswer)
		}
	}))
	t.Cleanup(u.Close)
	return u
}

func antigravityUsageTestAuth(id, baseURL string) *cliproxyauth.Auth {
	return &cliproxyauth.Auth{
		ID:         id + "-" + time.Now().Format(time.RFC3339Nano),
		Provider:   antigravityAuthType,
		Attributes: map[string]string{"base_url": baseURL},
		Metadata: map[string]any{
			"access_token": "token-" + id,
			"project_id":   "project-" + id,
			"expired":      time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		},
	}
}

func antigravityUsageRun(t *testing.T, auth *cliproxyauth.Auth, model string, stream bool) http.Header {
	t.Helper()
	exec := NewAntigravityExecutor(antigravityUsageTestConfig())
	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`)}
	opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("gemini"), Stream: stream}
	if !stream {
		resp, err := exec.Execute(context.Background(), auth, req, opts)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		return resp.Headers
	}
	result, err := exec.ExecuteStream(context.Background(), auth, req, opts)
	if err != nil {
		t.Fatalf("ExecuteStream: %v", err)
	}
	for chunk := range result.Chunks {
		if chunk.Err != nil {
			t.Fatalf("stream chunk: %v", chunk.Err)
		}
	}
	return result.Headers
}

// waitAntigravityUsage blocks until no quota fetch is in flight for auth.
func waitAntigravityUsage(t *testing.T, auth *cliproxyauth.Auth) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		key, ok := antigravityUsageCacheKey(auth)
		if !ok {
			t.Fatal("no usage cache key")
		}
		antigravityUsageMu.Lock()
		entry, found := antigravityUsageCache.Get(key)
		antigravityUsageMu.Unlock()
		if found && !entry.inflight {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("quota fetch did not finish")
}

func setAntigravityUsageClock(t *testing.T) *time.Time {
	t.Helper()
	now := time.Now()
	original := antigravityNow
	antigravityNow = func() time.Time { return now }
	t.Cleanup(func() { antigravityNow = original })
	return &now
}

func checkAntigravityUsageHeaders(t *testing.T, h http.Header, percent, reset string) {
	t.Helper()
	if got := h.Get(antigravityUsedPercentHeader); got != percent {
		t.Fatalf("used percent = %q, want %q", got, percent)
	}
	if got := h.Get(antigravityResetAtHeader); got != reset {
		t.Fatalf("reset at = %q, want %q", got, reset)
	}
}

func TestAntigravityUsageHeadersOnInference(t *testing.T) {
	cases := []struct {
		name, model, percent, reset string
		stream                      bool
	}{
		{"non_stream_gemini", "gemini-3.7-flash", "92.35", "4070908800", false},
		{"stream_gemini", "gemini-3.7-flash", "92.35", "4070908800", true},
		{"collected_claude", "claude-sonnet-4-6", "25", "4071081600", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := newAntigravityUsageUpstream(t, antigravityUsageTestQuota)
			auth := antigravityUsageTestAuth(tc.name, upstream.URL)
			if first := antigravityUsageRun(t, auth, tc.model, tc.stream); first.Get(antigravityResetAtHeader) != "" {
				t.Fatalf("first response must not wait for the quota: %v", first)
			}
			waitAntigravityUsage(t, auth)
			checkAntigravityUsageHeaders(t, antigravityUsageRun(t, auth, tc.model, tc.stream), tc.percent, tc.reset)
			if got := upstream.quotaCalls.Load(); got != 1 {
				t.Fatalf("quota calls = %d, want 1", got)
			}
		})
	}
}

func TestAntigravityUsageNotQueriedWithoutPassthrough(t *testing.T) {
	upstream := newAntigravityUsageUpstream(t, antigravityUsageTestQuota)
	auth := antigravityUsageTestAuth("off", upstream.URL)
	got := NewAntigravityExecutor(&config.Config{}).attachAntigravityUsage(context.Background(), auth, "gemini", nil)
	key, _ := antigravityUsageCacheKey(auth)
	if _, found := antigravityUsageCache.Get(key); found || got != nil {
		t.Fatalf("queried with passthrough-headers off: found=%v headers=%v", found, got)
	}
}

func TestAntigravityUsageRefreshFailureAndStaleness(t *testing.T) {
	now := setAntigravityUsageClock(t)
	upstream := newAntigravityUsageUpstream(t, antigravityUsageTestQuota)
	auth := antigravityUsageTestAuth("stale", upstream.URL)
	exec := NewAntigravityExecutor(antigravityUsageTestConfig())
	attach := func() http.Header {
		return exec.attachAntigravityUsage(context.Background(), auth, "gemini-3.7-flash", nil)
	}
	attach()
	waitAntigravityUsage(t, auth)

	upstream.quota = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	*now = now.Add(4*time.Minute - time.Second)
	attach()
	waitAntigravityUsage(t, auth)
	if got := upstream.quotaCalls.Load(); got != 1 {
		t.Fatalf("refetched too early: %d", got)
	}
	*now = now.Add(2*time.Minute + 2*time.Second)
	attach()
	waitAntigravityUsage(t, auth)
	if got := upstream.quotaCalls.Load(); got != 2 {
		t.Fatalf("quota calls = %d, want 2", got)
	}
	attach()
	waitAntigravityUsage(t, auth)
	if got := upstream.quotaCalls.Load(); got != 2 {
		t.Fatalf("failure must back off: %d", got)
	}
	if auth.Disabled || auth.Unavailable || auth.LastError != nil || !auth.NextRetryAfter.IsZero() {
		t.Fatalf("auth state changed: %+v", auth)
	}
	*now = now.Add(10 * time.Minute)
	if got := attach(); got != nil {
		t.Fatalf("data older than 15 minutes attached: %v", got)
	}
}

func TestAntigravityUsageBadAnswersAttachNothing(t *testing.T) {
	cases := map[string]string{
		"not_json":     `<html>`,
		"unknown":      `{"hello":1}`,
		"no_ratio":     `{"groups":[{"buckets":[{"bucketId":"a","remainingAmount":"5"}]}]}`,
		"out_of_range": `{"groups":[{"buckets":[{"bucketId":"a","remainingFraction":7}]}]}`,
		"past_reset":   `{"groups":[{"buckets":[{"bucketId":"a","remainingFraction":0.1,"resetTime":"2001-01-01T00:00:00Z"}]}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			upstream := newAntigravityUsageUpstream(t, body)
			auth := antigravityUsageTestAuth(name, upstream.URL)
			exec := NewAntigravityExecutor(antigravityUsageTestConfig())
			exec.attachAntigravityUsage(context.Background(), auth, "gemini-3.7-flash", nil)
			waitAntigravityUsage(t, auth)
			if got := exec.attachAntigravityUsage(context.Background(), auth, "gemini-3.7-flash", nil); got != nil {
				t.Fatalf("headers = %v, want none", got)
			}
		})
	}
}

func TestAntigravityUsageBucketSelection(t *testing.T) {
	parse := func(body string) http.Header {
		upstream := newAntigravityUsageUpstream(t, body)
		auth := antigravityUsageTestAuth("select", upstream.URL)
		exec := NewAntigravityExecutor(antigravityUsageTestConfig())
		exec.attachAntigravityUsage(context.Background(), auth, "mystery", nil)
		waitAntigravityUsage(t, auth)
		return exec.attachAntigravityUsage(context.Background(), auth, "mystery", nil)
	}
	checkAntigravityUsageHeaders(t, parse(antigravityUsageTestQuota), "92.35", "4070908800")
	tie := `{"groups":[{"buckets":[{"bucketId":"a","remainingFraction":0,"resetTime":"2099-01-01T00:00:00Z"},{"bucketId":"b","remainingFraction":0,"resetTime":"2099-01-03T00:00:00Z"}]}]}`
	checkAntigravityUsageHeaders(t, parse(tie), "100", "4071081600")
	checkAntigravityUsageHeaders(t, parse(`{"groups":[{"buckets":[{"bucketId":"a","remainingFraction":0.9999999}]}]}`), "0", "")
}

func TestAntigravityUsageSingleFetchTimeoutAndIsolation(t *testing.T) {
	original := antigravityUsageFetchTimeout
	antigravityUsageFetchTimeout = 500 * time.Millisecond
	t.Cleanup(func() { antigravityUsageFetchTimeout = original })
	release := make(chan struct{})
	upstream := newAntigravityUsageUpstream(t, antigravityUsageTestQuota)
	t.Cleanup(func() { close(release) })
	upstream.quota = func(_ http.ResponseWriter, _ *http.Request) { <-release }
	slow := antigravityUsageTestAuth("slow", upstream.URL)

	ctx, cancel := context.WithCancel(context.Background())
	exec := NewAntigravityExecutor(antigravityUsageTestConfig())
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			exec.attachAntigravityUsage(ctx, slow, "gemini-3.7-flash", nil)
		}()
	}
	wg.Wait()
	cancel()
	waitAntigravityUsage(t, slow)
	if got := upstream.quotaCalls.Load(); got != 1 {
		t.Fatalf("quota calls = %d, want 1", got)
	}

	other := newAntigravityUsageUpstream(t, antigravityUsageTestQuota)
	first := antigravityUsageTestAuth("a", other.URL)
	second := antigravityUsageTestAuth("b", other.URL)
	exec.attachAntigravityUsage(context.Background(), first, "gemini", nil)
	waitAntigravityUsage(t, first)
	if got := exec.attachAntigravityUsage(context.Background(), second, "gemini", nil); got != nil {
		t.Fatalf("account b received account a usage: %v", got)
	}
	waitAntigravityUsage(t, second)
	// Re-login under the same file name with another project must not reuse data.
	relogin := first.Clone()
	relogin.Metadata["project_id"] = "project-new"
	if got := exec.attachAntigravityUsage(context.Background(), relogin, "gemini", nil); got != nil {
		t.Fatalf("new account received old usage: %v", got)
	}
	waitAntigravityUsage(t, relogin)
}

func TestAntigravityUsageFetchUsesAccountProxy(t *testing.T) {
	var proxied atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Store(r.URL.String() + " " + r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, antigravityUsageTestQuota)
	}))
	t.Cleanup(proxy.Close)
	auth := antigravityUsageTestAuth("proxy", "http://127.0.0.1:1")
	auth.ProxyURL = proxy.URL
	NewAntigravityExecutor(antigravityUsageTestConfig()).attachAntigravityUsage(context.Background(), auth, "gemini", nil)
	waitAntigravityUsage(t, auth)
	want := "http://127.0.0.1:1/v1internal:retrieveUserQuotaSummary Bearer token-proxy"
	if got, _ := proxied.Load().(string); got != want {
		t.Fatalf("proxied request = %q, want %q", got, want)
	}
}

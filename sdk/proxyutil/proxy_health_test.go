package proxyutil

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDialAddressSchemesAndDefaultPorts(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"http://proxy.example", "proxy.example:80"},
		{"https://proxy.example", "proxy.example:443"},
		{"socks5://proxy.example", "proxy.example:1080"},
		{"socks5h://user:pass@proxy.example", "proxy.example:1080"},
		{"http://proxy.example:3128", "proxy.example:3128"},
		{"https://proxy.example:8443", "proxy.example:8443"},
		{"socks5://proxy.example:1081", "proxy.example:1081"},
		{"socks5h://[2001:db8::1]", "[2001:db8::1]:1080"},
	}
	for _, tc := range tests {
		got, errDial := DialAddress(tc.raw)
		if errDial != nil {
			t.Errorf("DialAddress(%q) error = %v", tc.raw, errDial)
			continue
		}
		if got != tc.want {
			t.Errorf("DialAddress(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
	for _, raw := range []string{"", "direct", "none", "ftp://proxy.example", "http://", "socks5://proxy.example:99999"} {
		if got, errDial := DialAddress(raw); errDial == nil {
			t.Errorf("DialAddress(%q) = %q, want error", raw, got)
		}
	}
}

func TestProxyHealthCheckerRetriesOnceAndSucceeds(t *testing.T) {
	var dials atomic.Int32
	checker := NewProxyHealthChecker(ProxyHealthCheckerOptions{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				return nil, errors.New("first attempt failed")
			}
			return connectedPipe(), nil
		},
	})
	if !checker.Check(context.Background(), "proxy.example:8080") {
		t.Fatal("Check = false, want true after second attempt succeeds")
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dial attempts = %d, want 2", got)
	}
}

func TestProxyHealthCheckerCachesResultForFiveSeconds(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	var dials atomic.Int32
	checker := NewProxyHealthChecker(ProxyHealthCheckerOptions{
		Now: func() time.Time { return now },
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("down")
		},
	})
	if checker.Check(context.Background(), "proxy.example:8080") {
		t.Fatal("Check = true, want false")
	}
	now = now.Add(4*time.Second + 900*time.Millisecond)
	if checker.Check(context.Background(), "proxy.example:8080") {
		t.Fatal("cached Check = true, want false")
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dial attempts within cache window = %d, want 2 (one probe)", got)
	}
	now = now.Add(200 * time.Millisecond)
	if checker.Check(context.Background(), "proxy.example:8080") {
		t.Fatal("expired Check = true, want false")
	}
	if got := dials.Load(); got != 4 {
		t.Fatalf("dial attempts after cache expiry = %d, want 4 (two probes)", got)
	}
}

func TestProxyHealthCheckerSharesConcurrentChecks(t *testing.T) {
	var dials atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	checker := NewProxyHealthChecker(ProxyHealthCheckerOptions{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return connectedPipe(), nil
		},
	})
	var wg sync.WaitGroup
	results := make(chan bool, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- checker.Check(context.Background(), "proxy.example:8080")
		}()
	}
	<-started
	close(release)
	wg.Wait()
	close(results)
	for result := range results {
		if !result {
			t.Fatal("concurrent Check = false, want true")
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dial attempts = %d, want 1", got)
	}
}

func TestProxyHealthCheckerCallerCancelDoesNotPoisonSharedResult(t *testing.T) {
	var dials atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	checker := NewProxyHealthChecker(ProxyHealthCheckerOptions{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			started <- struct{}{}
			<-release
			return connectedPipe(), nil
		},
	})
	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstResult := make(chan bool, 1)
	go func() { firstResult <- checker.Check(firstCtx, "proxy.example:8080") }()
	<-started
	secondResult := make(chan bool, 1)
	go func() { secondResult <- checker.Check(context.Background(), "proxy.example:8080") }()
	cancelFirst()
	select {
	case result := <-firstResult:
		if result {
			t.Fatal("canceled caller Check = true, want false")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled caller did not return")
	}
	close(release)
	select {
	case result := <-secondResult:
		if !result {
			t.Fatal("shared Check = false, want true")
		}
	case <-time.After(time.Second):
		t.Fatal("shared caller did not receive probe result")
	}
	if !checker.Check(context.Background(), "proxy.example:8080") {
		t.Fatal("cached Check = false, want true")
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dial attempts = %d, want 1", got)
	}
}

func TestProxyHealthCheckerAttemptAndOverallDeadlines(t *testing.T) {
	if defaultProxyHealthAttemptTimeout != 2*time.Second {
		t.Fatalf("attempt timeout = %s, want 2s", defaultProxyHealthAttemptTimeout)
	}
	if defaultProxyHealthOverallTimeout != 4500*time.Millisecond {
		t.Fatalf("overall timeout = %s, want 4.5s", defaultProxyHealthOverallTimeout)
	}
	if defaultProxyHealthCacheTTL != 5*time.Second {
		t.Fatalf("cache ttl = %s, want 5s", defaultProxyHealthCacheTTL)
	}
	var mu sync.Mutex
	var deadlines []time.Duration
	checker := NewProxyHealthChecker(ProxyHealthCheckerOptions{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Error("dial context has no deadline")
				return nil, errors.New("no deadline")
			}
			mu.Lock()
			deadlines = append(deadlines, time.Until(deadline))
			mu.Unlock()
			return nil, errors.New("failed")
		},
	})
	if checker.Check(context.Background(), "proxy.example:8080") {
		t.Fatal("Check = true, want false")
	}
	if len(deadlines) != 2 {
		t.Fatalf("dial attempts = %d, want 2", len(deadlines))
	}
	for i, remaining := range deadlines {
		if remaining <= 0 || remaining > 2*time.Second {
			t.Errorf("attempt %d deadline remaining = %s, want (0, 2s]", i, remaining)
		}
	}

	var slowDials atomic.Int32
	slow := NewProxyHealthChecker(ProxyHealthCheckerOptions{
		AttemptTimeout: 30 * time.Millisecond,
		OverallTimeout: 45 * time.Millisecond,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			slowDials.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	start := time.Now()
	if slow.Check(context.Background(), "proxy.example:8080") {
		t.Fatal("slow Check = true, want false")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("slow Check elapsed = %s, want bounded by overall timeout", elapsed)
	}
	if got := slowDials.Load(); got != 2 {
		t.Fatalf("slow dial attempts = %d, want 2", got)
	}
}

func TestProxyHealthCheckerAcceptsConnectionWithoutResponse(t *testing.T) {
	listener, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatalf("listen: %v", errListen)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, errAccept := listener.Accept()
		if errAccept == nil {
			accepted <- conn
		}
	}()
	checker := NewProxyHealthChecker(ProxyHealthCheckerOptions{})
	start := time.Now()
	if !checker.Check(context.Background(), listener.Addr().String()) {
		t.Fatal("Check = false, want true for TCP-only acceptance")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Check elapsed = %s, want quick TCP-only success", elapsed)
	}
	select {
	case conn := <-accepted:
		_ = conn.Close()
	case <-time.After(time.Second):
		t.Fatal("listener did not accept proxy probe connection")
	}
}

func TestEnvProxyURLFor(t *testing.T) {
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(key, "")
	}
	SetRequireProxy(false)
	t.Setenv("HTTPS_PROXY", "http://env-proxy.example:8080")
	t.Setenv("https_proxy", "http://env-proxy.example:8080")
	got, errProxy := EnvProxyURLFor("https://api.example.com/v1/models")
	if errProxy != nil || got != "http://env-proxy.example:8080" {
		t.Fatalf("EnvProxyURLFor = (%q, %v), want env proxy", got, errProxy)
	}
	t.Setenv("NO_PROXY", "api.example.com")
	t.Setenv("no_proxy", "api.example.com")
	got, errProxy = EnvProxyURLFor("https://api.example.com/v1/models")
	if errProxy != nil || got != "" {
		t.Fatalf("EnvProxyURLFor with NO_PROXY = (%q, %v), want empty", got, errProxy)
	}
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(key, "")
	}
	SetRequireProxy(true)
	t.Cleanup(func() { SetRequireProxy(false) })
	_, errProxy = EnvProxyURLFor("https://other.example.com/v1/models")
	if !errors.Is(errProxy, ErrProxyRequired) {
		t.Fatalf("EnvProxyURLFor require-proxy error = %v, want ErrProxyRequired", errProxy)
	}
}

func connectedPipe() net.Conn {
	client, server := net.Pipe()
	_ = server.Close()
	return client
}

func TestDialAddressMalformedMessagesStayStable(t *testing.T) {
	_, errDial := DialAddress("socks5://proxy.example:99999")
	if errDial == nil || !strings.Contains(strings.ToLower(errDial.Error()), "port") {
		t.Fatalf("invalid port error = %v, want port error", errDial)
	}
}

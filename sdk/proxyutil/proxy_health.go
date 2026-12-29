package proxyutil

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpproxy"
)

const (
	defaultProxyHealthAttemptTimeout = 2 * time.Second
	defaultProxyHealthOverallTimeout = 4500 * time.Millisecond
	defaultProxyHealthCacheTTL       = 5 * time.Second
)

// DialAddress returns the TCP address for a concrete proxy URL, including
// default ports for http, https, socks5 and socks5h.
func DialAddress(raw string) (string, error) {
	setting, errParse := Parse(raw)
	if errParse != nil {
		return "", errParse
	}
	if setting.Mode != ModeProxy || setting.URL == nil {
		return "", fmt.Errorf("proxy setting is not a proxy URL")
	}
	return proxyHostPort(setting.URL)
}

func proxyHostPort(proxyURL *url.URL) (string, error) {
	if proxyURL == nil {
		return "", fmt.Errorf("proxy URL is missing")
	}
	host := strings.TrimSpace(proxyURL.Hostname())
	if host == "" {
		return "", fmt.Errorf("proxy URL is missing host")
	}
	port := strings.TrimSpace(proxyURL.Port())
	if port == "" {
		switch strings.ToLower(proxyURL.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			return "", fmt.Errorf("unsupported proxy scheme: %s", proxyURL.Scheme)
		}
	}
	number, errPort := strconv.Atoi(port)
	if errPort != nil || number < 1 || number > 65535 {
		return "", fmt.Errorf("invalid proxy port %q", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(number)), nil
}

// EnvProxyURLFor resolves the environment proxy for a target URL using the
// same HTTP(S)_PROXY and NO_PROXY rules as net/http, while honoring
// require-proxy. An empty result with a nil error means direct connection.
// The TLS-fingerprint transports of Anthropic and ChatGPT never read the environment.
func EnvProxyURLFor(rawURL string) (string, error) {
	target, errParse := url.Parse(strings.TrimSpace(rawURL))
	if errParse != nil || target == nil || target.Hostname() == "" {
		return "", fmt.Errorf("invalid target URL for proxy lookup")
	}
	var proxyURL *url.URL
	if !IsAnthropicUpstreamURL(target) && !IsChatGPTUpstreamURL(target) {
		var errProxy error
		if proxyURL, errProxy = httpproxy.FromEnvironment().ProxyFunc()(target); errProxy != nil {
			return "", errProxy
		}
	}
	if proxyURL == nil {
		if requireProxy.Load() && !isLoopbackHost(target.Hostname()) {
			return "", ErrProxyRequired
		}
		return "", nil
	}
	return proxyURL.String(), nil
}

// ProxyHealthCheckerOptions overrides timing and transport behavior for tests.
type ProxyHealthCheckerOptions struct {
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	Now            func() time.Time
	AttemptTimeout time.Duration
	OverallTimeout time.Duration
	CacheTTL       time.Duration
}

type proxyHealthCacheEntry struct {
	reachable bool
	expiresAt time.Time
}

type proxyHealthProbe struct {
	done      chan struct{}
	reachable bool
}

// ProxyHealthChecker performs TCP-only proxy health probes with retry,
// short-lived caching and single-flight sharing.
type ProxyHealthChecker struct {
	mu             sync.Mutex
	cache          map[string]proxyHealthCacheEntry
	inflight       map[string]*proxyHealthProbe
	dialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	now            func() time.Time
	attemptTimeout time.Duration
	overallTimeout time.Duration
	cacheTTL       time.Duration
}

// NewProxyHealthChecker constructs a checker with production defaults for
// omitted options.
func NewProxyHealthChecker(opts ProxyHealthCheckerOptions) *ProxyHealthChecker {
	checker := &ProxyHealthChecker{
		cache:          make(map[string]proxyHealthCacheEntry),
		inflight:       make(map[string]*proxyHealthProbe),
		dialContext:    opts.DialContext,
		now:            opts.Now,
		attemptTimeout: opts.AttemptTimeout,
		overallTimeout: opts.OverallTimeout,
		cacheTTL:       opts.CacheTTL,
	}
	if checker.dialContext == nil {
		dialer := &net.Dialer{}
		checker.dialContext = dialer.DialContext
	}
	if checker.now == nil {
		checker.now = time.Now
	}
	if checker.attemptTimeout <= 0 {
		checker.attemptTimeout = defaultProxyHealthAttemptTimeout
	}
	if checker.overallTimeout <= 0 {
		checker.overallTimeout = defaultProxyHealthOverallTimeout
	}
	if checker.cacheTTL <= 0 {
		checker.cacheTTL = defaultProxyHealthCacheTTL
	}
	return checker
}

// Check reports whether address accepts a TCP connection. The probe itself is
// detached from the caller's cancellation so one caller leaving cannot turn a
// shared result into a failure.
func (c *ProxyHealthChecker) Check(ctx context.Context, address string) bool {
	if c == nil {
		return false
	}
	address = strings.TrimSpace(address)
	if address == "" {
		return false
	}
	c.mu.Lock()
	if entry, ok := c.cache[address]; ok && c.now().Before(entry.expiresAt) {
		reachable := entry.reachable
		c.mu.Unlock()
		return reachable
	}
	probe := c.inflight[address]
	if probe == nil {
		probe = &proxyHealthProbe{done: make(chan struct{})}
		c.inflight[address] = probe
		go c.runProbe(address, probe)
	}
	c.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-probe.done:
		return probe.reachable
	case <-ctx.Done():
		return false
	}
}

func (c *ProxyHealthChecker) runProbe(address string, probe *proxyHealthProbe) {
	reachable := c.probe(address)
	c.mu.Lock()
	probe.reachable = reachable
	c.cache[address] = proxyHealthCacheEntry{reachable: reachable, expiresAt: c.now().Add(c.cacheTTL)}
	delete(c.inflight, address)
	close(probe.done)
	c.mu.Unlock()
}

func (c *ProxyHealthChecker) probe(address string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), c.overallTimeout)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return false
		}
		attemptCtx, cancelAttempt := context.WithTimeout(ctx, c.attemptTimeout)
		conn, errDial := c.dialContext(attemptCtx, "tcp", address)
		cancelAttempt()
		if errDial == nil {
			if conn != nil {
				_ = conn.Close()
			}
			return true
		}
	}
	return false
}

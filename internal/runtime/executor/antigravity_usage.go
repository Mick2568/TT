package executor

import (
	"context"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
	log "github.com/sirupsen/logrus"
)

// Antigravity inference responses carry no quota information, so the usage of
// the account's quota summary is cached and attached to successful responses.
const (
	antigravityUsedPercentHeader = "X-Antigravity-Used-Percent"
	antigravityResetAtHeader     = "X-Antigravity-Reset-At"

	antigravityUsageMinInterval = 4 * time.Minute
	antigravityUsageJitter      = 2 * time.Minute
	antigravityUsageMaxAge      = 15 * time.Minute
	antigravityUsageBodyLimit   = 1 << 20
	antigravityUsageCapacity    = 1024
)

type antigravityUsageKey struct{ authID, project, email, baseURL string }

type antigravityUsageEntry struct {
	groups    []sdkAuth.AICodeQuotaGroup
	fetchedAt time.Time
	nextFetch time.Time
	inflight  bool
}

var (
	antigravityUsageFetchTimeout = 10 * time.Second
	antigravityUsageMu           sync.Mutex
	antigravityUsageCache        = helps.NewBoundedLRU[antigravityUsageKey, antigravityUsageEntry](antigravityUsageCapacity)
)

func antigravityUsageCacheKey(auth *cliproxyauth.Auth) (antigravityUsageKey, bool) {
	key := antigravityUsageKey{authID: antigravityAuthID(auth), project: antigravityProjectIDFromAuth(auth)}
	if key.authID == "" || key.project == "" {
		return key, false
	}
	key.email = metaStringValue(auth.Metadata, "email")
	key.baseURL = resolveAntigravityRequestBaseURL(auth)
	return key, true
}

// attachAntigravityUsage is called once per successful inference response. It
// only reads the cache; an expired cache is refreshed in the background.
// Without passthrough-headers nobody receives the headers, so nothing is queried.
func (e *AntigravityExecutor) attachAntigravityUsage(ctx context.Context, auth *cliproxyauth.Auth, model string, headers http.Header) http.Header {
	headers.Del(antigravityUsedPercentHeader)
	headers.Del(antigravityResetAtHeader)
	key, ok := antigravityUsageCacheKey(auth)
	token := cliproxyauth.AntigravityAccessToken(auth)
	if e.cfg == nil || !e.cfg.PassthroughHeaders || !ok || token == "" {
		return headers
	}
	now := antigravityNow()

	antigravityUsageMu.Lock()
	entry, _ := antigravityUsageCache.Get(key)
	refresh := !entry.inflight && !now.Before(entry.nextFetch)
	if refresh {
		entry.inflight = true
		entry.nextFetch = now.Add(antigravityUsageMinInterval + rand.N(antigravityUsageJitter))
		antigravityUsageCache.Set(key, entry)
	}
	antigravityUsageMu.Unlock()

	if refresh {
		e.startAntigravityUsageFetch(ctx, auth, key, token, now)
	}
	if now.Sub(entry.fetchedAt) > antigravityUsageMaxAge {
		return headers
	}
	return setAntigravityUsageHeaders(headers, entry.groups, model, now)
}

// streamUsageHeaders attaches the usage to a copy of the stream headers. Once
// the headers are published, or on an error chunk, they pass through unchanged.
func (e *AntigravityExecutor) streamUsageHeaders(ctx context.Context, auth *cliproxyauth.Auth, model string, headers http.Header, skip bool) http.Header {
	if skip {
		return headers
	}
	return e.attachAntigravityUsage(ctx, auth, model, headers.Clone())
}

// startAntigravityUsageFetch builds the request and client on the caller's
// goroutine, so the background part no longer depends on auth or ctx.
func (e *AntigravityExecutor) startAntigravityUsageFetch(ctx context.Context, auth *cliproxyauth.Auth, key antigravityUsageKey, token string, now time.Time) {
	probe := antigravity.CloudCodeProbeRequest{
		AccessToken:  token,
		UserAgent:    resolveLoadCodeAssistUserAgent(auth, e.cfg),
		ProjectID:    key.project,
		AccountTrack: antigravity.AccountTrackForMetadata(auth.Metadata),
	}
	req, errReq := probe.NewRequest(context.Background(), antigravity.QuotaSummaryPath, key.baseURL+antigravity.QuotaSummaryPath)
	// Same proxy and transport selection as inference, without request observers.
	client := newAntigravityHTTPClient(httptransport.WithoutDecorator(ctx), e.cfg, auth, antigravityUsageFetchTimeout)
	timeout := antigravityUsageFetchTimeout

	go func() {
		var groups []sdkAuth.AICodeQuotaGroup
		var ok bool
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Debugf("antigravity executor: usage fetch panic: %v", recovered)
			}
			storeAntigravityUsage(key, groups, ok, now)
		}()
		if errReq == nil {
			fetchCtx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			groups, ok = fetchAntigravityUsage(client, req.WithContext(fetchCtx))
		}
	}()
}

func fetchAntigravityUsage(client *http.Client, req *http.Request) ([]sdkAuth.AICodeQuotaGroup, bool) {
	resp, errDo := client.Do(req)
	if errDo != nil {
		log.Debug("antigravity executor: usage fetch failed")
		return nil, false
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Debugf("antigravity executor: close usage response: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, antigravityUsageBodyLimit))
	if errRead != nil || resp.StatusCode != http.StatusOK {
		log.Debugf("antigravity executor: usage fetch failed with status %d", resp.StatusCode)
		return nil, false
	}
	parsed, ok := sdkAuth.ParseAICodeQuotaStatus(body)
	if !ok {
		return nil, false
	}
	if parsed.QuotaSummary != nil {
		return parsed.QuotaSummary.Groups, true
	}
	return parsed.Groups, len(parsed.Groups) > 0
}

// storeAntigravityUsage keeps the previous data on failure; it ages out.
func storeAntigravityUsage(key antigravityUsageKey, groups []sdkAuth.AICodeQuotaGroup, ok bool, fetchedAt time.Time) {
	antigravityUsageMu.Lock()
	defer antigravityUsageMu.Unlock()
	entry, found := antigravityUsageCache.Get(key)
	if !found {
		return
	}
	entry.inflight = false
	if ok {
		entry.groups, entry.fetchedAt = groups, fetchedAt
	}
	antigravityUsageCache.Set(key, entry)
}

// antigravityUsageGroups returns the quota groups that mention the model's
// family, or every group when the model cannot be matched.
func antigravityUsageGroups(groups []sdkAuth.AICodeQuotaGroup, model string) []sdkAuth.AICodeQuotaGroup {
	model = strings.ToLower(model)
	for _, family := range []string{"claude", "gemini", "gpt"} {
		if !strings.Contains(model, family) {
			continue
		}
		var matched []sdkAuth.AICodeQuotaGroup
		for _, group := range groups {
			text := group.DisplayName + " " + group.Description
			for _, bucket := range group.Buckets {
				text += " " + bucket.BucketID + " " + bucket.DisplayName
			}
			if strings.Contains(strings.ToLower(text), family) {
				matched = append(matched, group)
			}
		}
		if len(matched) > 0 {
			return matched
		}
		break
	}
	return groups
}

// setAntigravityUsageHeaders reports the most used live bucket, preferring the
// later reset on a tie.
func setAntigravityUsageHeaders(headers http.Header, groups []sdkAuth.AICodeQuotaGroup, model string, now time.Time) http.Header {
	used, found := 0.0, false
	var resetAt time.Time
	for _, group := range antigravityUsageGroups(groups, model) {
		for _, bucket := range group.Buckets {
			fraction := bucket.RemainingFraction
			if bucket.Disabled || !bucket.HasRemainingFraction || fraction < 0 || fraction > 1 {
				continue
			}
			reset, errReset := time.Parse(time.RFC3339, bucket.ResetTime)
			if errReset != nil {
				reset = time.Time{}
			} else if !reset.After(now) {
				continue
			}
			percent := math.Round((1-fraction)*10000) / 100
			if !found || percent > used || (percent == used && reset.After(resetAt)) {
				used, resetAt, found = percent, reset, true
			}
		}
	}
	if !found {
		return headers
	}
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Set(antigravityUsedPercentHeader, strconv.FormatFloat(used, 'f', -1, 64))
	if !resetAt.IsZero() {
		headers.Set(antigravityResetAtHeader, strconv.FormatInt(resetAt.Unix(), 10))
	}
	return headers
}

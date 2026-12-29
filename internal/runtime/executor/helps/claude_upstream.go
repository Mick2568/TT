package helps

import (
	"net/url"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

// IsAnthropicUpstreamURL reports whether a resolved request targets Anthropic's
// first-party API origin. Claude-specific body, header, HTTP, and TLS behavior
// must all use this gate so they cannot drift onto custom ports or userinfo URLs.
func IsAnthropicUpstreamURL(u *url.URL) bool {
	return proxyutil.IsAnthropicUpstreamURL(u)
}

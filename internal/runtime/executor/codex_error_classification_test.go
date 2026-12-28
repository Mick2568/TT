package executor

import (
	"net/http"
	"testing"
)

// A WebSocket error event without a status gets one from its body. Customer
// text in an invalid_request_error must not turn it into a rejected login.
func TestCodexWebsocketStatusIgnoresCustomerText(t *testing.T) {
	headers := http.Header{"X-Request-Id": {"r"}}
	for name, test := range map[string]struct {
		payload string
		want    int
	}{
		"customer text":        {`{"type":"error","error":{"type":"invalid_request_error","code":"invalid_value","message":"refresh_token_reused invalid or expired token"}}`, http.StatusBadRequest},
		"structured code":      {`{"type":"error","error":{"type":"invalid_request_error","code":"refresh_token_reused","message":"x"}}`, http.StatusUnauthorized},
		"authentication error": {`{"type":"error","error":{"type":"authentication_error","message":"x"}}`, http.StatusUnauthorized},
		"untyped token error":  {`{"type":"error","error":{"message":"Invalid or expired token"}}`, http.StatusUnauthorized},
		"explicit status":      {`{"type":"error","status":400,"error":{"message":"refresh_token_reused"}}`, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			if got := codexWebsocketErrorStatusWithHeaders([]byte(test.payload), headers); got != test.want {
				t.Errorf("status = %d, want %d", got, test.want)
			}
		})
	}
}

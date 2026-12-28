package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// customerModelTexts are words a customer can put in a field name, a model name
// inside the request, or plain content.
var customerModelTexts = []string{
	"model is not supported",
	"model_not_supported",
	"requested model is unavailable",
	"not available for your account",
	"unknown_model",
	"model_not_found",
	"unknown model",
	"no such model",
	"model does not exist",
	"cf-mitigated",
	"cloudflare challenge",
	"challenge-platform",
}

func providerError(provider string, status int, kind, code, message string) string {
	quoted, _ := json.Marshal(message)
	switch provider {
	case "antigravity":
		return fmt.Sprintf(`{"error":{"code":%d,"status":%q,"message":%s}}`, status, kind, quoted)
	case "codex":
		return fmt.Sprintf(`{"error":{"type":%q,"code":%q,"message":%s}}`, kind, code, quoted)
	default:
		return fmt.Sprintf(`{"type":"error","error":{"type":%q,"message":%s}}`, kind, quoted)
	}
}

func TestCustomerErrorTextDoesNotSuspendTheModel(t *testing.T) {
	kinds := map[string]string{"claude": "invalid_request_error", "codex": "invalid_request_error", "antigravity": "INVALID_ARGUMENT"}
	shapes := map[string]string{
		"field name": "%s: Extra inputs are not permitted",
		"quoted":     "messages.0.content.0: Input tag '%s' found using 'type' does not match any of the expected tags",
		"value":      "Invalid value: '%s'. Supported values are: 'a', 'b'.",
		"ends":       "Unsupported parameter: %s",
	}
	for provider, kind := range kinds {
		for shape, format := range shapes {
			for _, text := range customerModelTexts {
				t.Run(provider+"/"+shape+"/"+text, func(t *testing.T) {
					body := func(string) string {
						return providerError(provider, http.StatusBadRequest, kind, "invalid_value", fmt.Sprintf(format, text))
					}
					probe := newCredentialProbe(t, provider, fakeProviderServer(t, http.StatusBadRequest, body))
					if status, message := probe.ask("POISON"); status != http.StatusBadRequest {
						t.Errorf("customer request = %d %s, want its own 400", status, message)
					}
					if status, message := probe.ask("hello"); status != http.StatusOK {
						t.Errorf("next customer = %d %s, want 200", status, message)
					}
				})
			}
		}
	}
	t.Run("codex/detail", func(t *testing.T) {
		probe := newCredentialProbe(t, "codex", fakeProviderServer(t, http.StatusBadRequest, func(string) string {
			return `{"detail":"Unsupported parameter: model is not supported"}`
		}))
		probe.ask("POISON")
		if status, message := probe.ask("hello"); status != http.StatusOK {
			t.Errorf("next customer = %d %s, want 200", status, message)
		}
	})
}

// A structured answer about the model itself must still avoid that model here.
func TestProviderModelErrorsStillSuspendTheModel(t *testing.T) {
	for name, test := range map[string]struct {
		provider string
		status   int
		body     string
	}{
		"claude 404":              {"claude", 404, `{"type":"error","error":{"type":"not_found_error","message":"model: MODEL"}}`},
		"antigravity 404":         {"antigravity", 404, `{"error":{"code":404,"status":"NOT_FOUND","message":"models/MODEL is not found for API version v1beta, or is not supported for generateContent."}}`},
		"codex 404":               {"codex", 404, "{\"error\":{\"type\":\"invalid_request_error\",\"code\":\"model_not_found\",\"message\":\"The model `MODEL` does not exist or you do not have access to it.\"}}"},
		"codex 400 not found":     {"codex", 400, `{"error":{"type":"invalid_request_error","code":"model_not_found","message":"x"}}`},
		"codex 400 not supported": {"codex", 400, `{"error":{"type":"invalid_request_error","code":"model_not_supported","param":"model","message":"The requested model is not supported."}}`},
		"codex 400 param":         {"codex", 400, `{"error":{"type":"invalid_request_error","code":null,"param":"model","message":"The requested model is not supported."}}`},
		"claude 403 challenge":    {"claude", 403, `<html><head><title>Just a moment...</title></head><body><script src="/cdn-cgi/challenge-platform/h/b"></script></body></html>`},
	} {
		t.Run(name, func(t *testing.T) {
			probe := newCredentialProbe(t, test.provider, fakeProviderServer(t, test.status, func(string) string { return test.body }))
			probe.ask("POISON")
			if status, _ := probe.ask("hello"); status == http.StatusOK {
				got, _ := probe.manager.GetByID(probe.authID)
				t.Errorf("the model is still offered on this account: %+v", auth.IsModelSupportFailure(got.LastError))
			}
		})
	}
}

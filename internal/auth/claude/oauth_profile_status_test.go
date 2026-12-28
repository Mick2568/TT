package claude

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fixedAnswer int

func (f fixedAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: int(f), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
}

// The manager renews a login only for an error that carries the 401 itself.
// Other statuses keep their text only, which the caller already handles.
func TestFetchOAuthProfileCarriesOnlyTheUnauthorizedStatus(t *testing.T) {
	for status, want := range map[int]int{401: 401, 403: 0, 429: 0, 500: 0} {
		auth := &ClaudeAuth{httpClient: &http.Client{Transport: fixedAnswer(status)}}
		_, err := auth.FetchOAuthProfile(context.Background(), "fake")
		if err == nil || !strings.HasPrefix(err.Error(), "fetch Claude OAuth profile failed with status ") {
			t.Fatalf("status %d: error = %v", status, err)
		}
		got := 0
		var coded interface{ StatusCode() int }
		if errors.As(err, &coded) {
			got = coded.StatusCode()
		}
		if got != want {
			t.Errorf("status %d: carried %d, want %d", status, got, want)
		}
	}
}

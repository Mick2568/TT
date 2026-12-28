package handlers

import (
	"net/http"
	"testing"
)

func TestFilterUpstreamHeadersKeepsAntigravityUsage(t *testing.T) {
	src := http.Header{}
	src.Set("X-Antigravity-Used-Percent", "92.35")
	src.Set("X-Antigravity-Reset-At", "4070908800")
	got := FilterUpstreamHeaders(src)
	if got.Get("X-Antigravity-Used-Percent") != "92.35" || got.Get("X-Antigravity-Reset-At") != "4070908800" {
		t.Fatalf("usage headers filtered: %v", got)
	}
}

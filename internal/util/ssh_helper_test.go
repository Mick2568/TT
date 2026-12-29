package util

import "testing"

func TestOutboundProbeAddrDefault(t *testing.T) {
	if OutboundProbeAddr != "8.8.8.8:80" {
		t.Fatalf("OutboundProbeAddr = %q, want the public default", OutboundProbeAddr)
	}
}

package control

import (
	"net/netip"
	"testing"
)

// S7: IPv6 addresses that carry a private IPv4 (through a NAT64 gateway or
// 6to4) passed the guard.
func TestPublicAddr_EmbeddedIPv4(t *testing.T) {
	for addr, want := range map[string]bool{
		"64:ff9b::a9fe:a9fe": false, "64:ff9b::7f00:1": false, "64:ff9b::a00:1": false, "64:ff9b::6440:1": false,
		"64:ff9b::808:808": true, "64:ff9b:1::808:808": false,
		"2002:a9fe:a9fe::1": false, "2002:7f00:1::1": false, "2002:c0a8:101::1": false, "2002:6440:1::1": false,
		"2002:808:808::1": true,
		"::7f00:1":        false, "::808:808": false, "2001::1": false, "100::1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

// S7: the guard is on unless the server is told otherwise.
func TestSSRFGuardOnByDefault(t *testing.T) {
	if s := newTestServer(t, Config{}); !s.webhookDenyPrivate {
		t.Fatal("the SSRF guard is off by default")
	}
	if s := newTestServer(t, Config{WebhookAllowPrivate: true}); s.webhookDenyPrivate {
		t.Fatal("WebhookAllowPrivate leaves the guard on")
	}
}

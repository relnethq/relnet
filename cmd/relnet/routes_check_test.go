package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestSRC_CheckReturnReport(t *testing.T) {
	host, self, lan := netip.MustParseAddr("10.2.0.5"), netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("10.2.0.1")
	var b strings.Builder
	if !checkReturnReport(&b, host, self, lan, nil, true) || b.String() != "OK: 10.2.0.5 answers 100.64.0.2 (this router's mesh address) through this router\n" {
		t.Fatalf("ok:\n%s", b.String())
	}
	b.Reset()
	if checkReturnReport(&b, host, self, lan, []string{"10.1.0.0/24"}, false) {
		t.Fatal("failure reported as OK")
	}
	for _, want := range []string{"does not answer 100.64.0.2", "  100.64.0.0/10 via 10.2.0.1\n", "  10.1.0.0/24 via 10.2.0.1\n"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("missing %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	checkReturnReport(&b, host, self, netip.Addr{}, []string{"10.1.0.0/24"}, true)
	if !strings.Contains(b.String(), "10.1.0.0/24 via this router's LAN address") || !strings.Contains(b.String(), "not testable from here") {
		t.Fatalf("ok with others:\n%s", b.String())
	}
}

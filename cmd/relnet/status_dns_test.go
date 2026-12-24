package main

import (
	"strings"
	"testing"

	"relnet/internal/agent"
)

func TestDNS6_StatusLines(t *testing.T) {
	var b strings.Builder
	s := &agent.StatusDNS{ExitVia: "exit1", Forward: []agent.StatusDNSForward{{Domain: "corp.example.com", Via: []string{"100.64.0.7"}}}}
	printStatusDNSForward(&b, s)
	want := "         every other name through exit node exit1\n         corp.example.com through 100.64.0.7\n"
	if b.String() != want {
		t.Fatalf("got\n%q\nwant\n%q", b.String(), want)
	}
	old := statusDNS
	t.Cleanup(func() { statusDNS = old })
	statusDNS = s
	if got := exitDNSNote(nil); got != "DNS through it too" {
		t.Fatalf("note %q", got)
	}
	statusDNS = &agent.StatusDNS{}
	if got := exitDNSNote(nil); !strings.Contains(got, "this machine's resolver") {
		t.Fatalf("note %q", got)
	}
}

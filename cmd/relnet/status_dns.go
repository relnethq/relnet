package main

import (
	"fmt"
	"io"
	"strings"

	"relnet/internal/agent"
)

// relnet status: the DNS side of the exit line (M6, stream D; split out of
// routes_status.go, which is stream A's).

// statusDNS is the DNS block relnet status printed last (printStatusDNS
// runs before the routes block, whose exit line asks exitDNSNote).
var statusDNS *agent.StatusDNS

// exitDNSNote says where DNS goes while an exit node is in use (Q8).
func exitDNSNote(s *agent.StatusRoutes) string {
	if statusDNS != nil && statusDNS.ExitVia != "" {
		return "DNS through it too"
	}
	return "DNS still goes to this machine's resolver"
}

// printStatusDNSForward prints the M6 lines of the DNS block: the exit
// node that resolves every other name and the split DNS domains.
func printStatusDNSForward(w io.Writer, s *agent.StatusDNS) {
	if s.ExitVia != "" {
		fmt.Fprintf(w, "         every other name through exit node %s\n", s.ExitVia)
	}
	for _, f := range s.Forward {
		fmt.Fprintf(w, "         %s through %s\n", f.Domain, strings.Join(f.Via, ", "))
	}
}

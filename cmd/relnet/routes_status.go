package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"relnet/internal/agent"
)

// printStatusRoutes prints relnet status's routes block (M5 stream C;
// nil = nothing to show). M6: routes_status.go is stream A's; what the
// exit line says about DNS is stream D's (status_dns.go, exitDNSNote).
// M7: the SNAT mode, site-to-site and return routes (stream F fills them).
func printStatusRoutes(s *agent.StatusRoutes) { writeStatusRoutes(os.Stdout, s) }

func writeStatusRoutes(w io.Writer, s *agent.StatusRoutes) {
	if s == nil {
		return
	}
	list := func(l []string) string {
		if len(l) == 0 {
			return "none"
		}
		return strings.Join(l, ", ")
	}
	if len(s.Advertised) > 0 {
		fmt.Fprintf(w, "routes   advertised %s; approved %s; primary %s\n", list(s.Advertised), list(s.Approved), list(s.Primary))
	}
	if len(s.LANIngress) > 0 { // M6: -lan-ingress
		fmt.Fprintf(w, "routes   lan ingress %s (LAN hosts may open connections to mesh nodes the ACL allows)\n", list(s.LANIngress))
	}
	if s.SNAT != nil && !*s.SNAT { // M7: -snat-subnet-routes=false
		fmt.Fprintln(w, "routes   snat off: the LAN sees mesh addresses and, with lan_src, mesh nodes see LAN addresses (the LAN needs a route back)")
	}
	if len(s.Site) > 0 {
		fmt.Fprintf(w, "routes   site-to-site %s\n", list(s.Site))
	}
	if len(s.Return) > 0 {
		fmt.Fprintf(w, "routes   return %s (answers to LAN sources that keep their address)\n", list(s.Return))
	}
	for _, rw := range s.ReturnWarnings {
		fmt.Fprintf(w, "warning  %s\n", rw)
	}
	if len(s.Accepted) > 0 {
		fmt.Fprintf(w, "routes   accepted %s\n", list(s.Accepted))
	}
	if s.ExitNodeInUse != "" {
		v6 := "IPv6 Internet blocked"
		if s.ExitNodeV6 {
			v6 = "IPv6 Internet too"
		}
		fmt.Fprintf(w, "exit     via %s (%s; %s)\n", s.ExitNodeInUse, v6, exitDNSNote(s))
	}
	if s.Warning != "" {
		fmt.Fprintf(w, "warning  %s\n", s.Warning)
	}
}

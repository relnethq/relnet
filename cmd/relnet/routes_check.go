package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"relnet/internal/agent"
	"relnet/internal/fwd"
)

// runRoutesCheckReturn is `relnet routes check-return <lan-ip>` (M7,
// stream F; PROTOCOL-M7 §4.5, Q17): an ICMP echo to <lan-ip> from this
// router's mesh IP; "OK" if the answer comes back, else the route the LAN
// is missing. Run on the router, as root (like relnet up): it reads the
// node's state and status from the state directory.
func runRoutesCheckReturn(args []string) {
	fs := flag.NewFlagSet("routes check-return", flag.ExitOnError)
	dir := stateDirFlags(fs)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: relnet routes check-return [-iface NAME] [-state-dir DIR] <lan-ip>")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	host, err := netip.ParseAddr(fs.Arg(0))
	if err != nil || !host.Is4() || meshRange.Contains(host) {
		log.Fatalf("relnet routes check-return: %q is not an IPv4 address of the LAN", fs.Arg(0))
	}
	d := dir()
	st, err := agent.LoadState(d)
	if err != nil {
		log.Fatalf("relnet routes check-return: %v%s", err, sudoHint(err))
	}
	if st == nil {
		log.Fatalf("relnet routes check-return: not set up (no node state in %s)", d)
	}
	self, err := netip.ParseAddr(st.IP)
	if err != nil {
		log.Fatalf("relnet routes check-return: node state: %v", err)
	}
	var others []string
	if run, running, err := agent.ReadStatus(d); err == nil && running && run.Routes != nil {
		others = run.Routes.Return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ok, err := fwd.CheckReturn(ctx, self, host)
	if err != nil {
		log.Fatalf("relnet routes check-return: %v", err)
	}
	if !checkReturnReport(os.Stdout, host, self, lanAddrTowards(host), others, ok) {
		os.Exit(1)
	}
}

var meshRange = netip.MustParsePrefix("100.64.0.0/10")

// lanAddrTowards is this host's address on the way to host (the router's
// LAN address, which the missing routes point at); invalid if unknown. A
// UDP "connection" sends nothing.
func lanAddrTowards(host netip.Addr) netip.Addr {
	c, err := net.Dial("udp4", netip.AddrPortFrom(host, 9).String())
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// checkReturnReport prints the result and reports whether host answered.
// others are the LAN prefixes of other offices this router answers with
// their real source (status routes.return): the LAN needs routes back for
// them too, which cannot be tested from here.
func checkReturnReport(w io.Writer, host, self, lan netip.Addr, others []string, ok bool) bool {
	via := "this router's LAN address"
	if lan.IsValid() {
		via = lan.String()
	}
	if ok {
		fmt.Fprintf(w, "OK: %s answers %s (this router's mesh address) through this router\n", host, self)
	} else {
		fmt.Fprintf(w, "%s does not answer %s through this router: the LAN has no route back to it.\n", host, self)
		fmt.Fprintf(w, "Add this route to the LAN (its gateway, or %s itself):\n", host)
		fmt.Fprintf(w, "  %s via %s\n", meshRange, via)
	}
	if len(others) > 0 {
		if ok {
			fmt.Fprintln(w, "The LAN also needs these routes back (other offices that keep their source; not testable from here):")
		} else {
			fmt.Fprintln(w, "and these (other offices that keep their source; not testable from here):")
		}
		for _, p := range others {
			fmt.Fprintf(w, "  %s via %s\n", strings.TrimSpace(p), via)
		}
	}
	return ok
}

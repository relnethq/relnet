package agent

import (
	"bufio"
	"context"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/fwd"
)

// Return routes glue (M7, stream F; docs/PROTOCOL-M7.md "Rutas de
// vuelta"). translate puts each peer's return_routes in its allowed IPs
// and in desired.Routes (never over a connected network or another peer's
// route: desired.ReturnSkipped); returnRoutesOnMap runs after reconcile
// for what translate cannot do: log what was installed and what was not
// (status.json shows it, returnStatus) and, on a router that keeps the
// real source, check once that its LAN routes the mesh back (Q17).

// returnCheckTimeout bounds the start-up check (3 echoes of 1 s each).
const returnCheckTimeout = 5 * time.Second

// Test seams: the start-up check's probe and the LAN's default gateway.
var (
	checkReturn     fwd.CheckReturnFunc = fwd.CheckReturn
	defaultGateway4                     = procDefaultGateway4
)

// returnRoutesOnMap runs after reconcile (and routesOnMap, which kept
// translate's Return/ReturnSkipped/Site in a.rts).
func (a *agent) returnRoutesOnMap(m *cc.NetMap) {
	if line := returnLog(a.rts.ret, a.rts.retSkipped); line != a.rts.retLogged {
		if line != "" {
			a.logf("relnet: %s", line)
		}
		a.rts.retLogged = line
	}
	a.returnCheckStart()
}

// returnLog is the log line for the return routes ("" = none).
func returnLog(ret, skipped []netip.Prefix) string {
	var parts []string
	if len(ret) > 0 {
		parts = append(parts, "answering LAN sources through their router: "+prefixList(ret))
	}
	if len(skipped) > 0 {
		parts = append(parts, "return routes not installed (over a connected network, relnet's own path or another peer's prefix; those sources fail closed): "+prefixList(skipped))
	}
	return strings.Join(parts, "; ")
}

// returnStatus is Status.routes.{return, return_warnings, site}.
func returnStatus(ret, skipped, site []netip.Prefix) (r, warnings, s []string) {
	for _, p := range ret {
		r = append(r, p.String())
	}
	for _, p := range skipped {
		warnings = append(warnings, p.String()+": not installed (overlaps a connected network, relnet's own path or another peer's prefix); flows from it fail closed")
	}
	for _, p := range site {
		s = append(s, p.String())
	}
	return r, warnings, s
}

// returnCheckStart runs the start-up check once on a router that forwards
// keeping the real source: an echo from its mesh IP to the LAN's default
// gateway (when that gateway is inside one of its routes). Only a log
// line either way; it runs in the background.
func (a *agent) returnCheckStart() {
	r := &a.router
	r.mu.Lock()
	run := r.active && r.up && !r.checkDone && !a.snatRoutes() && len(a.routes4()) > 0
	if run {
		r.checkDone = true
	}
	r.mu.Unlock()
	if !run {
		return
	}
	self, routes := a.id.IP, a.routes4()
	probe, gateway := checkReturn, defaultGateway4
	go func() {
		gw, ok := gateway()
		inside := ok && func() bool {
			for _, p := range routes {
				if p.Contains(gw) {
					return true
				}
			}
			return false
		}()
		if !inside {
			a.logf("relnet: subnet router: keeping the real source; check that the LAN routes 100.64.0.0/10 back to this node with `relnet routes check-return <a LAN host>`")
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), returnCheckTimeout)
		defer cancel()
		ok, err := probe(ctx, self, gw)
		switch {
		case err != nil:
			a.logf("relnet: subnet router: could not check the route back from the LAN (%v); try `relnet routes check-return %s`", err, gw)
		case ok:
			a.logf("relnet: subnet router: the LAN gateway %s answers %s through this node: the route back is in place", gw, self)
		default:
			a.logf("relnet: subnet router: warning: the LAN gateway %s does not answer %s through this node: with -snat-subnet-routes=false the LAN needs the route 100.64.0.0/10 via this node (`relnet routes check-return %s` tells what is missing)", gw, self, gw)
		}
	}()
}

// procDefaultGateway4 reads the IPv4 default route's gateway from
// /proc/net/route (Linux; false elsewhere or without one).
func procDefaultGateway4() (netip.Addr, bool) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}, false
	}
	defer f.Close()
	return parseProcRoute(bufio.NewScanner(f))
}

// parseProcRoute finds the default route (destination and mask 0, flag
// RTF_GATEWAY) in /proc/net/route lines; addresses are little-endian hex.
func parseProcRoute(s *bufio.Scanner) (netip.Addr, bool) {
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		flags, err := hex.DecodeString(f[3])
		if err != nil || len(flags) != 2 || flags[1]&0x2 == 0 { // RTF_GATEWAY
			continue
		}
		gw := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
		if gw.IsUnspecified() {
			continue
		}
		return gw, true
	}
	return netip.Addr{}, false
}

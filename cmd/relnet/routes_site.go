package main

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"

	cc "relnet/internal/controlclient"
)

// errNotYet is what the M8 subcommands answer until their stream lands.
func errNotYet(what, stream string) error {
	return fmt.Errorf("relnet %s: not implemented yet (M8 stream %s)", what, stream)
}

// runRoutesSite is `relnet routes site -network NET <node> <1-4294967295|off>`
// (M8, 4via6): the router's site. It then says what that did to the plain
// addresses of its routes: with a second site nobody serves them.
func runRoutesSite(args []string) {
	fs, c, asJSON, network := routesFlags("site")
	pos := parseInterleaved(fs, args)
	requireNetwork(c, network)
	if len(pos) != 2 {
		fail(fmt.Errorf("usage: relnet routes site -network NET <node> <1-4294967295|off>"))
	}
	site, err := parseSite(pos[1])
	if err != nil {
		fail(err)
	}
	ctx := context.Background()
	id, err := nodeID(ctx, c, *network, pos[0])
	if err != nil {
		fail(err)
	}
	n, err := c.PutNodeRoutes(ctx, *network, id, cc.NodeRoutesUpdate{SiteID: site})
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
	} else if n.Routes.SiteID == nil {
		fmt.Fprintf(os.Stderr, "%s: no site\n", n.Name)
	} else {
		fmt.Fprintf(os.Stderr, "%s: site %d\n", n.Name, *n.Routes.SiteID)
	}
	list, err := c.ListRoutes(ctx, *network)
	if err != nil {
		fail(fmt.Errorf("the site is set, but its routes could not be checked: %w", err))
	}
	printRouteWarnings(os.Stderr, list, n.ID)
}

// parseSite is a site number, or "off" (null) for none.
func parseSite(s string) (cc.Nullable[uint32], error) {
	if s == "off" {
		return cc.Null[uint32](), nil
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
		return cc.Nullable[uint32]{}, fmt.Errorf("invalid site %q (a number from 1 to 4294967295, or off)", s)
	}
	return cc.Some(uint32(n)), nil
}

// printRouteWarnings explains, one line per prefix, the routes of list with
// a warning (only those node offers; "" = any).
func printRouteWarnings(w io.Writer, list []cc.Route, node string) {
	var done []string
	for _, r := range list {
		if r.Warning == nil || (node != "" && r.NodeID != node) || slices.Contains(done, r.Prefix) {
			continue
		}
		done = append(done, r.Prefix)
		if *r.Warning != "routes_overlap_no_site" {
			fmt.Fprintf(w, "warning: %s: %s\n", r.Prefix, *r.Warning)
			continue
		}
		several, served := false, false // several offices; somebody serves the plain prefix
		for _, o := range list {
			if o.Prefix != r.Prefix || !o.Approved {
				continue
			}
			several = several || (o.SiteID == nil) != (r.SiteID == nil) || (o.SiteID != nil && *o.SiteID != *r.SiteID)
			served = served || o.Primary
		}
		if !several || served { // served: the other office's router is disabled
			fmt.Fprintf(w, "warning: %s is offered by several routers without a site: they are taken for high availability. "+
				"If they are different offices, give each one its site (relnet routes site)\n", r.Prefix)
		} else if o := widerRoute(list, r.Prefix); o != nil {
			fmt.Fprintf(w, "warning: %s is in several sites: its normal addresses go to none of them but to %s, which offers %s. "+
				"Use %s@site:N in the ACL\n", r.Prefix, o.Node, o.Prefix, r.Prefix)
		} else {
			fmt.Fprintf(w, "warning: %s is in several sites: nobody serves its normal addresses (M7 agents lose it), even while only one site is up. "+
				"Use %s@site:N in the ACL\n", r.Prefix, r.Prefix)
		}
	}
}

// widerRoute is who gets the normal addresses of prefix when none of the
// offices that offer it does: the most specific route around it that is
// served, exit nodes aside (nil = none).
func widerRoute(list []cc.Route, prefix string) (best *cc.Route) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return nil
	}
	bits := -1
	for i, r := range list {
		q, err := netip.ParsePrefix(r.Prefix)
		if err == nil && r.Primary && !r.ExitNode && q.Bits() < p.Bits() && q.Contains(p.Addr()) && q.Bits() > bits {
			best, bits = &list[i], q.Bits()
		}
	}
	return best
}

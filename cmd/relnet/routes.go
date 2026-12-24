package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	cc "relnet/internal/controlclient"
)

// relnet routes list | approve | unapprove (M5 stream R).
// revoke is an alias of unapprove. approve/unapprove read the node's
// approved prefixes and PUT the union / the difference.
func runRoutes(args []string) {
	if len(args) == 0 {
		fmt.Print(usage)
		os.Exit(2)
	}
	switch args[0] {
	case "list":
		runRoutesList(args[1:])
	case "site": // M8
		runRoutesSite(args[1:])
	case "approve", "unapprove", "revoke":
		runRoutesApprove(args[0], args[1:])
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func routesFlags(name string) (*flag.FlagSet, *cc.Client, *bool, *string) {
	fs := flag.NewFlagSet("routes "+name, flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	return fs, c, asJSON, network
}

func runRoutesList(args []string) {
	fs, c, asJSON, network := routesFlags("list")
	_ = parseInterleaved(fs, args)
	requireNetwork(c, network)
	list, err := c.ListRoutes(context.Background(), *network)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(list)
		return
	}
	// M7: the SNAT column comes from the routers' Node.routes.snat.
	nodes, err := c.ListNodes(context.Background(), *network)
	if err != nil {
		fail(err)
	}
	printRoutesSNAT(os.Stdout, list, routersSNAT(nodes))
}

// routersSNAT is, by node ID, whether each subnet router masquerades its
// routes (Node.routes.snat; null = not reported, which masquerades).
func routersSNAT(nodes []cc.Node) map[string]bool {
	out := map[string]bool{}
	for _, n := range nodes {
		out[n.ID] = n.Routes.SNAT == nil || *n.Routes.SNAT
	}
	return out
}

// printRoutes prints one line per (node, prefix): node, prefix, approved
// or pending, primary / standby / exit, online / offline, approved by,
// (M7) whether the router masquerades it (SNAT: yes, no = the real source
// address in both directions, - = unknown or an exit, which always
// masquerades) and (M6) whether the router lets that LAN into the mesh
// (lan_ingress) and (M8, only if some router has one) its site.
func printRoutes(w io.Writer, list []cc.Route) { printRoutesSNAT(w, list, nil) }

// printRoutesSNAT is printRoutes with snat (routersSNAT) for the SNAT
// column.
func printRoutesSNAT(w io.Writer, list []cc.Route, snat map[string]bool) {
	if len(list) == 0 {
		fmt.Fprintln(w, "no advertised routes")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	sites := ""
	if slices.ContainsFunc(list, func(r cc.Route) bool { return r.SiteID != nil }) {
		sites = "\tSITE"
	}
	fmt.Fprintln(tw, "NODE\tPREFIX\tSTATUS\tROLE\tSTATE\tAPPROVED BY\tSNAT\tLAN INGRESS"+sites)
	for _, r := range list {
		status, role, state, by, masq, lan, site := "pending", "-", "offline", "-", "-", "-", ""
		if m, ok := snat[r.NodeID]; ok && !r.ExitNode {
			masq = "yes"
			if !m {
				masq = "no"
			}
		}
		if r.Approved {
			status = "approved"
			switch {
			case r.Primary && r.ExitNode:
				role = "exit"
			case r.Primary:
				role = "primary"
			case r.Warning != nil && r.SiteID != nil:
				role = "site" // serves @site:N only (or stands by for it)
			default:
				role = "standby"
			}
		}
		if r.Online {
			state = "online"
		}
		if r.ApprovedBy != nil {
			by = *r.ApprovedBy
		}
		if r.LANIngress {
			lan = "yes"
		}
		if r.SiteID != nil {
			site = "\t" + strconv.FormatUint(uint64(*r.SiteID), 10)
		} else if sites != "" {
			site = "\t-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s%s\n", r.Node, r.Prefix, status, role, state, by, masq, lan, site)
	}
	tw.Flush()
	printRouteWarnings(w, list, "") // M8
}

func runRoutesApprove(op string, args []string) {
	fs, c, asJSON, network := routesFlags(op)
	pos := parseInterleaved(fs, args)
	requireNetwork(c, network)
	if len(pos) != 2 {
		fail(fmt.Errorf("usage: relnet routes %s -network NET <node> <prefix>[,<prefix>...]", op))
	}
	ctx := context.Background()
	id, err := nodeID(ctx, c, *network, pos[0])
	if err != nil {
		fail(err)
	}
	n, err := c.GetNode(ctx, *network, id)
	if err != nil {
		fail(err)
	}
	want, err := editApproved(n.Routes, op, pos[1])
	if err != nil {
		fail(err)
	}
	n, err = c.ApproveRoutes(ctx, *network, id, cc.RoutesApproval{Approved: want})
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
		return
	}
	fmt.Fprintf(os.Stderr, "%s: approved %s; primary %s\n", n.Name, listOrNone(n.Routes.Approved), listOrNone(n.Routes.Primary))
}

// editApproved is the approved set after approve (union) or
// unapprove/revoke (difference) of the comma-separated prefixes. approve
// refuses prefixes the node does not advertise (the server would too).
func editApproved(cur cc.NodeRoutes, op, prefixes string) ([]string, error) {
	var ps []string
	for _, s := range strings.Split(prefixes, ",") {
		s = strings.TrimSpace(s)
		switch s {
		case "exit":
			s = "0.0.0.0/0"
		case "exit6": // M6: the IPv6 exit
			s = "::/0"
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("invalid prefix %q (use a.b.c.d/n or an IPv6 prefix, exit for 0.0.0.0/0, exit6 for ::/0)", s)
		}
		ps = append(ps, p.String())
	}
	out := slices.Clone(cur.Approved)
	for _, p := range ps {
		switch op {
		case "approve":
			if !slices.Contains(cur.Advertised, p) {
				return nil, fmt.Errorf("the node does not advertise %s (advertised: %s)", p, listOrNone(cur.Advertised))
			}
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		default:
			if !slices.Contains(out, p) {
				return nil, fmt.Errorf("%s is not approved (approved: %s)", p, listOrNone(cur.Approved))
			}
			out = slices.DeleteFunc(out, func(s string) bool { return s == p })
		}
	}
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	return out, nil
}

func listOrNone(v []string) string {
	if len(v) == 0 {
		return "none"
	}
	return strings.Join(v, ", ")
}

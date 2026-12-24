package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	cc "relnet/internal/controlclient"
)

// relnet nodes rm -network NET <id|name> [-yes] (M6, stream K3): summary
// (routes it is primary for, exit node), y/N confirmation (confirm.go),
// DELETE /v1/networks/{network}/nodes/{id}.
func runNodesRm(args []string) {
	fs := flag.NewFlagSet("nodes rm", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	yes := fs.Bool("yes", false, "do not ask for confirmation (required without a terminal)")
	pos := parseInterleaved(fs, args)
	_ = asJSON // nothing to print on success
	if err := nodesRm(context.Background(), c, *network, pos, *yes, stdPrompt(), os.Stderr); err != nil {
		fail(err)
	}
}

// nodesRm is the command with its client and terminal passed in (tests).
func nodesRm(ctx context.Context, c *cc.Client, network string, pos []string, yes bool, p prompt, stderr io.Writer) error {
	if err := resolveNetwork(ctx, c, &network); err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: relnet nodes rm -network NET <id|name> [-yes]")
	}
	n, err := c.GetNode(ctx, network, pos[0])
	if err != nil {
		return err
	}
	routes, err := c.ListRoutes(ctx, network)
	if err != nil {
		return err
	}
	summary := nodeRmSummary(n, routes)
	if err := p.confirmYN(summary, fmt.Sprintf("delete node %s?", n.Name), yes); err != nil {
		return err
	}
	if err := c.DeleteNode(ctx, network, n.ID); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "deleted node %s (%s)\n", n.Name, n.ID)
	return nil
}

// nodeRmSummary: "node ana-mbp (node_…, 100.64.0.9, of user:ana@x.com)"
// and, per prefix it is primary for, who takes over.
func nodeRmSummary(n *cc.Node, routes []cc.Route) string {
	var b strings.Builder
	what := []string{n.ID, n.IP}
	if n.IP6 != nil {
		what = append(what, *n.IP6)
	}
	if n.Owner != nil {
		what = append(what, "of "+*n.Owner)
	}
	if len(n.Tags) > 0 {
		what = append(what, "tags "+strings.Join(n.Tags, ","))
	}
	if n.Ephemeral {
		what = append(what, "ephemeral")
	}
	fmt.Fprintf(&b, "node %s (%s) will be deleted\n", n.Name, strings.Join(what, ", "))
	primary := slices.Clone(n.Routes.Primary)
	slices.Sort(primary)
	for _, prefix := range primary {
		kind := "primary router for " + prefix
		if prefix == "0.0.0.0/0" || prefix == "::/0" {
			kind = "exit node in use (" + prefix + ")"
		}
		next := "nobody else serves it: it becomes unreachable"
		for _, r := range routes {
			if r.Prefix == prefix && r.NodeID != n.ID && r.Approved && r.Online {
				next = "fails over at once to " + r.Node
				break
			}
		}
		fmt.Fprintf(&b, "  %s: %s\n", kind, next)
	}
	return b.String()
}

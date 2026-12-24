package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	cc "relnet/internal/controlclient"
)

// relnet nodes get -network NET <id|name> (stream D): one
// node as the API returns it, always as JSON (owner, key state and the
// rest); -json is accepted and changes nothing.
func runNodesGet(args []string) {
	fs := flag.NewFlagSet("nodes get", flag.ExitOnError)
	c, _ := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	pos := parseInterleaved(fs, args)
	requireNetwork(c, network)
	if len(pos) != 1 {
		fail(fmt.Errorf("usage: relnet nodes get -network NET <id|name>"))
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
	printJSON(n)
}

// nodeID turns a node name into its ID (IDs pass through).
func nodeID(ctx context.Context, c *cc.Client, network, ref string) (string, error) {
	if strings.HasPrefix(ref, "node_") {
		return ref, nil
	}
	nodes, err := c.ListNodes(ctx, network)
	if err != nil {
		return "", err
	}
	for _, n := range nodes {
		if n.Name == ref {
			return n.ID, nil
		}
	}
	return "", fmt.Errorf("no node named %q in network %s", ref, network)
}

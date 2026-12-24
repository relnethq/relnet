package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	cc "relnet/internal/controlclient"
)

// runNetworkSetPolicy is `relnet network set-policy <name> open|grants`.
func runNetworkSetPolicy(args []string) {
	fs := flag.NewFlagSet("network set-policy", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	pos := parseInterleaved(fs, args)
	if len(pos) != 2 || (pos[1] != "open" && pos[1] != "grants") {
		fail(fmt.Errorf("usage: relnet network set-policy <name> open|grants"))
	}
	n, err := c.UpdateNetwork(context.Background(), pos[0], cc.NetworkUpdate{Policy: pos[1]})
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
		return
	}
	fmt.Fprintf(os.Stderr, "network %s: policy %s\n", n.Name, n.Policy)
}

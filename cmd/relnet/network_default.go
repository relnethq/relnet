package main

import (
	"context"
	"fmt"
	"strings"

	cc "relnet/internal/controlclient"
)

// 4.4 (U1): a server runs one network, so -network (or RELNET_NETWORK)
// is optional: without it, commands use the only network the server
// lists to this token.

// resolveNetwork fills *network, when empty, with the server's only network.
func resolveNetwork(ctx context.Context, c *cc.Client, network *string) error {
	if *network != "" {
		return nil
	}
	nets, err := c.ListNetworks(ctx)
	if err != nil {
		return fmt.Errorf("no -network given and the server's networks could not be listed: %w", err)
	}
	switch len(nets) {
	case 0:
		return fmt.Errorf("this server has no network yet: create one with relnet network create <name>")
	case 1:
		*network = nets[0].Name
		return nil
	}
	names := make([]string, len(nets))
	for i, n := range nets {
		names[i] = n.Name
	}
	return fmt.Errorf("-network is required: this server has %d networks (%s); pass -network NET or set RELNET_NETWORK",
		len(nets), strings.Join(names, ", "))
}

// requireNetwork is resolveNetwork for commands that end on an error.
func requireNetwork(c *cc.Client, network *string) {
	if err := resolveNetwork(context.Background(), c, network); err != nil {
		fail(err)
	}
}

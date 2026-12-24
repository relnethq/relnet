package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	cc "relnet/internal/controlclient"
)

// relnet network rm <name> [-yes] (M6, stream K3): summary of what goes
// (nodes, keys, tokens, webhooks), confirmation by typing the name
// (confirm.go), DELETE /v1/networks/{network}.
func runNetworkRm(args []string) {
	fs := flag.NewFlagSet("network rm", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	yes := fs.Bool("yes", false, "do not ask for confirmation (required without a terminal)")
	pos := parseInterleaved(fs, args)
	_ = asJSON // nothing to print on success
	if err := networkRm(context.Background(), c, pos, *yes, stdPrompt(), os.Stderr); err != nil {
		fail(err)
	}
}

// networkRm is the command with its client and terminal passed in (tests).
func networkRm(ctx context.Context, c *cc.Client, pos []string, yes bool, p prompt, stderr io.Writer) error {
	if len(pos) != 1 {
		return errors.New("usage: relnet network rm <name> [-yes]")
	}
	n, err := c.GetNetwork(ctx, pos[0])
	if err != nil {
		return err
	}
	summary, err := networkRmSummary(ctx, c, n)
	if err != nil {
		return err
	}
	if err := p.confirmName(summary, "network", n.Name, yes); err != nil {
		return err
	}
	if err := c.DeleteNetwork(ctx, n.ID); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "deleted network %s (%s)\n", n.Name, n.ID)
	return nil
}

// networkRmSummary counts what goes with the network. A count this token
// cannot read is shown as "?" rather than failing.
func networkRmSummary(ctx context.Context, c *cc.Client, n *cc.Network) (string, error) {
	nodes, err := c.ListNodes(ctx, n.ID)
	if err != nil {
		return "", err
	}
	count := func(k int, err error) string {
		if err != nil {
			return "?"
		}
		return fmt.Sprint(k)
	}
	keys, kerr := c.ListAuthKeys(ctx, n.ID)
	activeKeys := 0
	for _, k := range keys {
		if k.Status == "active" {
			activeKeys++
		}
	}
	toks, terr := c.ListAPITokens(ctx)
	netToks := 0
	for _, t := range toks {
		if t.NetworkID != nil && *t.NetworkID == n.ID {
			netToks++
		}
	}
	hooks, herr := c.ListWebhooks(ctx, n.ID)
	grants, gerr := c.ListAccess(ctx, n.ID, "active", "")
	routers := 0
	for _, x := range nodes {
		if len(x.Routes.Primary) > 0 {
			routers++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "network %s (%s, %s) will be deleted with everything in it:\n", n.Name, n.ID, n.CIDR)
	fmt.Fprintf(&b, "  %d node(s)", len(nodes))
	if routers > 0 {
		fmt.Fprintf(&b, ", %d of them routers or exit nodes in use", routers)
	}
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "  %s auth key(s) (%s active)\n", count(len(keys), kerr), count(activeKeys, kerr))
	fmt.Fprintf(&b, "  %s API token(s) of the network\n", count(netToks, terr))
	fmt.Fprintf(&b, "  %s webhook(s)\n", count(len(hooks), herr))
	fmt.Fprintf(&b, "  %s active access grant(s), its ACL and DNS settings\n", count(len(grants), gerr))
	return b.String(), nil
}

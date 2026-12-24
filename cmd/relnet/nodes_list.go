package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	cc "relnet/internal/controlclient"
)

// runNodesList is `relnet nodes list` (moved out of control.go in M7 F0;
// stream I adds VERSION, OS, MANAGED BY and KEY EXPIRES).
func runNodesList(args []string) {
	fs := flag.NewFlagSet("nodes list", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	_ = fs.Parse(args)
	requireNetwork(c, network)
	nodes, err := c.ListNodes(context.Background(), *network)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(nodes)
		return
	}
	printNodes(os.Stdout, nodes)
}

// printNodes is the table of `relnet nodes list`. VERSION, OS and MANAGED
// BY are what the control knows ("-" = not reported or unknown); the
// version is followed by "(update available)" when the control says so.
// KEY EXPIRES is when the node key expires ("never" without expiry,
// "(expired)" once past it). UPDATE (M8) is the agent's update (updateText).
func printNodes(w io.Writer, nodes []cc.Node) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tIP\tTAGS\tVERSION\tOS\tMANAGED BY\tLAST SEEN\tEXPIRES\tKEY EXPIRES\tSTATE\tUPDATE")
	for _, n := range nodes {
		exp := "-"
		if n.ExpiresAt != nil {
			exp = n.ExpiresAt.Format(time.RFC3339)
		}
		if n.Ephemeral {
			exp += " (ephemeral)"
		}
		ver := orDash(n.AgentVersion)
		if n.UpdateAvailable {
			ver += " (update available)"
		}
		keyExp := "never"
		if n.KeyExpiresAt != nil {
			keyExp = n.KeyExpiresAt.Format(time.RFC3339)
		}
		if n.KeyStatus == "expired" {
			keyExp += " (expired)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", n.ID, n.Name, n.IP, strings.Join(n.Tags, ","),
			ver, orDash(n.OS), orDash(n.ManagedBy), n.LastSeenAt.Format(time.RFC3339), exp, keyExp, nodeState(&n), updateText(&n))
	}
	tw.Flush()
}

// orDash is *s, or "-" when nil or empty.
func orDash(s *string) string {
	if s == nil || *s == "" {
		return "-"
	}
	return *s
}

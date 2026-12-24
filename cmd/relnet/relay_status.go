package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	cc "relnet/internal/controlclient"
)

// relnet server relay (M6, stream M3): GET /v1/server/relay — the relay
// mode (leader|mesh), this instance's connections and its links to the
// other instances.
func runServerRelay(args []string) {
	const usage = "usage: relnet server relay [-api URL] [-api-token T] [-json]"
	fs := flag.NewFlagSet("server relay", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	if len(parseInterleaved(fs, args)) != 0 {
		fail(errors.New(usage))
	}
	st, err := c.RelayStatus(context.Background())
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(st)
		return
	}
	printRelayStatus(os.Stdout, st, time.Now())
}

// printRelayStatus writes the mode, one line per instance and, below the
// instance that answered, its links.
func printRelayStatus(w io.Writer, st *cc.RelayStatus, now time.Time) {
	fmt.Fprintf(w, "mode: %s\n", st.Mode)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "INSTANCE\tCONNS\tLINKS")
	for _, in := range st.Instances {
		up := 0
		for _, l := range in.Links {
			if l.Up {
				up++
			}
		}
		links := "-"
		if len(in.Links) > 0 {
			links = fmt.Sprintf("%d/%d up", up, len(in.Links))
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\n", in.ID, in.Conns, links)
	}
	tw.Flush()
	for _, in := range st.Instances {
		if len(in.Links) == 0 {
			continue
		}
		fmt.Fprintf(w, "\nlinks of %s:\n", in.ID)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PEER\tUP\tSINCE\tRTT\tTX\tRX\tDROPS")
		for _, l := range in.Links {
			up, since, rtt := "no", "-", "-"
			if l.Up {
				up = "yes"
			}
			if l.Since != nil {
				since = ago(now, *l.Since) + " ago"
			}
			if l.RTTMs != nil {
				rtt = fmt.Sprintf("%.2fms", *l.RTTMs)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%d\n", l.Peer, up, since, rtt, l.Tx, l.Rx, l.Drops)
		}
		tw.Flush()
	}
}

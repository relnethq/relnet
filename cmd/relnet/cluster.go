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

// relnet server instances (M5 stream H): the control instances sharing the
// database, seen in the last minute (server-scoped token). With SQLite
// there is one, the leader.
func runServerInstances(args []string) {
	const usage = "usage: relnet server instances [-api URL] [-api-token T] [-json]"
	fs := flag.NewFlagSet("server instances", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	if len(parseInterleaved(fs, args)) != 0 {
		fail(errors.New(usage))
	}
	is, err := c.ListInstances(context.Background())
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(is)
		return
	}
	printInstances(os.Stdout, is, time.Now())
}

// printInstances writes the instance table: the leader is marked, times
// are relative to now.
func printInstances(w io.Writer, is []cc.Instance, now time.Time) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tLEADER\tVERSION\tSCHEMA\tURL\tUP\tSEEN")
	for _, in := range is {
		leader, url := "", in.URL
		if in.Leader {
			leader = "yes"
		}
		if url == "" {
			url = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\tv%d\t%s\t%s\t%s ago\n", in.ID, leader, in.Version, in.Schema, url,
			ago(now, in.StartedAt), ago(now, in.SeenAt))
	}
	tw.Flush()
}

// ago is now - t, rounded to what a person reads (s, m, h, d).
func ago(now, t time.Time) string {
	d := max(now.Sub(t), 0)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	cc "relnet/internal/controlclient"
)

// relnet events [-network NET] [-type T[,T...]] [-f]
//
// Prints the retained events oldest first; with -f keeps following the log
// (long-poll). -json prints one event per line (NDJSON).
func runEvents(args []string) {
	fs := flag.NewFlagSet("events", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "only this network (RELNET_NETWORK); network-scoped tokens only see their own")
	types := fs.String("type", "", "comma-separated event types (default all)")
	follow := fs.Bool("f", false, "keep following new events")
	if pos := parseInterleaved(fs, args); len(pos) > 0 {
		fail(fmt.Errorf("usage: relnet events [-network NET] [-type T[,T...]] [-f]"))
	}
	q := cc.EventsQuery{Network: *network, Limit: 200}
	if *types != "" {
		q.Types = strings.Split(*types, ",")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	backoff := time.Second
	for {
		l, err := c.Events(ctx, q)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			var ae *cc.Error
			if !*follow || (errors.As(err, &ae) && ae.Status < 500) {
				fail(err)
			}
			log.Printf("events: %v (retrying in %s)", err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		for _, ev := range l.Data {
			if *asJSON {
				_ = enc.Encode(ev)
			} else {
				fmt.Println(formatEvent(ev))
			}
		}
		q.Cursor = l.NextCursor
		if len(l.Data) < q.Limit && !*follow {
			return
		}
		if *follow {
			q.Wait = 30 * time.Second
		}
	}
}

// formatEvent renders an event as one human-readable line.
func formatEvent(ev cc.Event) string {
	var d map[string]any
	_ = json.Unmarshal(ev.Data, &d)
	str := func(k string) string {
		if v, ok := d[k].(string); ok {
			return v
		}
		return ""
	}
	var what string
	switch {
	case strings.HasPrefix(ev.Type, "network."):
		what = str("name") + " policy=" + str("policy")
	case strings.HasPrefix(ev.Type, "node."):
		what = str("name") + " " + str("ip") + " " + str("id")
		if r := str("reason"); r != "" {
			what += " reason=" + r
		}
	case strings.HasPrefix(ev.Type, "access."):
		ports := ""
		if ps, ok := d["ports"].([]any); ok {
			var s []string
			for _, p := range ps {
				s = append(s, fmt.Sprint(p))
			}
			ports = ":" + strings.Join(s, ",")
		}
		what = fmt.Sprintf("%s %s -> %s%s", str("id"), str("subject"), str("target"), ports)
	case ev.Type == "webhook.test":
		what = str("webhook_id")
	default:
		what = str("id")
	}
	network := "-"
	if ev.NetworkID != nil {
		network = *ev.NetworkID
	}
	return fmt.Sprintf("%s  %-6d %-17s %s  %s", ev.CreatedAt.Format(time.RFC3339), ev.Seq, ev.Type, network, strings.TrimSpace(what))
}

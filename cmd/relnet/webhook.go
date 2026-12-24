package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	cc "relnet/internal/controlclient"
)

const webhookUsage = `usage:
  relnet webhook create -network NET -url URL [-events T[,T...]] [-description D] [-disabled]
  relnet webhook list -network NET
  relnet webhook get|enable|disable|delete|test|deliveries -network NET <id>`

// relnet webhook create | list | get | enable | disable | delete | test | deliveries
func runWebhook(args []string) {
	if len(args) == 0 {
		fail(fmt.Errorf("%s", webhookUsage))
	}
	cmd := args[0]
	fs := flag.NewFlagSet("webhook "+cmd, flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	var (
		url, events, desc *string
		disabled          *bool
	)
	if cmd == "create" {
		url = fs.String("url", "", "http(s) endpoint receiving the events")
		events = fs.String("events", "", "comma-separated event types (default all)")
		desc = fs.String("description", "", "free text")
		disabled = fs.Bool("disabled", false, "create it disabled")
	}
	pos := parseInterleaved(fs, args[1:])
	requireNetwork(c, network)
	ctx := context.Background()
	id := func() string {
		if len(pos) != 1 {
			fail(fmt.Errorf("%s", webhookUsage))
		}
		return pos[0]
	}
	out := func(v any, human func()) {
		if *asJSON {
			printJSON(v)
		} else {
			human()
		}
	}

	switch cmd {
	case "create":
		if len(pos) != 0 || *url == "" {
			fail(fmt.Errorf("%s", webhookUsage))
		}
		req := cc.WebhookCreate{URL: *url, Description: *desc}
		if *events != "" {
			req.EventTypes = strings.Split(*events, ",")
		}
		if *disabled {
			req.Enabled = new(false)
		}
		w, err := c.CreateWebhook(ctx, *network, req)
		if err != nil {
			fail(err)
		}
		out(w, func() {
			fmt.Fprintf(os.Stderr, "webhook %s -> %s (%s); signing secret, shown only once:\n", w.ID, w.URL, w.Status)
			fmt.Println(w.Secret)
		})
	case "list":
		if len(pos) != 0 {
			fail(fmt.Errorf("%s", webhookUsage))
		}
		ws, err := c.ListWebhooks(ctx, *network)
		if err != nil {
			fail(err)
		}
		out(ws, func() {
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tURL\tSTATUS\tEVENTS\tLAST DELIVERY\tLAST ERROR")
			for _, w := range ws {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", w.ID, w.URL, w.Status, eventsCol(w.EventTypes),
					timeOr(w.LastDeliveryAt), strOr(w.LastError))
			}
			tw.Flush()
		})
	case "get", "enable", "disable":
		var (
			w   *cc.Webhook
			err error
		)
		if cmd == "get" {
			w, err = c.GetWebhook(ctx, *network, id())
		} else {
			w, err = c.UpdateWebhook(ctx, *network, id(), cc.WebhookUpdate{Enabled: new(cmd == "enable")})
		}
		if err != nil {
			fail(err)
		}
		out(w, func() { printWebhook(w) })
	case "delete":
		if err := c.DeleteWebhook(ctx, *network, id()); err != nil {
			fail(err)
		}
		fmt.Fprintf(os.Stderr, "deleted webhook %s\n", pos[0])
	case "test":
		ev, err := c.TestWebhook(ctx, *network, id())
		if err != nil {
			fail(err)
		}
		out(ev, func() {
			fmt.Printf("enqueued %s %s; see `relnet webhook deliveries -network %s %s`\n", ev.Type, ev.ID, *network, pos[0])
		})
	case "deliveries":
		ds, err := c.Deliveries(ctx, *network, id())
		if err != nil {
			fail(err)
		}
		out(ds, func() {
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "AT\tEVENT\tATTEMPT\tSTATUS\tDURATION\tERROR")
			for _, d := range ds {
				status := "-"
				if d.StatusCode != nil {
					status = fmt.Sprint(*d.StatusCode)
				}
				fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%dms\t%s\n", d.CreatedAt.Format(time.RFC3339), d.EventID, d.Attempt,
					status, d.DurationMS, strOr(d.Error))
			}
			tw.Flush()
		})
	default:
		fail(fmt.Errorf("%s", webhookUsage))
	}
}

func printWebhook(w *cc.Webhook) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "id\t%s\nnetwork\t%s\nurl\t%s\ndescription\t%s\nevents\t%s\nenabled\t%v\nstatus\t%s\nlast delivery\t%s\nlast error\t%s\ncreated\t%s\n",
		w.ID, w.NetworkID, w.URL, w.Description, eventsCol(w.EventTypes), w.Enabled, w.Status,
		timeOr(w.LastDeliveryAt), strOr(w.LastError), w.CreatedAt.Format(time.RFC3339))
	tw.Flush()
}

func eventsCol(types []string) string {
	if len(types) == 0 {
		return "all"
	}
	return strings.Join(types, ",")
}

func timeOr(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Format(time.RFC3339)
}

func strOr(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}

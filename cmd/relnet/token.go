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

// relnet token list|create|revoke (M6, stream K2); args[0] is the
// subcommand. token rotate stays in keyrot.go.
func runTokenM6(args []string) {
	fs := flag.NewFlagSet("token "+args[0], flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	o := tokenOpts{sub: args[0]}
	if o.sub == "create" {
		fs.StringVar(&o.req.Network, "network", "", "network ID or name (default: a server-scoped token)")
		fs.StringVar(&o.req.Subject, "subject", "", "agent:<name>: an agent token, which can only ask for access for that identity (needs -network)")
		fs.StringVar(&o.req.TTL, "ttl", "", "validity, e.g. 30d (default: never expires)")
		fs.StringVar(&o.req.Description, "description", "", "free text")
	}
	o.pos = parseInterleaved(fs, args[1:])
	o.json = *asJSON
	if err := tokenCmd(context.Background(), c, o, os.Stdout, os.Stderr); err != nil {
		fail(err)
	}
}

type tokenOpts struct {
	sub  string
	req  cc.APITokenCreate
	pos  []string
	json bool
}

// tokenCmd is the command with its client and output passed in (tests).
func tokenCmd(ctx context.Context, c *cc.Client, o tokenOpts, stdout, stderr io.Writer) error {
	switch o.sub {
	case "list":
		if len(o.pos) != 0 {
			return errors.New("usage: relnet token list")
		}
		toks, err := c.ListAPITokens(ctx)
		if err != nil {
			return err
		}
		for i := range toks {
			toks[i].Token = "" // secrets are shown once, at create/rotate
		}
		if o.json {
			return writeJSON(stdout, toks)
		}
		// Network names when this token may list them; IDs otherwise.
		names := map[string]string{}
		if nets, err := c.ListNetworks(ctx); err == nil {
			for _, n := range nets {
				names[n.ID] = n.Name
			}
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNETWORK\tUSER\tSUBJECT\tDESCRIPTION\tEXPIRES\tLAST USED")
		for _, t := range toks {
			network := "(server)"
			if t.NetworkID != nil {
				network = *t.NetworkID
				if n := names[network]; n != "" {
					network = n
				}
			}
			user := "-"
			if t.UserID != nil {
				user = *t.UserID
			}
			subject := "-"
			if t.Subject != nil {
				subject = *t.Subject
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, network, user, subject, dash(t.Description),
				tokTime(t.ExpiresAt, "never"), tokTime(t.LastUsedAt, "never"))
		}
		return tw.Flush()
	case "create":
		if len(o.pos) != 0 {
			return errors.New("usage: relnet token create [-network NET [-subject agent:NAME]] [-ttl D] [-description D]")
		}
		t, err := c.CreateAPIToken(ctx, o.req)
		if err != nil {
			return err
		}
		if o.json {
			return writeJSON(stdout, t) // the secret, this once
		}
		scope := "server-scoped"
		if o.req.Network != "" {
			scope = "scoped to network " + o.req.Network
		}
		if o.req.Subject != "" {
			scope += ", only asks for access as " + o.req.Subject
		}
		fmt.Fprintf(stderr, "created API token %s (%s), expires %s; the secret is shown only once:\n",
			t.ID, scope, tokTime(t.ExpiresAt, "never"))
		fmt.Fprintln(stdout, t.Token)
		return nil
	case "revoke":
		if len(o.pos) != 1 {
			return errors.New("usage: relnet token revoke <id>")
		}
		if err := c.RevokeAPIToken(ctx, o.pos[0]); err != nil {
			return err
		}
		if !o.json {
			fmt.Fprintf(stderr, "revoked API token %s\n", o.pos[0])
		}
		return nil
	}
	return fmt.Errorf("unknown subcommand %q", o.sub)
}

func tokTime(t *time.Time, none string) string {
	if t == nil {
		return none
	}
	return t.Format(time.RFC3339)
}

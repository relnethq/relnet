package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	cc "relnet/internal/controlclient"
)

// relnet authkey list|get|revoke|rotate (M6, stream K1); args[0] is the
// subcommand. authkey create stays in control.go.
func runAuthKeyM6(args []string) {
	fs := flag.NewFlagSet("authkey "+args[0], flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	o := authKeyOpts{sub: args[0]}
	fs.StringVar(&o.network, "network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	if o.sub == "rotate" {
		fs.StringVar(&o.grace, "grace", "", "how long the old key keeps working (default 0s: it stops at once)")
		fs.StringVar(&o.ttl, "ttl", "", "validity of the new key (default the old key's validity, at most 90d)")
	}
	o.pos = parseInterleaved(fs, args[1:])
	o.json = *asJSON
	if err := authKeyCmd(context.Background(), c, o, os.Stdout, os.Stderr); err != nil {
		fail(err)
	}
}

type authKeyOpts struct {
	sub, network, grace, ttl string
	pos                      []string
	json                     bool
}

// authKeyCmd is the command with its client and output passed in (tests).
func authKeyCmd(ctx context.Context, c *cc.Client, o authKeyOpts, stdout, stderr io.Writer) error {
	if err := resolveNetwork(ctx, c, &o.network); err != nil {
		return err
	}
	if o.sub == "list" {
		if len(o.pos) != 0 {
			return errors.New("usage: relnet authkey list -network NET")
		}
		keys, err := c.ListAuthKeys(ctx, o.network)
		if err != nil {
			return err
		}
		for i := range keys {
			keys[i].Key = "" // secrets are shown once, at create/rotate
		}
		if o.json {
			return writeJSON(stdout, keys)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tDESCRIPTION\tKIND\tTAGS\tUSES\tSTATUS\tEXPIRES")
		for _, k := range keys {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", k.ID, dash(k.Description), authKeyKind(&k),
				dash(strings.Join(k.Tags, ",")), k.Uses, k.Status, k.ExpiresAt.Format(time.RFC3339))
		}
		return tw.Flush()
	}
	if len(o.pos) != 1 {
		extra := ""
		if o.sub == "rotate" {
			extra = " [-grace 0s] [-ttl D]"
		}
		return fmt.Errorf("usage: relnet authkey %s -network NET <id>%s", o.sub, extra)
	}
	id := o.pos[0]
	switch o.sub {
	case "get":
		k, err := c.GetAuthKey(ctx, o.network, id)
		if err != nil {
			return err
		}
		k.Key = ""
		if o.json {
			return writeJSON(stdout, k)
		}
		nodeTTL := "-"
		if k.NodeTTL != nil {
			nodeTTL = *k.NodeTTL
		}
		revoked := "-"
		if k.RevokedAt != nil {
			revoked = k.RevokedAt.Format(time.RFC3339)
		}
		used := "-"
		if k.LastUsedAt != nil {
			used = k.LastUsedAt.Format(time.RFC3339)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		for _, row := range [][2]string{
			{"id", k.ID}, {"network", k.NetworkID}, {"description", dash(k.Description)},
			{"kind", authKeyKind(k)}, {"tags", dash(strings.Join(k.Tags, ","))}, {"node ttl", nodeTTL},
			{"uses", fmt.Sprint(k.Uses)}, {"last used", used}, {"status", k.Status}, {"created", k.CreatedAt.Format(time.RFC3339)},
			{"expires", k.ExpiresAt.Format(time.RFC3339)}, {"revoked", revoked},
		} {
			fmt.Fprintf(tw, "%s\t%s\n", row[0], row[1])
		}
		return tw.Flush()
	case "revoke":
		if err := c.RevokeAuthKey(ctx, o.network, id); err != nil {
			return err
		}
		if !o.json {
			fmt.Fprintf(stderr, "revoked auth key %s\n", id)
		}
		return nil
	case "rotate":
		k, err := c.RotateAuthKey(ctx, o.network, id, cc.AuthKeyRotate{Grace: o.grace, TTL: o.ttl})
		if err != nil {
			return err
		}
		if o.json {
			return writeJSON(stdout, k) // the new secret, this once
		}
		old := "stops working now"
		if o.grace != "" && strings.Trim(o.grace, "0smhd") != "" {
			old = "keeps working for " + o.grace
		}
		fmt.Fprintf(stderr, "rotated auth key %s → %s (%s), expires %s; the old key %s\n",
			id, k.ID, authKeyKind(k), k.ExpiresAt.Format(time.RFC3339), old)
		fmt.Fprintln(stdout, k.Key)
		return nil
	}
	return fmt.Errorf("unknown subcommand %q", o.sub)
}

func authKeyKind(k *cc.AuthKey) string {
	kind := "single-use"
	if k.Reusable {
		kind = "reusable"
	}
	if k.Ephemeral {
		kind += ", ephemeral"
	}
	return kind
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

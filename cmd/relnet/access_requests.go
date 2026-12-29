package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	cc "relnet/internal/controlclient"
)

// relnet access request | requests | approve | deny: asking for
// temporary access, and deciding.
func runAccessRequests(args []string) {
	o := accessReqOpts{sub: args[0]}
	fs, c, asJSON, network := accessFlags(o.sub)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s\n", accessReqUsage[o.sub])
		fs.PrintDefaults()
	}
	switch o.sub {
	case "request":
		fs.StringVar(&o.target, "target", "", "node:<name>, tag:<tag>, host:<name> (an ACL host) or cidr:<prefix> (behind a subnet router)")
		fs.StringVar(&o.ports, "ports", "", "comma-separated ports (TCP and UDP)")
		fs.StringVar(&o.ttl, "ttl", "", "how long, counted from the approval, e.g. 30m or 1h (server default 1h, max 90d)")
		fs.StringVar(&o.reason, "reason", "", "why, for whoever decides (at most 200 characters)")
	case "requests":
		fs.StringVar(&o.status, "status", "", "pending, approved, denied, cancelled or expired")
		fs.BoolVar(&o.mine, "mine", false, "only the requests of the agent token in use")
	case "approve":
		fs.StringVar(&o.ports, "ports", "", "give only these of the ports asked for, comma-separated")
		fs.StringVar(&o.ttl, "ttl", "", "give it for less time than asked for, e.g. 30m")
	case "deny":
		fs.StringVar(&o.reason, "reason", "", "why, for whoever asked (at most 200 characters)")
	}
	o.pos = parseInterleaved(fs, args[1:])
	if o.sub != "request" && !o.mine { // an agent token cannot list networks
		requireNetwork(c, network)
	}
	o.network, o.json = *network, *asJSON
	fs.Visit(func(f *flag.Flag) { o.portsSet = o.portsSet || f.Name == "ports" })
	if err := accessReqCmd(context.Background(), c, o, os.Stdout, os.Stderr); err != nil {
		fail(err)
	}
}

var accessReqUsage = map[string]string{
	"request":  "relnet access request [-network NET] -target T -ports P[,P...] -reason R [-ttl 1h]",
	"requests": "relnet access requests [-network NET] [-status S] [-mine]",
	"approve":  "relnet access approve -network NET <id> [-ports P[,P...]] [-ttl D]",
	"deny":     "relnet access deny -network NET <id> [-reason R]",
}

type accessReqOpts struct {
	sub, network                       string
	target, ports, ttl, reason, status string
	portsSet, mine, json               bool
	pos                                []string
}

// accessReqCmd is the command with its client and output passed in (tests).
func accessReqCmd(ctx context.Context, c *cc.Client, o accessReqOpts, stdout, stderr io.Writer) error {
	args := 0
	if o.sub == "approve" || o.sub == "deny" {
		args = 1
	}
	if len(o.pos) != args {
		return errors.New("usage: " + accessReqUsage[o.sub])
	}
	var ports []int
	if o.ports != "" || o.portsSet { // approve -ports "" must not give them all
		var err error
		if ports, err = parsePorts(o.ports); err != nil {
			return err
		}
	}
	switch o.sub {
	case "request":
		if o.target == "" || len(ports) == 0 || o.reason == "" {
			return errors.New("-target, -ports and -reason are required")
		}
		r, err := c.CreateAccessRequest(ctx, cc.AccessRequestCreate{Network: o.network, Target: o.target, Ports: ports, TTL: o.ttl, Reason: o.reason})
		if err != nil {
			return ownRequestsError(err)
		}
		if o.json {
			return writeJSON(stdout, r)
		}
		fmt.Fprintln(stderr, accessReqLine(r))
		fmt.Fprintln(stdout, r.ID)
		return nil
	case "requests":
		var list []cc.AccessRequest
		var err error
		if o.mine {
			list, err = c.ListMyAccessRequests(ctx, o.status)
			err = ownRequestsError(err)
		} else {
			list, err = c.ListAccessRequests(ctx, o.network, o.status)
		}
		if err != nil {
			return err
		}
		if o.json {
			return writeJSON(stdout, list)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSUBJECT\tTARGET\tPORTS\tTTL\tSTATUS\tCREATED\tDECIDED BY\tREASON")
		for _, r := range list {
			by := "-"
			if r.DecidedBy != nil {
				by = *r.DecidedBy
			}
			// Quoted: the reason is anybody's text, and may carry escape
			// sequences for the terminal.
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Subject, r.Target, joinInts(r.Ports), r.TTL, r.Status,
				r.CreatedAt.Format(time.RFC3339), by, strconv.Quote(r.Reason))
		}
		return tw.Flush()
	}
	var r *cc.AccessRequest
	var err error
	if o.sub == "approve" {
		r, err = c.ApproveAccessRequest(ctx, o.network, o.pos[0], cc.AccessRequestApprove{Ports: ports, TTL: o.ttl})
	} else {
		r, err = c.DenyAccessRequest(ctx, o.network, o.pos[0], cc.AccessRequestDeny{Reason: o.reason})
	}
	if err != nil {
		return err
	}
	if o.json {
		return writeJSON(stdout, r)
	}
	fmt.Fprintln(stderr, accessReqLine(r))
	return nil
}

// ownRequestsError explains the 403 of a credential that is nobody who may
// ask: people only have one that does in the panel, their session.
func ownRequestsError(err error) error {
	var e *cc.Error
	if errors.As(err, &e) && e.Status == http.StatusForbidden {
		return fmt.Errorf("this needs an agent token in RELNET_API_TOKEN (relnet token create -network NET -subject agent:<name>); "+
			"people ask for access in the web panel, in My access: %w", err)
	}
	return err
}

// accessReqLine says what became of a request, with what was given once it
// is approved.
func accessReqLine(r *cc.AccessRequest) string {
	ports, until := r.Ports, "for "+r.TTL
	if r.Access != nil {
		ports, until = r.Access.Ports, "until "+r.Access.ExpiresAt.Format(time.RFC3339)+" ("+r.Access.ID+")"
	}
	return fmt.Sprintf("%s %s: %s -> %s ports %s, %s", r.Status, r.ID, r.Subject, r.Target, joinInts(ports), until)
}

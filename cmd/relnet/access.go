package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	cc "relnet/internal/controlclient"
)

// runAccess is `relnet access create | list | revoke | check`, and those of
// access requests (access_requests.go).
func runAccess(args []string) {
	if len(args) == 0 {
		fmt.Print(usage)
		os.Exit(2)
	}
	switch args[0] {
	case "create":
		runAccessCreate(args[1:])
	case "list":
		runAccessList(args[1:])
	case "revoke":
		runAccessRevoke(args[1:])
	case "check":
		runAccessCheck(args[1:])
	case "request", "requests", "approve", "deny":
		runAccessRequests(args)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

// accessFlags adds the API and -network flags.
func accessFlags(name string) (*flag.FlagSet, *cc.Client, *bool, *string) {
	fs := flag.NewFlagSet("access "+name, flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	return fs, c, asJSON, network
}

// parsePorts parses "5432" or "80,443".
func parsePorts(s string) ([]int, error) {
	var out []int
	for _, p := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		out = append(out, n)
	}
	return out, nil
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ",")
}

func printWarnings(ws []cc.Warning) {
	for _, w := range ws {
		fmt.Fprintf(os.Stderr, "warning (%s): %s\n", w.Code, w.Message)
	}
}

func runAccessCreate(args []string) {
	fs, c, asJSON, network := accessFlags("create")
	var req cc.AccessCreate
	fs.StringVar(&req.Subject, "subject", "", "who gets access: node:<name>, tag:<tag>, user:<email> or an identity such as agent:deploy-bot")
	fs.StringVar(&req.Target, "target", "", "node:<name>, tag:<tag>, host:<name> (an ACL host) or cidr:<prefix> (behind a subnet router)")
	ports := fs.String("ports", "", "comma-separated ports (TCP and UDP)")
	fs.StringVar(&req.TTL, "ttl", "", "lifetime, e.g. 30m or 1h (server default 1h, max 90d)")
	fs.StringVar(&req.Description, "description", "", "free text")
	_ = fs.Parse(args)
	requireNetwork(c, network)
	if req.Subject == "" || req.Target == "" || *ports == "" {
		fail(fmt.Errorf("-subject, -target and -ports are required"))
	}
	var err error
	if req.Ports, err = parsePorts(*ports); err != nil {
		fail(err)
	}
	a, err := c.CreateAccess(context.Background(), *network, req)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(a)
		return
	}
	fmt.Fprintf(os.Stderr, "access %s: %s -> %s ports %s, expires %s\n", a.ID, a.Subject, a.Target,
		joinInts(a.Ports), a.ExpiresAt.Format(time.RFC3339))
	if a.Address != nil {
		fmt.Fprintf(os.Stderr, "address: %s\n", *a.Address)
	}
	if len(a.TargetIPs) > 0 {
		fmt.Fprintf(os.Stderr, "target IPs: %s\n", strings.Join(a.TargetIPs, ", "))
	}
	printWarnings(a.Warnings)
	if a.JoinKey != "" {
		fmt.Fprintln(os.Stderr, "join key (shown once; use it as RELNET_AUTH_KEY for relnet up):")
		fmt.Println(a.JoinKey)
		return
	}
	fmt.Println(a.ID)
}

func runAccessList(args []string) {
	fs, c, asJSON, network := accessFlags("list")
	status := fs.String("status", "", "active, expired or revoked")
	subject := fs.String("subject", "", "only grants for this subject")
	_ = fs.Parse(args)
	requireNetwork(c, network)
	list, err := c.ListAccess(context.Background(), *network, *status, *subject)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(list)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSUBJECT\tTARGET\tPORTS\tSTATUS\tEXPIRES\tNOTES")
	for _, a := range list {
		var notes []string
		if a.Status == "active" && !a.Effective {
			notes = append(notes, "not enforced (open network)")
		}
		if a.SubjectNodeID != nil {
			notes = append(notes, "joined as "+*a.SubjectNodeID)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, a.Subject, a.Target, joinInts(a.Ports), a.Status,
			a.ExpiresAt.Format(time.RFC3339), strings.Join(notes, "; "))
	}
	tw.Flush()
}

func runAccessRevoke(args []string) {
	fs, c, _, network := accessFlags("revoke")
	pos := parseInterleaved(fs, args)
	requireNetwork(c, network)
	if len(pos) != 1 {
		fail(fmt.Errorf("usage: relnet access revoke -network NET <id>"))
	}
	if err := c.RevokeAccess(context.Background(), *network, pos[0]); err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stderr, "revoked %s\n", pos[0])
}

// runAccessCheck asks whether -from may open a connection to -to on -port
// right now, as the data plane would decide. U12: it exits 1 when the
// answer is denied (-json too), so scripts and CI can test it.
func runAccessCheck(args []string) {
	fs, c, asJSON, network := accessFlags("check")
	var req cc.AccessCheck
	fs.StringVar(&req.From, "from", "", "node:<name or id> (or a bare node name), user:<email>, an identity subject such as agent:deploy-bot, or (M6) host:<name> or an IPv4 address of a router's LAN with -lan-ingress")
	fs.StringVar(&req.To, "to", "", "node:<name or id> (or a bare node name), an IPv4 or IPv6 address, host:<name> (an ACL host) or autogroup:internet")
	fs.IntVar(&req.Port, "port", 0, "TCP/UDP port")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: relnet access check [-network NET] -from F -to T -port P [-json]\n"+
			"Whether -from may open a connection to -to on -port now.\n"+
			"Exit status: 0 allowed, 1 denied (or an error, printed as error: on stderr).\n")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	requireNetwork(c, network)
	if req.From == "" || req.To == "" || req.Port == 0 {
		fail(fmt.Errorf("-from, -to and -port are required"))
	}
	code, err := accessCheck(context.Background(), c, *network, req, *asJSON, os.Stdout)
	if err != nil {
		fail(err)
	}
	os.Exit(code)
}

// accessCheck prints the verdict and returns the exit status: 0 allowed,
// 1 denied.
func accessCheck(ctx context.Context, c *cc.Client, network string, req cc.AccessCheck, asJSON bool, out io.Writer) (int, error) {
	res, err := c.CheckAccess(ctx, network, req)
	if err != nil {
		return 0, err
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Fprintln(out, accessCheckLine(res))
	}
	if !res.Allowed {
		return 1, nil
	}
	return 0, nil
}

// accessCheckLine is the text output of `access check`: the verdict, the
// reason with the grants (access_ids) or ACL rules (acl_rules) behind it,
// the policy and, when the traffic goes through a subnet router or exit
// node, via. E.g. "allowed (acl: v7:ci-db; policy acl; via router1)".
func accessCheckLine(res *cc.AccessCheckResult) string {
	verdict := "denied"
	if res.Allowed {
		verdict = "allowed"
	}
	detail := res.Reason
	if why := append(append([]string{}, res.AccessIDs...), res.ACLRules...); len(why) > 0 {
		detail += ": " + strings.Join(why, ", ")
	}
	line := fmt.Sprintf("%s (%s; policy %s", verdict, detail, res.Policy)
	if res.Via != nil {
		line += "; via " + *res.Via
	}
	return line + ")"
}

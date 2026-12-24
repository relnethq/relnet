package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
	"relnet/internal/dnscfg"
	"relnet/internal/execx"
)

const dnsUsage = `usage:
  relnet dns get -network NET
  relnet dns add -network NET <alias> node:<name>   (fails if the alias exists)
  relnet dns set -network NET <alias> node:<name>   (adds it or repoints it)
  relnet dns set -network NET [-search on|off] [-tag-names on|off] [-exit-dns on|off]
                 short names ("db" for db.<suffix>, default off),
                 <tag>.tag.<suffix> names (default on) and DNS through exit
                 nodes for their clients (default on); also with an alias
  relnet dns set -network NET [-domain DOMAIN] [-magic-dns on|off]
                 the network's domain (names end in it; the previous one
                 keeps answering for 30 days) and DNS for the whole network
  relnet dns rm  -network NET <alias>
  relnet dns upstream list -network NET
  relnet dns upstream add -network NET <domain> <server>...
                 split DNS: <domain> is resolved by <server> (an IP behind a
                 subnet router) through that router, for the nodes the ACL
                 lets reach <server>:53; adds servers to an existing domain
  relnet dns upstream rm -network NET <domain> [<server>...]
                 without servers the domain goes`

// relnet dns get|set|add|rm (stream D): the network's DNS
// aliases (<alias>.<suffix> → <node>.<suffix>). Changes read the list,
// edit it and PUT it back. M5 (stream N): dns set also switches short
// names (-search) and tag names (-tag-names).
func runDNS(args []string) {
	if len(args) == 0 {
		fail(fmt.Errorf("%s", dnsUsage))
	}
	op := args[0]
	if op == "upstream" {
		runDNSUpstream(args[1:])
		return
	}
	fs := flag.NewFlagSet("dns "+op, flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	var search, tagNames, exitDNS, magicDNS *bool
	var domain string
	if op == "set" {
		fs.Func("search", "on|off: short names through a search domain (Q10)", onOff(&search))
		fs.Func("tag-names", "on|off: <tag>.tag.<suffix> names (Q11)", onOff(&tagNames))
		fs.Func("exit-dns", "on|off: exit nodes resolve names for their clients (M6, Q8)", onOff(&exitDNS))
		fs.StringVar(&domain, "domain", "", "the network's domain (the previous one keeps answering for 30 days)")
		fs.Func("magic-dns", "on|off: DNS names in the whole network", onOff(&magicDNS))
	}
	pos := parseInterleaved(fs, args[1:])
	switches := search != nil || tagNames != nil || exitDNS != nil || magicDNS != nil || domain != ""
	put := func(aliases []cc.DNSAlias) cc.DNSConfig {
		return cc.DNSConfig{Aliases: aliases, Search: search, TagNames: tagNames, ExitDNS: exitDNS, Domain: domain, Enabled: magicDNS}
	}
	ctx := context.Background()
	var (
		cfg *cc.DNSConfig
		err error
	)
	switch op {
	case "get":
		requireNetwork(c, network)
		if len(pos) != 0 {
			fail(fmt.Errorf("%s", dnsUsage))
		}
		cfg, err = c.GetDNS(ctx, *network)
	case "set":
		requireNetwork(c, network)
		if len(pos) == 0 && switches {
			// Only the switches: the aliases go back as they are.
			if cfg, err = c.GetDNS(ctx, *network); err != nil {
				break
			}
			cfg, err = c.PutDNS(ctx, *network, put(cfg.Aliases))
			break
		}
		fallthrough
	case "add", "rm":
		requireNetwork(c, network)
		want, target := 2, ""
		if op == "rm" {
			want = 1
		}
		if len(pos) != want {
			fail(fmt.Errorf("%s", dnsUsage))
		}
		if op != "rm" {
			target = pos[1]
		}
		if cfg, err = c.GetDNS(ctx, *network); err != nil {
			break
		}
		aliases, eerr := editAliases(cfg.Aliases, op, pos[0], target)
		if eerr != nil {
			fail(eerr)
		}
		cfg, err = c.PutDNS(ctx, *network, put(aliases))
	default:
		fail(fmt.Errorf("%s", dnsUsage))
	}
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(cfg)
		return
	}
	printSwitches(os.Stdout, cfg)
	printAliases(os.Stdout, cfg.Aliases)
	if len(cfg.Upstreams) > 0 {
		printUpstreams(os.Stdout, cfg.Upstreams)
	}
}

// runDNSUpstream is relnet dns upstream list|add|rm (M6, stream D3): the
// network's split DNS upstreams (DnsConfig.upstreams). Changes read the
// configuration, edit the list and PUT it back with the aliases as they
// are.
func runDNSUpstream(args []string) {
	if len(args) == 0 {
		fail(fmt.Errorf("%s", dnsUsage))
	}
	op := args[0]
	fs := flag.NewFlagSet("dns upstream "+op, flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	pos := parseInterleaved(fs, args[1:])
	requireNetwork(c, network)
	ctx := context.Background()
	cfg, err := c.GetDNS(ctx, *network)
	if err != nil {
		fail(err)
	}
	switch op {
	case "list":
		if len(pos) != 0 {
			fail(fmt.Errorf("%s", dnsUsage))
		}
	case "add", "rm":
		if len(pos) < 1 || (op == "add" && len(pos) < 2) {
			fail(fmt.Errorf("%s", dnsUsage))
		}
		ups, eerr := editUpstreams(cfg.Upstreams, op, pos[0], pos[1:])
		if eerr != nil {
			fail(eerr)
		}
		if cfg, err = c.PutDNS(ctx, *network, cc.DNSConfig{Aliases: cfg.Aliases, Upstreams: ups}); err != nil {
			fail(err)
		}
	default:
		fail(fmt.Errorf("%s", dnsUsage))
	}
	if *asJSON {
		printJSON(cfg)
		return
	}
	printUpstreams(os.Stdout, cfg.Upstreams)
}

// editUpstreams applies add or rm to the upstream list. Domains compare
// without case or trailing dot; the server validates the rest (422
// dns_upstream_invalid).
func editUpstreams(cur []cc.DNSUpstream, op, domain string, servers []string) ([]cc.DNSUpstream, error) {
	out := make([]cc.DNSUpstream, 0, len(cur)+1)
	for _, u := range cur {
		out = append(out, cc.DNSUpstream{Domain: u.Domain, Servers: slices.Clone(u.Servers)})
	}
	norm := func(d string) string { return strings.TrimSuffix(strings.ToLower(d), ".") }
	i := slices.IndexFunc(out, func(u cc.DNSUpstream) bool { return norm(u.Domain) == norm(domain) })
	switch op {
	case "add":
		if i < 0 {
			out = append(out, cc.DNSUpstream{Domain: norm(domain), Servers: []string{}})
			i = len(out) - 1
		}
		for _, s := range servers {
			if !slices.Contains(out[i].Servers, s) {
				out[i].Servers = append(out[i].Servers, s)
			}
		}
	case "rm":
		if i < 0 {
			return nil, fmt.Errorf("no upstream for %q", domain)
		}
		if len(servers) == 0 {
			return slices.Delete(out, i, i+1), nil
		}
		for _, s := range servers {
			j := slices.Index(out[i].Servers, s)
			if j < 0 {
				return nil, fmt.Errorf("%s is not a server of %s", s, out[i].Domain)
			}
			out[i].Servers = slices.Delete(out[i].Servers, j, j+1)
		}
		if len(out[i].Servers) == 0 {
			out = slices.Delete(out, i, i+1)
		}
	default:
		return nil, fmt.Errorf("unknown operation %q", op)
	}
	return out, nil
}

func printUpstreams(w io.Writer, ups []cc.DNSUpstream) {
	if len(ups) == 0 {
		fmt.Fprintln(w, "no DNS upstreams (split DNS)")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DOMAIN\tSERVERS")
	for _, u := range ups {
		fmt.Fprintf(tw, "%s\t%s\n", u.Domain, strings.Join(u.Servers, ", "))
	}
	tw.Flush()
}

// onOff is a flag.Func that stores on/off (also true/false) in *dst.
func onOff(dst **bool) func(string) error {
	return func(s string) error {
		switch strings.ToLower(s) {
		case "on", "true", "yes", "1":
			v := true
			*dst = &v
		case "off", "false", "no", "0":
			v := false
			*dst = &v
		default:
			return fmt.Errorf("want on or off, got %q", s)
		}
		return nil
	}
}

// printSwitches prints the domain and the DNS switches (nothing from a server that
// does not report them).
func printSwitches(w io.Writer, cfg *cc.DNSConfig) {
	word := func(b *bool) string {
		if *b {
			return "on"
		}
		return "off"
	}
	if cfg.Domain != "" {
		fmt.Fprintf(w, "domain:      %s\n", cfg.Domain)
	}
	if cfg.OldDomain != nil && cfg.OldDomainUntil != nil {
		fmt.Fprintf(w, "previous:    %s (answers until %s)\n", *cfg.OldDomain, cfg.OldDomainUntil.Local().Format("2006-01-02 15:04"))
	}
	if cfg.Enabled != nil {
		fmt.Fprintf(w, "magic DNS:   %s\n", word(cfg.Enabled))
	}
	if cfg.Search != nil {
		fmt.Fprintf(w, "short names: %s\n", word(cfg.Search))
	}
	if cfg.TagNames != nil {
		fmt.Fprintf(w, "tag names:   %s\n", word(cfg.TagNames))
	}
	if cfg.ExitDNS != nil {
		fmt.Fprintf(w, "exit DNS:    %s\n", word(cfg.ExitDNS))
	}
}

func printAliases(w io.Writer, aliases []cc.DNSAlias) {
	if len(aliases) == 0 {
		fmt.Fprintln(w, "no DNS aliases")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ALIAS\tTARGET")
	for _, a := range aliases {
		fmt.Fprintf(tw, "%s\t%s\n", a.Name, a.Target)
	}
	tw.Flush()
}

// editAliases applies add, set or rm to the alias list. A target may be
// given as node:<name> or just <name>. The server checks the rest
// (labels, live target, clash with a node's name).
func editAliases(cur []cc.DNSAlias, op, name, target string) ([]cc.DNSAlias, error) {
	out := slices.Clone(cur)
	if out == nil {
		out = []cc.DNSAlias{}
	}
	if op != "rm" && !strings.HasPrefix(target, "node:") {
		if target == "" || strings.Contains(target, ":") {
			return nil, fmt.Errorf("target %q: an alias points at node:<name>", target)
		}
		target = "node:" + target
	}
	i := slices.IndexFunc(out, func(a cc.DNSAlias) bool { return a.Name == name })
	switch op {
	case "add":
		if i >= 0 {
			return nil, fmt.Errorf("alias %q already exists (→ %s); use relnet dns set to repoint it", name, out[i].Target)
		}
		out = append(out, cc.DNSAlias{Name: name, Target: target})
	case "set":
		if i >= 0 {
			out[i].Target = target
		} else {
			out = append(out, cc.DNSAlias{Name: name, Target: target})
		}
	case "rm":
		if i < 0 {
			return nil, fmt.Errorf("no alias %q", name)
		}
		out = slices.Delete(out, i, i+1)
	default:
		return nil, fmt.Errorf("unknown operation %q", op)
	}
	return out, nil
}

// printStatusDNS prints relnet status's DNS block (nil = DNS off).
func printStatusDNS(s *agent.StatusDNS) {
	statusDNS = s
	if s == nil {
		fmt.Println("dns      off")
		return
	}
	domains := "-"
	if len(s.Domains) > 0 {
		domains = strings.Join(s.Domains, ", ")
	}
	fmt.Printf("dns      %s (%s), domains %s\n", s.Server, s.Mode, domains)
	if len(s.Search) > 0 {
		fmt.Printf("         short names: %s searched\n", strings.Join(s.Search, ", "))
	}
	printStatusDNSForward(os.Stdout, s) // M6

	if s.Warning != "" {
		fmt.Printf("         warning: %s\n", s.Warning)
	}
}

// osDNSConfig is relnet up's Deps.DNSConfig: dnscfg for this OS (it also
// steps back from a domain another agent on the same suffix holds,
// PROTOCOL-M4 1.3). It never fails: without a usable configurator it
// returns nil and the agent explains in status how to configure it by
// hand.
func osDNSConfig(x execx.Runner, root string) dnscfg.Configurator {
	c, err := dnscfg.New(x, root)
	if err != nil {
		log.Printf("relnet up: system DNS configuration unavailable: %v", err)
	}
	return c
}

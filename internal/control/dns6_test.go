package control_test

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
	"relnet/internal/policy"
)

// requireComputeDNS skips split DNS tests while policy.ComputeDNS is still
// the F0 stub (stream A, A2): these tests pass once A2 is merged.
func requireComputeDNS(t *testing.T) {
	t.Helper()
	srv := netip.MustParseAddr("10.20.0.53")
	rt := policy.Node{ID: "r", IP: netip.MustParseAddr("100.64.0.7"), Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
	v := policy.View{PeerID: "r", Out: []policy.Rule{{Ports: []int{53}, Dst: []netip.Prefix{netip.PrefixFrom(srv, 32)}}}}
	fwd, _ := policy.ComputeDNS(policy.Node{ID: "c"}, []policy.View{v}, []policy.DNSUpstream{{Domain: "corp", Servers: []netip.Addr{srv}}}, []policy.Node{rt})
	if len(fwd) == 0 {
		t.Skip("policy.ComputeDNS is the F0 stub (stream A2)")
	}
}

// regDNS registers name as an M6 agent (every capability, dns_forward
// included).
func (n *m4net) regDNS(name string, tags ...string) *cc.RegisterResponse {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name,
		Capabilities: agent.Capabilities}))
	n.nodes[name] = r
	return r
}

func dnsRule(rs []cc.Rule) bool {
	return slices.ContainsFunc(rs, func(r cc.Rule) bool { return r.Source == "dns" && slices.Equal(r.Ports, []int{53}) && !r.All })
}

func putUpstreams(t *testing.T, e *env, ups ...cc.DNSUpstream) (*cc.DNSConfig, error) {
	t.Helper()
	if ups == nil {
		ups = []cc.DNSUpstream{}
	}
	return e.admin.PutDNS(context.Background(), "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, Upstreams: ups})
}

// PUT .../dns upstreams: validation (422 dns_upstream_invalid), canonical
// form, absent = unchanged, and a change bumps the maps.
func TestDNS6_UpstreamsValidation(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regDNS("a")
	ctx := context.Background()
	many := make([]cc.DNSUpstream, 33)
	for i := range many {
		many[i] = cc.DNSUpstream{Domain: "d" + strings.Repeat("x", i+1) + ".example", Servers: []string{"10.0.0.53"}}
	}
	for name, ups := range map[string][]cc.DNSUpstream{
		"mesh suffix":     {{Domain: "mesh", Servers: []string{"10.0.0.53"}}},
		"under suffix":    {{Domain: "lab.mesh", Servers: []string{"10.0.0.53"}}},
		"root":            {{Domain: ".", Servers: []string{"10.0.0.53"}}},
		"empty":           {{Domain: "", Servers: []string{"10.0.0.53"}}},
		"bad label":       {{Domain: "corp..example", Servers: []string{"10.0.0.53"}}},
		"no servers":      {{Domain: "corp.example.com", Servers: []string{}}},
		"five servers":    {{Domain: "corp.example.com", Servers: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}}},
		"mesh server":     {{Domain: "corp.example.com", Servers: []string{"100.64.0.7"}}},
		"loopback":        {{Domain: "corp.example.com", Servers: []string{"127.0.0.1"}}},
		"link-local":      {{Domain: "corp.example.com", Servers: []string{"fe80::1"}}},
		"pathbind":        {{Domain: "corp.example.com", Servers: []string{"fd52:4c4e:6574::1"}}},
		"not an IP":       {{Domain: "corp.example.com", Servers: []string{"dns.corp"}}},
		"repeated domain": {{Domain: "corp.example.com", Servers: []string{"10.0.0.53"}}, {Domain: "CORP.example.com.", Servers: []string{"10.0.0.54"}}},
		"33 domains":      many,
	} {
		if _, err := putUpstreams(t, e, ups...); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			wantCode(t, err, "dns_upstream_invalid")
		}
	}
	v0 := n.netmap("a").Version
	cfg := must[*cc.DNSConfig](t)(putUpstreams(t, e, cc.DNSUpstream{Domain: "Corp.Example.com.", Servers: []string{"10.0.0.53", "10.0.0.53", "2001:db8::53"}}))
	want := []cc.DNSUpstream{{Domain: "corp.example.com", Servers: []string{"10.0.0.53", "2001:db8::53"}}}
	if !slices.EqualFunc(cfg.Upstreams, want, upEq) || cfg.ExitDNS == nil || !*cfg.ExitDNS {
		t.Fatalf("put %+v", cfg)
	}
	v1 := n.netmap("a").Version
	if v1 == v0 {
		t.Fatal("no bump")
	}
	// Absent = unchanged (aliases only), and the same list: no bump.
	cfg = must[*cc.DNSConfig](t)(e.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}}))
	if !slices.EqualFunc(cfg.Upstreams, want, upEq) {
		t.Fatalf("absent upstreams changed them: %+v", cfg.Upstreams)
	}
	must[*cc.DNSConfig](t)(putUpstreams(t, e, want...))
	if v := n.netmap("a").Version; v != v1 {
		t.Fatalf("same document bumped %d → %d", v1, v)
	}
	off := false
	cfg = must[*cc.DNSConfig](t)(e.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, ExitDNS: &off}))
	if cfg.ExitDNS == nil || *cfg.ExitDNS {
		t.Fatalf("exit_dns %+v", cfg.ExitDNS)
	}
	g := must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "lab"))
	if !slices.EqualFunc(g.Upstreams, want, upEq) || g.ExitDNS == nil || *g.ExitDNS {
		t.Fatalf("get %+v", g)
	}
	// An empty list clears them.
	if cfg := must[*cc.DNSConfig](t)(putUpstreams(t, e)); len(cfg.Upstreams) != 0 {
		t.Fatalf("clear: %+v", cfg.Upstreams)
	}
}

func upEq(a, b cc.DNSUpstream) bool {
	return a.Domain == b.Domain && slices.Equal(a.Servers, b.Servers)
}

// splitNet: router (M6, tag:router) primary of 10.20.0.0/24 with the
// upstream corp.example.com → 10.20.0.53; ci may reach it on :53, other
// only on :443 of another LAN host; old is an M5.1 node with the same
// right as ci.
func splitNet(t *testing.T, e *env, routerCaps bool) *m4net {
	n := rtNet(t, e, "grants")
	if routerCaps {
		n.regDNS("router", "router")
	} else {
		n.regRT("router", "router")
	}
	n.regDNS("ci", "ci")
	n.regDNS("other", "other")
	n.regRT("old", "ci")
	n.announce("router", "10.20.0.0/24")
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	must[*cc.DNSConfig](t)(putUpstreams(t, e, cc.DNSUpstream{Domain: "corp.example.com", Servers: []string{"10.20.0.53"}}))
	n.acl(`{"hosts": {"host:corp-dns": "10.20.0.53/32", "host:web": "10.20.0.80/32"},
	 "rules": [{"id": "dns", "src": ["tag:ci"], "dst": ["host:corp-dns"], "ports": [53]},
	           {"id": "web", "src": ["tag:other"], "dst": ["host:web"], "ports": [443]}]}`)
	return n
}

// Q7: split DNS only for the nodes the ACL lets reach server:53; the
// router serves the domain and its resolver accepts exactly those peers
// on :53 ("dns" rule); M5.1 nodes see nothing of it.
func TestDNS6_SplitDNSRights(t *testing.T) {
	requireComputeDNS(t)
	e := newEnv(t)
	n := splitNet(t, e, true)
	router := n.nodes["router"].Node.IP
	m := n.netmap("ci")
	if m.DNS == nil || len(m.DNS.Forward) != 1 || m.DNS.Forward[0].Domain != "corp.example.com" || !slices.Equal(m.DNS.Forward[0].Via, []string{router}) {
		t.Fatalf("ci dns %+v", m.DNS)
	}
	if len(m.DNS.Serve) != 0 {
		t.Fatalf("ci serves %+v", m.DNS.Serve)
	}
	if m := n.netmap("other"); m.DNS != nil && len(m.DNS.Forward) != 0 {
		t.Fatalf("other (no right to :53) forwards %+v", m.DNS.Forward)
	}
	if m := n.netmap("old"); m.DNS != nil && (m.DNS.Forward != nil || m.DNS.Serve != nil) {
		t.Fatalf("M5.1 node got %+v", m.DNS)
	}
	rm := n.netmap("router")
	if rm.DNS == nil || len(rm.DNS.Serve) != 1 || rm.DNS.Serve[0].Domain != "corp.example.com" || !slices.Equal(rm.DNS.Serve[0].Servers, []string{"10.20.0.53"}) {
		t.Fatalf("router dns %+v", rm.DNS)
	}
	for name, want := range map[string]bool{"ci": true, "old": true, "other": false} {
		p := m4peer(rm, name)
		if p == nil {
			if want {
				t.Fatalf("router does not see %s", name)
			}
			continue
		}
		if dnsRule(p.AllowedIn) != want {
			t.Errorf("router's %s: dns rule %v, want %v (%+v)", name, !want, want, p.AllowedIn)
		}
	}
	// The right goes with the rule.
	n.acl(`{"hosts": {"host:corp-dns": "10.20.0.53/32"}, "rules": [{"id": "dns", "src": ["tag:ci"], "dst": ["host:corp-dns"], "ports": [80]}]}`)
	if m := n.netmap("ci"); m.DNS != nil && len(m.DNS.Forward) != 0 {
		t.Fatalf("rule without :53 still forwards %+v", m.DNS.Forward)
	}
	if p := m4peer(n.netmap("router"), "ci"); p != nil && dnsRule(p.AllowedIn) {
		t.Fatal("router keeps the dns rule")
	}
}

// A router without dns_forward (M5.1) neither serves nor gets "dns" rules.
func TestDNS6_OldRouterNoServe(t *testing.T) {
	e := newEnv(t)
	n := splitNet(t, e, false)
	rm := n.netmap("router")
	if rm.DNS != nil && rm.DNS.Serve != nil {
		t.Fatalf("M5.1 router serves %+v", rm.DNS.Serve)
	}
	for _, p := range rm.Peers {
		if dnsRule(p.AllowedIn) {
			t.Fatalf("M5.1 router got a dns rule from %s", p.Name)
		}
	}
}

// Q8: an exit with dns_forward is a dns_forwarder for its clients, who
// get the right to its :53; exit_dns off clears both; an M5.1 exit never.
func TestDNS6_ExitDNS(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regDNS("exit", "exit")
	n.regRT("oldexit", "exit")
	n.regDNS("laptop", "laptop")
	for _, x := range []string{"exit", "oldexit"} {
		n.announce(x, "0.0.0.0/0")
		must[*cc.Node](t)(n.approve(x, "0.0.0.0/0"))
	}
	n.acl(`{"rules": [{"id": "web", "src": ["tag:laptop"], "dst": ["autogroup:internet"], "all_ports": true}]}`)
	m := n.netmap("laptop")
	if p := m4peer(m, "exit"); p == nil || !p.ExitNode || !p.DNSForwarder {
		t.Fatalf("laptop's exit %+v", p)
	}
	if p := m4peer(m, "oldexit"); p == nil || !p.ExitNode || p.DNSForwarder {
		t.Fatalf("laptop's M5.1 exit %+v", p)
	}
	if p := m4peer(n.netmap("exit"), "laptop"); p == nil || !dnsRule(p.AllowedIn) {
		t.Fatalf("exit's laptop %+v", p)
	}
	for _, p := range n.netmap("oldexit").Peers {
		if dnsRule(p.AllowedIn) {
			t.Fatal("M5.1 exit got a dns rule")
		}
	}
	off := false
	must[*cc.DNSConfig](t)(e.admin.PutDNS(context.Background(), "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, ExitDNS: &off}))
	if p := m4peer(n.netmap("laptop"), "exit"); p == nil || p.DNSForwarder {
		t.Fatalf("exit_dns off: %+v", p)
	}
	if p := m4peer(n.netmap("exit"), "laptop"); p == nil || dnsRule(p.AllowedIn) {
		t.Fatalf("exit_dns off: exit's laptop %+v", p)
	}
}

package e2e

// M6c scenarios (§0 goals 3 and 4): LAN →
// mesh through a router (streams A and F), split DNS through a router and
// DNS through the exit node (stream D). The macOS router and exit (X) are
// checked by X's argv goldens and scripts/check-router-macos.sh.

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"relnet/internal/acl"
	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
)

// m6Tags are labTags plus the M6 labs' tags.
func m6Tags() map[string][]string {
	t := labTags()
	t["tag:syslog"] = []string{}
	return t
}

// m6Approvers: tag:router routers are auto-approved for 10.20.0.0/16 and
// as exit nodes.
func m6Approvers() *acl.AutoApprovers {
	return &acl.AutoApprovers{Routes: map[string][]string{"10.20.0.0/16": {"tag:router"}}, ExitNode: []string{"tag:router"}}
}

// lanACL is the ACL of §0.3; with printer, the printer → tag:syslog:514
// rule (only valid once a router offers lan_ingress for it).
func lanACL(printer bool) m6ACL {
	d := m6ACL{
		TagOwners:     m6Tags(),
		Hosts:         map[string]string{"host:printer": "10.20.0.7/32"},
		AutoApprovers: m6Approvers(),
		Rules:         []aclRule{{ID: "none", Src: []string{"tag:ci"}, Dst: []string{"tag:nothing"}, Ports: []int{1}}},
	}
	if printer {
		d.Rules = append(d.Rules, aclRule{ID: "printer", Src: []string{"host:printer"}, Dst: []string{"tag:syslog"}, Ports: []int{514}})
	}
	return d
}

// putACL6 is putACL that turns a refusal into the gate of block.
func (m *m6env) putACL6(block, network string, doc any) {
	m.t.Helper()
	if _, err := m.admin.PutACL(context.Background(), network, aclJSON2(m.t, doc), 0); err != nil {
		m.need6(block, false, "PUT acl: %v", err)
	}
}

// TestM6cLANIngress (§0.3): the router offers -lan-ingress 10.20.0.7/32,
// the ACL lets host:printer reach tag:syslog:514: the printer (without
// relnet) sends to logs:514 and logs sees the router's mesh IP (SNAT, Q6);
// :22 of the same node and the stranger next to the printer get nothing;
// taking the rule away cuts it.
func TestM6cLANIngress(t *testing.T) {
	t.Parallel()
	m := newM6(t)
	m.network("lab", "grants")
	m.putACL("lab", lanACL(false))
	r, s := m.upRouter6("router1", false, m6Opts{lanIngress: []netip.Prefix{netip.MustParsePrefix("10.20.0.7/32")}})
	m.waitPrimary("lab", "router1", officePrefix, convergeTimeout)
	if rt := m.route("lab", "router1", officePrefix); rt == nil || !rt.LANIngress {
		m.need6("A3", false, "routes list: router1 %+v, want lan_ingress", rt)
	}
	logs := m.up6("logs", m.authKey("lab", "syslog"), m6Opts{})
	logs.waitRunning()
	seen := logs.udpListen(514)
	logs.listen(22)
	m.putACL6("A1", "lab", lanACL(true))
	m.waitLANRules(s, printerIP, logs.IP(), 514)

	printer, stranger := s.host("printer"), s.host("stranger")
	deadline := time.Now().Add(convergeTimeout)
	for {
		err := printer.udpEcho(logs.IP(), 514, echoTimeout)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			m.need6("A2", false, "printer → logs:514 never got through: %v", err)
		}
	}
	if src := seen.all(); !slices.Contains(src, r.IP()) || slices.Contains(src, printerIP) {
		t.Fatalf("logs saw %v, want the router's mesh IP %s (SNAT)", src, r.IP())
	}
	if c, err := printer.dialTCP(logs.IP(), 22, blockedDial); err == nil {
		c.Close()
		t.Fatal("printer → logs:22 got through")
	}
	if err := stranger.udpEcho(logs.IP(), 514, blockedDial); err == nil {
		t.Fatal("stranger (10.20.0.8, not offered) → logs:514 got through")
	}
	if st := m.waitStatus(r, "F2", "routes.lan_ingress", func(st *agent.Status) bool {
		return st.Routes != nil && slices.Contains(st.Routes.LANIngress, "10.20.0.7/32")
	}); st == nil {
		t.Fatal("no status")
	}

	m.putACL("lab", lanACL(false))
	deadline = time.Now().Add(aclWithin)
	for printer.udpEcho(logs.IP(), 514, probeDial) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("printer → logs:514 still open %s after the rule went", aclWithin)
		}
	}
}

// dnsACL: tag:ci may reach host:corp-dns:53 (the right to split DNS, Q7)
// and the Internet; tag:db may not.
func dnsACL() m6ACL {
	return m6ACL{
		TagOwners:     m6Tags(),
		Hosts:         map[string]string{"host:corp-dns": "10.20.0.53/32"},
		AutoApprovers: m6Approvers(),
		Rules: []aclRule{
			{ID: "dns", Src: []string{"tag:ci"}, Dst: []string{"host:corp-dns"}, Ports: []int{53}},
			{ID: "web", Src: []string{"tag:ci"}, Dst: []string{"autogroup:internet"}, AllPorts: true},
		},
	}
}

func (m *m6env) needDNSDial() {
	m.t.Helper()
	m.need6("D2", hasDepsDNSDial(), "agent.Deps has no DNSDial: the forwarder cannot reach the netstack upstreams")
}

// TestM6cSplitDNS (§0.4): `relnet dns upstream add corp.example.com
// 10.20.0.53`: git.corp.example.com resolves on runner (right to
// corp-dns:53) through router1 (the primary of 10.20.0.0/24, which asks
// corp-dns from its LAN) and not on db1 (no right).
func TestM6cSplitDNS(t *testing.T) {
	t.Parallel()
	m := newM6(t)
	m.requireM6(m6cDNS...)
	m.needDNSDial()
	m.network("lab", "grants")
	m.putACL("lab", dnsACL())
	m.dnsUpstream("lab", cc.DNSUpstream{Domain: "corp.example.com", Servers: []string{"10.20.0.53"}})
	r, s := m.upRouter6("router1", false, m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}}})
	m.waitPrimary("lab", "router1", officePrefix, convergeTimeout)
	runner := m.up6("runner", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true, acceptRoutes: true}}})
	db1 := m.up6("db1", m.authKey("lab", "db"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}}})
	runner.waitRunning()
	db1.waitRunning()

	nm := m.netmap(runner.m5node)
	if nm.DNS == nil || !slices.ContainsFunc(nm.DNS.Forward, func(f cc.DNSForward) bool {
		return f.Domain == "corp.example.com" && slices.Contains(f.Via, r.IP().String())
	}) {
		m.need6("D3", false, "runner's map has no dns.forward corp.example.com via router1: %+v", nm.DNS)
	}
	m.waitResolvesA(runner, "D2", "git.corp.example.com", gitCorp)
	if qs := s.host("corp-dns").dnsQueries(); len(qs) == 0 || qs[0].from != s.seg("lan").router[0] {
		t.Fatalf("corp-dns queries %+v, want from router1's LAN address", qs)
	}
	if cur := runner.dnscfg.Current(); cur == nil || !slices.Contains(cur.Domains, "corp.example.com") {
		t.Fatalf("runner's OS DNS %+v, want corp.example.com routed to its resolver", cur)
	}
	if got, _, err := db1.resolveA("git.corp.example.com"); err == nil && slices.Contains(got, gitCorp) {
		t.Fatal("db1 (no right to corp-dns:53) resolves git.corp.example.com")
	}
}

// TestM6cExitDNS (§0.4, Q8): with `-exit-node router1` every query of the
// traveller goes through router1's forwarder (its OS resolver is the
// agent's, by default) and leaves from router1's WAN; with
// -exit-node-dns=false the OS keeps its own DNS.
func TestM6cExitDNS(t *testing.T) {
	t.Parallel()
	m := newM6(t)
	m.requireM6(m6cDNS...)
	m.needDNSDial()
	m.network("lab", "grants")
	m.putACL("lab", dnsACL())
	_, s := m.upRouter6("router1", true, m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}},
		exitDNSUp: []netip.AddrPort{netip.AddrPortFrom(inetDNS, 53)}})
	trav := m.up6("traveller", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}, exitNode: "router1"}})
	quiet := m.up6("quiet", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}, exitNode: "router1"},
		noExitDNS: true})
	trav.waitRunning()
	quiet.waitRunning()

	if p := peerIn(m.netmap(trav.m5node), "router1"); p == nil || !p.DNSForwarder {
		m.need6("D3", false, "traveller's map: router1 %+v, want dns_forwarder", p)
	}
	m.waitStatus(trav, "D2", "dns.exit_via router1", func(st *agent.Status) bool {
		return st.DNS != nil && st.DNS.ExitVia == "router1"
	})
	if cur := trav.dnscfg.Current(); cur == nil || !cur.Default {
		t.Fatalf("traveller's OS DNS %+v, want the agent's resolver as default", cur)
	}
	m.waitResolvesA(trav, "D1", "example.org", internetIP)
	wan := s.seg("wan").router[0]
	if qs := s.host("resolver").dnsQueries(); len(qs) == 0 || slices.ContainsFunc(qs, func(q dnsQuery) bool { return q.from != wan }) {
		t.Fatalf("Internet resolver queries %+v, want all from router1's WAN %s", qs, wan)
	}
	if cur := quiet.dnscfg.Current(); cur != nil && cur.Default {
		t.Fatalf("-exit-node-dns=false: OS DNS %+v, want not default", cur)
	}
}

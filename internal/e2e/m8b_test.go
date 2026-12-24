package e2e

// M8b scenarios (§0 goals 7-10): two offices
// joined over IPv6 (masqueraded and with the real source), an IPv6 LAN host
// into the mesh, and 4via6: two branches with the same 192.168.1.0/24, by
// address and by name, what the ACL tells apart, and what is high
// availability and what is not. Gated on A, F and T while they are apart.

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
	"relnet/internal/via"
)

// site6Rule is §0.7's rule: office A → office B on ports, over IPv6.
func site6Rule(ports ...int) aclRule {
	return aclRule{ID: "site6", Src: []string{"host:oficina-a6"}, Dst: []string{"host:oficina-b6"}, Ports: ports}
}

// lab8 is network lab with IPv6 and doc as its ACL.
func lab8(t *testing.T, doc m6ACL) *m8env {
	t.Helper()
	m := newM8(t, m8Config{})
	m.network("lab", "grants")
	m.ipv6("lab", true)
	m.putACL8("lab", doc)
	return m
}

// offices6 starts r1 (office A, its IPv6 LAN offered to the mesh) and r2
// (office B), keeping the source or not, and then puts doc: an ACL with a LAN
// source needs the router that offers it.
func (m *m8env) offices6(keepA, keepB bool, doc m6ACL) (r1, r2 *m8node) {
	m.t.Helper()
	var a, b m8Opts
	a.keepSrc, b.keepSrc = keepA, keepB
	r1 = m.upRouter8("r1", dualOffice(m.t, 'A'), a)
	m.needCap("lab", "r1", "lan_src6", "F4")
	// -lan-ingress with an IPv6 prefix needs A and F: a second agent run.
	if err := r1.stop(); err != nil {
		m.t.Fatal(err)
	}
	a.lanIngress, a.stateDir, a.port = []netip.Prefix{officeA6}, r1.stateDir, r1.port
	r1 = m.upRouter8("r1", dualOffice(m.t, 'A'), a)
	r2 = m.upRouter8("r2", dualOffice(m.t, 'B'), b)
	m.putACL8("lab", doc)
	return r1, r2
}

// TestM8bSite6Masquerade (§0.7): a1 opens [b1]:443 and not :22; b1 opens
// nothing in office A; b1 sees r2's IPv6 LAN address; taking the rule back
// cuts the open connection.
func TestM8bSite6Masquerade(t *testing.T) {
	t.Parallel()
	m := lab8(t, officeACL8())
	r1, r2 := m.offices6(false, false, officeACL8(site6Rule(portHTTPS)))
	m.waitMap(r1, "A2", "site_routes fd10:b::/64 through r2", func(nm *cc.NetMap) bool {
		p := peerIn(nm, "r2")
		return p != nil && slices.Contains(p.SiteRoutes, officeB6.String())
	})
	m.waitLANRule8(r1, a1IP6, b1IP6, portHTTPS, false)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	c := a1.reach(t, b1IP6, portHTTPS)
	defer c.Close()
	if got := b1.lastSource(); got != r2.office.router[1] {
		t.Fatalf("b1 saw %s, want r2's LAN IP %s", got, r2.office.router[1])
	}
	blockedLAN(t, a1, b1IP6, portSSH)
	blockedLAN(t, b1, a1IP6, portSSH)
	blockedLAN(t, a1, b1IP, portHTTPS) // the rule is about the IPv6 offices only

	res, err := m.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: a1IP6.String(), To: b1IP6.String(), Port: portHTTPS})
	if err != nil || !res.Allowed || !slices.Equal(res.ViaRouters, []string{"r1", "r2"}) {
		t.Fatalf("access/check a1 → [b1]:443: %+v %v, want allowed via [r1 r2]", res, err)
	}
	m.putACL8("lab", officeACL8())
	waitCut(t, c, "a1 → [b1]:443 after the rule went")
}

// TestM8bSite6RealIP (§0.7): with -snat-subnet-routes=false on both routers
// b1 sees a1's own IPv6, and a bulk copy goes through the 1280 tunnel with
// "packet too big" filtered on the LANs.
func TestM8bSite6RealIP(t *testing.T) {
	t.Parallel()
	m := lab8(t, officeACL8())
	r1, r2 := m.offices6(true, true, officeACL8(site6Rule(portHTTPS, portDiscard)))
	m.waitMap(r2, "A2", "return_routes fd10:a::/64 through r1", func(nm *cc.NetMap) bool {
		p := peerIn(nm, "r1")
		return p != nil && slices.Contains(p.ReturnRoutes, officeA6.String())
	})
	m.waitLANRule8(r1, a1IP6, b1IP6, portHTTPS, true)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	hostReach(t, a1, b1IP6, portHTTPS)
	if got := b1.lastSource(); got != a1IP6 {
		t.Fatalf("b1 saw %s, want a1's real %s", got, a1IP6)
	}
	blockedLAN(t, a1, b1IP6, portSSH)
	blockedLAN(t, b1, a1IP6, portSSH)
	if !r1.office.site.clamping() && !r2.office.site.clamping() {
		t.Fatal("no MSS clamp on either router")
	}
	if ok, err := bulk6(a1, b1, b1IP6, 512<<10, convergeTimeout); !ok || err != nil {
		t.Fatalf("512 KiB a1 → b1 over IPv6: %v %v", ok, err)
	}
}

// TestM8bLANSrc6 (§0.8): the printer's logs reach logs over IPv6 with the
// printer's own address; a host the ACL does not name gets nothing, and an
// M7 node is left as it was (no IPv6 LAN at all in its map).
func TestM8bLANSrc6(t *testing.T) {
	t.Parallel()
	m := lab8(t, officeACL8())
	r1, _ := m.offices6(true, false, officeACL8(aclRule{ID: "printer", Src: []string{"host:printer6"}, Dst: []string{"tag:syslog"}, Ports: []int{portSyslog}}))
	serves := []uint16{portSyslog, portSSH}
	logs := m.up8("logs", m.authKey("lab", "syslog"), m8Opts{serves: serves})
	old := m.up8("old-logs", m.authKey("lab", "syslog"), m8Opts{serves: serves, m7: true})
	logs.waitRunning()
	old.waitRunning()
	m.waitLANRule8(r1, printerIP6, logs.IP6(), portSyslog, true)
	m.waitMap(logs, "A2", "return_routes of the printer through r1", func(nm *cc.NetMap) bool {
		p := peerIn(nm, "r1")
		return p != nil && slices.Contains(p.ReturnRoutes, printerIP6.String()+"/128")
	})
	printer := r1.office.host("printer")
	hostReach(t, printer, logs.IP6(), portSyslog)
	if got := logs.seen.all(); !slices.Equal(slices.Compact(got), []netip.Addr{printerIP6}) {
		t.Fatalf("logs saw %v, want only the printer's real %s", got, printerIP6)
	}
	blockedLAN(t, printer, logs.IP6(), portSSH)
	blockedLAN(t, r1.office.host("a1"), logs.IP6(), portSyslog)
	blockedLAN(t, printer, old.IP6(), portSyslog)
	m.m7Map(old)
}

// ---- 4via6 ----

// nasRule lets the laptop open ports of the NAS of a site (site "" = its
// plain address).
func nasRule(id, site string, ports ...int) aclRule {
	return aclRule{ID: id, Src: []string{"tag:laptop"}, Dst: []string{"host:nas" + site}, Ports: ports}
}

// branches starts r1 and r2, each the router of a branch with
// 192.168.1.0/24, with their sites (0 = none), and the laptop, which accepts
// routes and has the mesh's DNS. r1's own networks keep the source, which
// changes nothing for 4via6 (Q12).
func (m *m8env) branches(s1, s2 uint32) (r1, r2, lap *m8node) {
	m.t.Helper()
	var keep, l m8Opts
	keep.keepSrc = true
	r1 = m.upRouter8("r1", branchOffice(m.t), keep)
	m.needCap("lab", "r1", "via6", "T2")
	r2 = m.upRouter8("r2", branchOffice(m.t), m8Opts{})
	for _, r := range []struct {
		n    *m8node
		site uint32
	}{{r1, s1}, {r2, s2}} {
		if r.site != 0 {
			m.setSite("lab", r.n.name, r.site)
			m.waitVia(r.n, r.site)
		}
	}
	l.acceptRoutes, l.dns = true, true
	lap = m.up8("laptop", m.authKey("lab", "laptop"), l)
	lap.waitRunning()
	return r1, r2, lap
}

// nasAt is the via address of site's NAS, from the prefix in n's map (the
// first time: it goes away with the last site n sees, the address does not
// change).
func (m *m8env) nasAt(n *m8node, site uint32) netip.Addr {
	m.t.Helper()
	if !m.via64.IsValid() {
		nm := m.waitMap(n, "A3", "dns.via", func(nm *cc.NetMap) bool { return nm.DNS != nil && nm.DNS.Via != nil })
		m.via64 = netip.MustParsePrefix(nm.DNS.Via.Prefix)
	}
	return via.Addr(m.via64, site, branchNAS)
}

// waitViaRoute waits until n routes site's NAS through router (nil = by
// nobody), in its map and in its WireGuard.
func (m *m8env) waitViaRoute(n *m8node, site uint32, router *m8node) {
	m.t.Helper()
	a := m.nasAt(n, site)
	holds := func(ps []string) bool {
		return slices.ContainsFunc(ps, func(p string) bool { return netip.MustParsePrefix(p).Contains(a) })
	}
	m.waitMap(n, "A3", "the right via_routes", func(nm *cc.NetMap) bool {
		for _, p := range nm.Peers {
			if holds(p.ViaRoutes) != (router != nil && p.Name == router.name) {
				return false
			}
		}
		return router == nil || peerIn(nm, router.name) != nil
	})
	deadline := time.Now().Add(convergeTimeout)
	for {
		n.mu.Lock()
		rec := n.wgrec
		n.mu.Unlock()
		if slices.ContainsFunc(rec.allowedIPs(), func(p netip.Prefix) bool { return p.Contains(a) }) == (router != nil) {
			return
		}
		if time.Now().After(deadline) {
			m.need8("T2", false, "%s's WireGuard never followed the via routes of site %d: %v", n.name, site, rec.allowedIPs())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// visits is how many connections the NAS of r's branch got.
func visits(r *m8node) int { return len(r.office.host("nas").sources()) }

// TestM8bVia (§0.9): the laptop reaches the NAS of branch 8 and not the one
// of branch 7, which has the same address, until the ACL names it; only the
// port of the rule; each NAS sees its router; the plain address leads
// nowhere; and the LAN opens nothing towards the laptop.
func TestM8bVia(t *testing.T) {
	t.Parallel()
	m := lab8(t, officeACL8(nasRule("nas8", "@site:8", portHTTPS)))
	r1, r2, lap := m.branches(7, 8)
	m.waitViaRoute(lap, 8, r2)
	m.waitViaRoute(lap, 7, nil)
	nas7, nas8 := m.nasAt(lap, 7), m.nasAt(lap, 8)

	c := lap.reach(nas8, portHTTPS)
	if got := r2.office.host("nas").lastSource(); got != r2.office.router[0] {
		t.Fatalf("the NAS of site 8 saw %s, want r2's LAN IP (Q12)", got)
	}
	lap.unreachable(nas8, portSSH)
	lap.unreachable(nas7, portHTTPS)
	lap.unreachable(branchNAS, portHTTPS)
	if n := visits(r1); n != 0 {
		t.Fatalf("the NAS of site 7 got %d connections meant for site 8", n)
	}
	for _, x := range []struct {
		to   string
		port int
		want bool
	}{{"host:nas@site:8", portHTTPS, true}, {"host:nas@site:8", portSSH, false}, {"192.168.1.10@site:7", portHTTPS, false}} {
		res, err := m.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: "node:laptop", To: x.to, Port: x.port})
		if err != nil || res.Allowed != x.want {
			t.Errorf("access/check laptop → %s:%d: %+v %v, want allowed %v", x.to, x.port, res, err, x.want)
		}
	}
	blockedLAN(t, r2.office.host("nas"), lap.IP(), portHTTPS)

	// Site 7 too: each address leads to its own branch, with r1 keeping the
	// source of what it routes as plain IPv4.
	m.putACL8("lab", officeACL8(nasRule("nas7", "@site:7", portHTTPS), nasRule("nas8", "@site:8", portHTTPS)))
	m.waitViaRoute(lap, 7, r1)
	before := visits(r2)
	lap.reach(nas7, portHTTPS)
	if got := r1.office.host("nas").lastSource(); got != r1.office.router[0] || visits(r2) != before {
		t.Fatalf("the NAS of site 7 saw %s (want r1's LAN IP); site 8 got %d more", got, visits(r2)-before)
	}
	if err := echoWithin(c, 4*echoTimeout); err != nil {
		t.Fatalf("the connection to site 8 did not survive a rule for site 7: %v", err)
	}
	m.putACL8("lab", officeACL8(nasRule("nas7", "@site:7", portHTTPS)))
	waitCut(t, c, "laptop → site 8 after its rule went")
	lap.reach(nas7, portHTTPS)
}

// TestM8bViaDNS (§0.9): the synthetic names.
func TestM8bViaDNS(t *testing.T) {
	t.Parallel()
	m := lab8(t, officeACL8(nasRule("nas8", "@site:8", portHTTPS)))
	_, r2, lap := m.branches(7, 8)
	m.waitViaRoute(lap, 8, r2)
	nas8 := m.nasAt(lap, 8)
	ask := func(name string, qt dnsmessage.Type) (*dnsmessage.Message, error) {
		return lap.resolver().query(name, qt)
	}

	var got netip.Addr
	deadline := time.Now().Add(convergeTimeout)
	for got != nas8 {
		msg, err := ask("192-168-1-10-via-8.mesh", dnsmessage.TypeAAAA)
		if err == nil && len(msg.Answers) == 1 {
			if a, ok := msg.Answers[0].Body.(*dnsmessage.AAAAResource); ok {
				got = netip.AddrFrom16(a.AAAA)
			}
		}
		if time.Now().After(deadline) {
			m.need8("T3", false, "AAAA 192-168-1-10-via-8.mesh: %+v %v, want %s", msg, err, nas8)
		}
		time.Sleep(20 * time.Millisecond)
	}
	lap.reach(got, portHTTPS)

	if msg, err := ask("192-168-1-10-via-8.mesh", dnsmessage.TypeA); err != nil || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 0 {
		t.Errorf("A of a via name: %+v %v, want NODATA", msg, err)
	}
	if msg, err := ask("192-168-1-10-via-7.mesh", dnsmessage.TypeAAAA); err != nil || msg.RCode != dnsmessage.RCodeNameError {
		t.Errorf("a name of a site without routes for the laptop: %+v %v, want NXDOMAIN", msg, err)
	}
	if msg, err := ask(via.Reverse6(nas8), dnsmessage.TypePTR); err != nil || len(msg.Answers) != 1 {
		t.Errorf("PTR of %s: %+v %v", nas8, msg, err)
	} else if p, ok := msg.Answers[0].Body.(*dnsmessage.PTRResource); !ok || p.PTR.String() != "192-168-1-10-via-8.mesh." {
		t.Errorf("PTR of %s: %v", nas8, msg.Answers[0].Body)
	}
	if msg, err := ask(via.Reverse6(m.nasAt(lap, 7)), dnsmessage.TypePTR); err != nil || msg.RCode != dnsmessage.RCodeNameError {
		t.Errorf("PTR of another site: %+v %v, want NXDOMAIN", msg, err)
	}
}

// goesSilent kills n (no relnet down) and lets the control notice.
func (m *m8env) goesSilent(n *m8node) {
	m.t.Helper()
	n.cancel()
	_ = n.waitExit()
	m.clk.Advance(livenessWindow + 5*time.Second)
	m.wake("lab")
}

// TestM8bSitesAndHA (§0.10): the same prefix without sites is high
// availability, as in M5; in two sites nobody serves its plain address and
// no router ever takes over another office; in one site it is high
// availability again, also by @site:N.
func TestM8bSitesAndHA(t *testing.T) {
	t.Parallel()
	m := lab8(t, officeACL8(nasRule("plain", "", portHTTPS)))
	r1, r2, lap := m.branches(0, 0)
	m.waitPrimary("lab", "r1", branchLAN.String(), convergeTimeout)
	m.waitAllowed(lap.m5node, netip.PrefixFrom(branchNAS, 32))
	lap.reach(branchNAS, portHTTPS)
	if visits(r1) == 0 || visits(r2) != 0 {
		t.Fatalf("visits %d and %d, want only r1, the primary", visits(r1), visits(r2))
	}

	m.putACL8("lab", officeACL8(nasRule("plain", "", portHTTPS), nasRule("nas7", "@site:7", portHTTPS), nasRule("nas8", "@site:8", portHTTPS)))
	m.setSite("lab", "r1", 7)
	m.setSite("lab", "r2", 8)
	m.waitVia(r1, 7)
	m.waitVia(r2, 8)
	m.waitViaRoute(lap, 7, r1)
	m.waitViaRoute(lap, 8, r2)
	for _, r := range []string{"r1", "r2"} {
		x := m.route("lab", r, branchLAN.String())
		if x == nil || x.Primary || x.Warning == nil || *x.Warning != "routes_overlap_no_site" {
			t.Fatalf("route of %s %+v, want nobody serving it, with a warning", r, x)
		}
	}
	lap.eventuallyUnreachable(branchNAS, portHTTPS, cutWithin)
	lap.reach(m.nasAt(lap, 8), portHTTPS)

	_, err := m.trySite("lab", "r2", 0)
	if ce := apiErr(err); ce == nil || ce.Status != http.StatusConflict || ce.Code != "site_conflict" {
		t.Fatalf("taking away a site the ACL names: %v, want 409 site_conflict", err)
	}

	// Branch 8 goes silent: branch 7 is another office.
	before := visits(r1)
	m.goesSilent(r2)
	m.waitViaRoute(lap, 8, nil)
	lap.unreachable(m.nasAt(lap, 8), portHTTPS)
	lap.unreachable(branchNAS, portHTTPS)
	if visits(r1) != before {
		t.Fatalf("branch 7 got %d connections meant for branch 8", visits(r1)-before)
	}

	// A second router of site 7 does take over from r1.
	r3 := m.upRouter8("r3", branchOffice(t), m8Opts{})
	m.setSite("lab", "r3", 7)
	m.waitVia(r3, 7)
	lap.reach(m.nasAt(lap, 7), portHTTPS)
	if visits(r3) != 0 {
		t.Fatal("r3 took site 7 from r1, which is up")
	}
	m.goesSilent(r1)
	m.waitViaRoute(lap, 7, r3)
	lap.reach(m.nasAt(lap, 7), portHTTPS)
	if visits(r3) == 0 {
		t.Fatal("site 7 answers, but not through r3")
	}
}

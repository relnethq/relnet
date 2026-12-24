package e2e

// M7b scenarios (§0 goals 3-7): two offices
// joined through the mesh (site-to-site, masqueraded by default and with
// the real source when both routers ask), the real source towards the
// LAN (mesh → LAN) and from it (LAN → mesh), the exit node that keeps
// masquerading, and the MSS clamp (streams A and F). The routers' nft is
// the hub of m7site_test.go; what the agents get and install (rules,
// site and return routes, keep pairs, clamp) is real. Gated on A1-A3 and
// F1-F4 while those streams are apart.

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
)

// siteRule is §7's site-to-site rule: office A → office B on ports.
func siteRule(ports ...int) aclRule {
	return aclRule{ID: "site", Src: []string{"host:oficina-a"}, Dst: []string{"host:oficina-b"}, Ports: ports}
}

// twoOffices starts r1 (office A, -lan-ingress 10.1.0.0/24) and r2
// (office B; with exit, also the exit node with the Internet behind it)
// on network lab with officeACL7, keepA/keepB = -snat-subnet-routes=false
// on each.
func (m *m7env) twoOffices(keepA, keepB, exit bool) (r1, r2 *m7node) {
	m.t.Helper()
	m.network("lab", "grants")
	m.putACL("lab", officeACL7())
	r1 = m.upOffice("r1", 'A', false, m7Opts{m6Opts: m6Opts{lanIngress: []netip.Prefix{officeA}}, keepSrc: keepA})
	r2 = m.upOffice("r2", 'B', exit, m7Opts{keepSrc: keepB})
	return r1, r2
}

// reachLAN is m6host.reach that turns "never" into the gate of block.
func (m *m7env) reachLAN(h *m7host, block string, to netip.Addr, port uint16) {
	m.t.Helper()
	var err error
	for range 3 {
		var ok bool
		if ok, err = m.tryReach(h, to, port); ok {
			return
		}
	}
	m.need7(block, false, "%s → %s:%d never echoed: %v", h.name, to, port, err)
}

// tryReach is one try of reachLAN, for a path that must work (blockedLAN is
// the negative: it looks at the dial alone).
func (m *m7env) tryReach(h *m7host, to netip.Addr, port uint16) (bool, error) {
	c, err := h.dialTCP(to, port, convergeTimeout/3)
	if err != nil {
		return false, err
	}
	defer c.Close()
	if err := echoFresh(c); err != nil {
		return false, err
	}
	return true, nil
}

// blockedLAN asserts that h cannot open to:port.
func blockedLAN(t *testing.T, h *m7host, to netip.Addr, port uint16) {
	t.Helper()
	if c, err := h.dialTCP(to, port, blockedDial); err == nil {
		c.Close()
		t.Fatalf("%s → %s:%d got through, want blocked", h.name, to, port)
	}
}

// TestM7bSiteMasquerade (§0.3): with the rule host:oficina-a →
// host:oficina-b :443, a1 opens b1:443 and not :22; b1 opens nothing in
// office A; b1 sees r2's LAN IP. r1 installed 10.2.0.0/24 without
// -accept-routes (site_routes, Q11); revoking the rule cuts the open
// connection.
func TestM7bSiteMasquerade(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	r1, r2 := m.twoOffices(false, false, false)
	m.putACL7("A1", "lab", officeACL7(siteRule(portHTTPS)))
	nm := m.netmap(r1.m5node)
	if p := peerIn(nm, "r2"); p == nil || !slices.Contains(p.SiteRoutes, officeB.String()) {
		m.need7("A2", false, "r1's view of r2 has no site_routes 10.2.0.0/24: %+v", p)
	}
	m.waitSiteRoute(r1, "F3", officeB)
	m.waitLANRule(r1, "F2", a1IP, b1IP, portHTTPS, false)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	m.reachLAN(a1, "F3", b1IP, portHTTPS)
	if got := b1.lastSource(); got != r2.office.lanIP() {
		t.Fatalf("b1 saw %s, want r2's LAN IP %s (masquerade, Q6)", got, r2.office.lanIP())
	}
	blockedLAN(t, a1, b1IP, portSSH)
	blockedLAN(t, b1, a1IP, portSSH)
	if _, clamp, _ := r1.office.site.state(); !clamp {
		if _, clamp2, _ := r2.office.site.state(); !clamp2 {
			m.need7("F3", false, "neither router turned the MSS clamp on (Site.Set clampMSS)")
		}
	}
	// access/check: a1 → b1:443 goes through r1 and r2, seen as r2.
	res, err := m.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: a1IP.String(), To: b1IP.String(), Port: portHTTPS})
	if err != nil || !res.Allowed || !slices.Equal(res.ViaRouters, []string{"r1", "r2"}) {
		m.need7("A3", false, "access/check a1 → b1:443: %+v %v, want allowed via [r1 r2]", res, err)
	}

	c, err := a1.dialTCP(b1IP, portHTTPS, convergeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echoFresh(c); err != nil {
		t.Fatalf("a1 → b1:443 open connection: %v", err)
	}
	m.putACL("lab", officeACL7())
	waitCut(t, c, "a1 → b1:443 after the site rule went")
}

// TestM7bSiteRealIP (§0.3-§0.4, Q6): both routers with
// -snat-subnet-routes=false: b1 sees a1's real address; r1 is the only
// peer of r2 allowed to bring 10.1.0.0/24 (return_routes on r2), the site
// rule on r2 is for :443 only, and with only one of the two routers
// keeping the source it stays masqueraded.
func TestM7bSiteRealIP(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	r1, r2 := m.twoOffices(true, true, false)
	m.putACL7("A1", "lab", officeACL7(siteRule(portHTTPS)))
	if p := peerIn(m.netmap(r2.m5node), "r1"); p == nil || !slices.Contains(p.ReturnRoutes, officeA.String()) {
		m.need7("A2", false, "r2's view of r1 has no return_routes 10.1.0.0/24: %+v", p)
	}
	m.waitLANRule(r1, "F2", a1IP, b1IP, portHTTPS, true)
	m.waitSiteRule(r2, "F3", a1IP, b1IP, portHTTPS)
	m.waitSiteRoute(r2, "F4", officeA)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	m.reachLAN(a1, "F3", b1IP, portHTTPS)
	if got := b1.lastSource(); got != a1IP {
		t.Fatalf("b1 saw %s, want a1's real %s", got, a1IP)
	}
	blockedLAN(t, a1, b1IP, portSSH)
	if st := m.waitStatus7(r2, "F4", "routes.return 10.1.0.0/24", func(st *agent.Status) bool {
		return st.Routes != nil && slices.Contains(st.Routes.Return, officeA.String())
	}); st.Routes.SNAT == nil || *st.Routes.SNAT {
		t.Fatalf("r2 status routes.snat %v, want false", st.Routes.SNAT)
	}
}

// TestM7bSiteOneSideKeeps (Q6): only r2 asks for the real source: the
// site-to-site flow is masqueraded (r1 SNATs, r2 sees r1's mesh IP and
// masquerades towards b1 or not), never with a1's address.
func TestM7bSiteOneSideKeeps(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	r1, r2 := m.twoOffices(false, true, false)
	m.putACL7("A1", "lab", officeACL7(siteRule(portHTTPS)))
	m.waitLANRule(r1, "F2", a1IP, b1IP, portHTTPS, false)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	m.reachLAN(a1, "F3", b1IP, portHTTPS)
	if got := b1.lastSource(); got == a1IP {
		t.Fatalf("b1 saw a1's real %s with only r2 keeping the source", got)
	}
	if p := peerIn(m.netmap(r2.m5node), "r1"); p != nil && len(p.ReturnRoutes) > 0 {
		t.Fatalf("r2 got return_routes %v from r1, which masquerades", p.ReturnRoutes)
	}
}

// TestM7bMeshToLANRealIP (§0.4): r2 with -snat-subnet-routes=false: the
// laptop (tag:laptop → host:oficina-b) reaches b1 and b1 sees the
// laptop's mesh IP; routes list shows snat false.
func TestM7bMeshToLANRealIP(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	_, r2 := m.twoOffices(false, true, false)
	m.putACL("lab", officeACL7(aclRule{ID: "laptop", Src: []string{"tag:laptop"}, Dst: []string{"host:oficina-b"}, AllPorts: true}))
	lap := m.up7("laptop", m.authKey("lab", "laptop"), m7Opts{m6Opts: m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{acceptRoutes: true}}}})
	lap.waitRunning()
	m.waitAllowed(lap.m5node, officeB)
	lap.reach(b1IP, portHTTPS)
	b1 := r2.office.host("b1")
	if got := b1.lastSource(); got != lap.IP() {
		m.need7("F1", got == r2.office.lanIP(), "b1 saw %s, want the laptop's %s (r2 still masquerades its routes)", got, lap.IP())
		t.Fatalf("b1 saw %s, want the laptop's mesh IP %s", got, lap.IP())
	}
	if rt := m.route("lab", "r2", officeB.String()); rt == nil {
		t.Fatal("no route r2 10.2.0.0/24")
	}
	snat := m.waitNode("lab", "r2", "A3", "routes.snat false", func(n cc.Node) bool { return n.Routes.SNAT != nil && !*n.Routes.SNAT })
	_ = snat
}

// TestM7bLANSrc (§0.5): r1 with -snat-subnet-routes=false and
// -lan-ingress: logs (M7) sees the printer as 10.1.0.8 and only from r1
// (return_routes), :22 stays closed; an M6 node (no lan_src) receiving
// from the same printer sees r1 (SNAT, M6).
func TestM7bLANSrc(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	m.network("lab", "grants")
	m.putACL("lab", officeACL7())
	r1 := m.upOffice("r1", 'A', false, m7Opts{m6Opts: m6Opts{lanIngress: []netip.Prefix{netip.MustParsePrefix("10.1.0.8/32")}}, keepSrc: true})
	logs := m.up7("logs", m.authKey("lab", "syslog"), m7Opts{})
	old := m.up7("old-logs", m.authKey("lab", "syslog"), m7Opts{m6: true})
	logs.waitRunning()
	old.waitRunning()
	seen, oldSeen := logs.udpListen(portSyslog), old.udpListen(portSyslog)
	logs.listen(portSSH)
	m.putACL7("A1", "lab", officeACL7(aclRule{ID: "printer", Src: []string{"host:printer"}, Dst: []string{"tag:syslog"}, Ports: []int{portSyslog}}))
	m.waitLANRule(r1, "F2", printerAIP, logs.IP(), portSyslog, true)
	if p := peerIn(m.netmap(logs.m5node), "r1"); p == nil || !slices.Contains(p.ReturnRoutes, "10.1.0.8/32") {
		m.need7("A2", false, "logs' view of r1 has no return_routes 10.1.0.8/32: %+v", p)
	}
	printer := r1.office.host("printer")
	printer.udpReach(t, logs.IP(), portSyslog)
	if src := seen.all(); !slices.Contains(src, printerAIP) {
		m.need7("F2", slices.Contains(src, r1.IP()), "logs saw %v, want the printer's %s", src, printerAIP)
		t.Fatalf("logs saw %v, want the printer's real %s", src, printerAIP)
	}
	if c, err := printer.dialTCP(logs.IP(), portSSH, blockedDial); err == nil {
		c.Close()
		t.Fatal("printer → logs:22 got through")
	}
	printer.udpReach(t, old.IP(), portSyslog)
	if src := oldSeen.all(); !slices.Contains(src, r1.IP()) || slices.Contains(src, printerAIP) {
		t.Fatalf("the M6 node saw %v, want r1's %s (SNAT as M6)", src, r1.IP())
	}
	if p := peerIn(m.netmap(old.m5node), "r1"); p != nil && len(p.ReturnRoutes) > 0 {
		t.Fatalf("an M6 node got return_routes %v", p.ReturnRoutes)
	}
}

// TestM7bExitKeepsNAT (§0.6, H6): r2 is also the exit node with
// -snat-subnet-routes=false; whoever uses it reaches the Internet, which
// sees r2's address.
func TestM7bExitKeepsNAT(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	_, r2 := m.twoOffices(false, true, true)
	m.putACL("lab", officeACL7(aclRule{ID: "net", Src: []string{"tag:laptop"}, Dst: []string{"autogroup:internet"}, AllPorts: true}))
	lap := m.up7("laptop", m.authKey("lab", "laptop"), m7Opts{m6Opts: m6Opts{m5Opts: m5Opts{exitNode: "r2"}}})
	lap.waitRunning()
	// F1: the forwarder gets SNAT (the exit) with SNATRoutes false and the
	// router's routes; before it, -snat-subnet-routes=false is M5's
	// -snat=false and the exit has no NAT at all (H6).
	if on, c, _ := r2.office.fwd.state(); !on || !c.SNAT || c.SNATRoutes || !slices.Contains(c.Routes, officeB) {
		m.need7("F1", false, "r2's forwarder %+v: want SNAT (exit) with SNATRoutes false and Routes [10.2.0.0/24]", c)
	}
	web := r2.office.host("web")
	lap.reach(internetIP, 80)
	if got := web.lastSource(); got != r2.office.wanIP() {
		t.Fatalf("the Internet saw %s, want r2's %s (the exit always masquerades)", got, r2.office.wanIP())
	}
}

// TestM7bMSS (§0.7, Q16): a bulk copy from a1 to b1 across 1500 → 1280 →
// 1500 with "fragmentation needed" filtered goes through: the routers
// clamp the MSS.
func TestM7bMSS(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	r1, r2 := m.twoOffices(false, false, false)
	m.putACL7("A1", "lab", officeACL7(siteRule(portHTTPS, portDiscard)))
	m.waitLANRule(r1, "F2", a1IP, b1IP, portDiscard, false)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	m.reachLAN(a1, "F3", b1IP, portHTTPS)
	if !r1.office.site.clamping() && !r2.office.site.clamping() {
		m.need7("F3", false, "no MSS clamp on either router")
	}
	if ok, err := a1.bulkTo(b1, 512<<10, convergeTimeout); !ok || err != nil {
		t.Fatalf("512 KiB a1 → b1: done %v, %v (b1 got %d)", ok, err, b1.discarded.Load())
	}
}

package e2e

// TestDemoM7: the demo of scripts/demo-m7.sh without root, in one
// scenario (scripts/demo-m7.sh is its twin on network namespaces). Each
// part is gated on the stream it needs (I, A, F) while they are apart.

import (
	"net/netip"
	"slices"
	"testing"

	cc "relnet/internal/controlclient"
)

// restartOffice stops router r and starts it again from its state
// directory with -snat-subnet-routes=false or not, on a fresh copy of its
// office (the hosts are new: what they saw starts empty).
func (m *m7env) restartOffice(r *m7node, which byte, wan, keep bool, lanIngress []netip.Prefix) *m7node {
	m.t.Helper()
	if err := r.stop(); err != nil {
		m.t.Fatalf("%s: stop: %v", r.name, err)
	}
	s := officeSite(which, wan)
	o := m7Opts{office: s, keepSrc: keep}
	o.stateDir, o.exit, o.lanIngress = r.stateDir, wan, lanIngress
	o.advertise = []netip.Prefix{s.segs[0].prefix}
	o.port = r.port
	n := m.up7(r.name, "", o)
	n.waitRunning()
	m.waitPrimary("lab", r.name, s.segs[0].prefix.String(), convergeTimeout)
	return n
}

func TestDemoM7(t *testing.T) {
	t.Parallel()
	gh := newFakeGitHub(t, "v0.7.0")
	m := newM7(t, m7Config{sso: true, gh: gh})
	m.network("lab", "grants")
	m.putACL("lab", officeACL7())

	// §0.1-§0.2: inventory and managed by.
	adminTok := m.adminLogin("admin@example.com")
	ci := m.authKeyAs(adminTok, "lab", "ci")
	runner := m.up7("ci-runner", ci.Key, m7Opts{})
	db1 := m.up7("db1", m.authKey("lab", "db"), m7Opts{version: "v0.6.0"})
	runner.waitRunning()
	db1.waitRunning()
	m.waitNode("lab", "db1", "I1", "agent_version v0.6.0", func(n cc.Node) bool {
		return n.AgentVersion != nil && *n.AgentVersion == "v0.6.0"
	})
	m.requireM7(m7aRelease...)
	m.waitRelease("latest v0.7.0", func(r *cc.Release) bool { return r.Latest != nil && *r.Latest == "v0.7.0" })
	m.waitNode("lab", "db1", "I2", "update_available", func(n cc.Node) bool { return n.UpdateAvailable })
	if m.apiNode("lab", "ci-runner").UpdateAvailable {
		t.Fatal("a dev agent is marked update available")
	}
	m.waitNode("lab", "ci-runner", "I3", "managed_by user:admin@example.com", func(n cc.Node) bool {
		return n.ManagedBy != nil && *n.ManagedBy == "user:admin@example.com"
	})

	// §0.3: site-to-site with masquerade.
	lanA := []netip.Prefix{officeA}
	r1 := m.upOffice("r1", 'A', false, m7Opts{m6Opts: m6Opts{lanIngress: lanA}})
	r2 := m.upOffice("r2", 'B', true, m7Opts{})
	logs := m.up7("logs", m.authKey("lab", "syslog"), m7Opts{})
	lap := m.up7("laptop", m.authKey("lab", "laptop"), m7Opts{m6Opts: m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{acceptRoutes: true}}}})
	logs.waitRunning()
	lap.waitRunning()
	acl := officeACL7(siteRule(portHTTPS, portDiscard),
		aclRule{ID: "printer", Src: []string{"host:printer"}, Dst: []string{"tag:syslog"}, Ports: []int{portSyslog}},
		aclRule{ID: "laptop", Src: []string{"tag:laptop"}, Dst: []string{"host:oficina-b", "autogroup:internet"}, AllPorts: true})
	m.putACL7("A1", "lab", acl)
	m.waitLANRule(r1, "F2", a1IP, b1IP, portHTTPS, false)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	m.reachLAN(a1, "F3", b1IP, portHTTPS)
	if got := b1.lastSource(); got != r2.office.lanIP() {
		t.Fatalf("b1 saw %s, want r2's LAN IP (masquerade)", got)
	}
	blockedLAN(t, a1, b1IP, portSSH)
	blockedLAN(t, b1, a1IP, portSSH)

	// §0.4 and §0.6: r2 keeps the source (b1 sees the laptop) and is
	// still a masquerading exit.
	r2 = m.restartOffice(r2, 'B', true, true, nil)
	b1 = r2.office.host("b1")
	m.waitAllowed(lap.m5node, officeB)
	lap.reach(b1IP, portHTTPS)
	if got := b1.lastSource(); got != lap.IP() {
		m.need7("F1", false, "b1 saw %s, want the laptop's %s", got, lap.IP())
	}

	// §0.5: r1 keeps the source too: logs sees the printer; a1 → b1 keeps
	// a1's address (both routers ask, Q6).
	r1 = m.restartOffice(r1, 'A', false, true, lanA)
	seen := logs.udpListen(portSyslog)
	m.waitLANRule(r1, "F2", printerAIP, logs.IP(), portSyslog, true)
	r1.office.host("printer").udpReach(t, logs.IP(), portSyslog)
	if src := seen.all(); !slices.Contains(src, printerAIP) {
		m.need7("F2", false, "logs saw %v, want the printer's %s", src, printerAIP)
	}
	a1 = r1.office.host("a1")
	m.waitLANRule(r1, "F2", a1IP, b1IP, portHTTPS, true)
	m.reachLAN(a1, "F3", b1IP, portHTTPS)
	if got := b1.lastSource(); got != a1IP {
		m.need7("F3", false, "b1 saw %s, want a1's %s", got, a1IP)
	}

	// §0.7: the bulk copy across the two offices.
	if ok, err := a1.bulkTo(b1, 512<<10, convergeTimeout); !ok || err != nil {
		t.Fatalf("bulk a1 → b1: %v %v", ok, err)
	}
}

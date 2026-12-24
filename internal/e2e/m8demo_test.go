package e2e

// TestDemoM8a and TestDemoM8b: the demos of scripts/demo-m8.sh without root,
// each in one scenario (scripts/demo-m8.sh is their twin on systemd and
// network namespaces).

import (
	"slices"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

// TestDemoM8a (§0.2-§0.6): a signed release, one agent updated by hand, a
// tampered binary refused, one that does not start undone, the rest by the
// rollout, and a rotation over the relay without a new relay connection.
func TestDemoM8a(t *testing.T) {
	t.Parallel()
	src := newReleaseSource(t)
	src.publish("v0.8.1")
	m := newM8(t, m8Config{src: src, relay: true})
	m.network("lab", "grants")
	m.putACL("lab", officeACL8(aclRule{ID: "db", Src: []string{"tag:laptop"}, Dst: []string{"tag:db"}, Ports: []int{5432}},
		aclRule{ID: "back", Src: []string{"tag:db"}, Dst: []string{"tag:laptop"}, Ports: []int{5432}})) // rotateOverRelay tries both ways

	// §0.2: the control verified it and has the binary.
	m.waitStored("v0.8.1")

	// §0.6, between two agents that only have the relay.
	relayed := func(name, tag string) (*m8node, *relayConns) {
		var o m8Opts
		var conns *relayConns
		o.forcePath, o.endpoints, o.serves = "relay", []string{}, []uint16{5432}
		o.controlURL, conns = relayCounter(t, m.url)
		n := m.up8(name, m.authKey("lab", tag), o)
		n.waitRunning()
		return n, conns
	}
	far, farConns := relayed("far", "db")
	lap, lapConns := relayed("laptop", "laptop")

	// §0.3: the admin updates db1, which comes back by itself.
	db1 := m.upBox("db1", m.trust(), dbServer)
	lap.reach(db1.IP(), 5432)
	m.update("lab", "db1", "v0.8.1")
	m.waitUpdate("lab", "db1", "v0.8.1", cc.UpdateDone)
	db1.waitRunning()
	lap.reach(db1.IP(), 5432)

	// §0.3: the control sends db2 another binary.
	b2 := m.trust()
	b2.corrupt.Store(true)
	db2 := m.upBox("db2", b2, dbServer)
	m.update("lab", "db2", "")
	m.failedWith("db2", "v0.8.1", "bad_signature")
	if got := b2.boots(); !slices.Equal(got, []string{"v0.8.0"}) {
		t.Fatalf("db2 started %v", got)
	}
	lap.reach(db2.IP(), 5432)

	// §0.4: the binary does not start on db3.
	b3 := m.trust().makes("v0.8.1", crash)
	db3 := m.upBox("db3", b3, dbServer)
	m.update("lab", "db3", "")
	m.failedWith("db3", "v0.8.1", "rolled_back: crash_loop")
	db3.waitRunning()
	lap.reach(db3.IP(), 5432)

	// §0.5: a new release for everybody, and an agent run by hand.
	var hand m8Opts
	hand.version = "v0.8.0"
	m.up8("byhand", m.authKey("lab", "db"), hand).waitRunning()
	b2.corrupt.Store(false)
	src.publish("v0.8.2")
	m.nextSourceRead("lab")
	m.waitStored("v0.8.2")
	m.autoUpdate("auto")
	services := []string{"db1", "db2", "db3"}
	m.tickUntil("every service on v0.8.2", func() bool {
		return !slices.ContainsFunc(services, func(n string) bool { return m.runs(n) != "v0.8.2" })
	})
	if n := m.apiNode("lab", "byhand"); !n.UpdateAvailable || n.UpdateBlocked == nil || *n.UpdateBlocked != "no_supervisor" {
		t.Fatalf("byhand: available %v, %s; want it only marked, no_supervisor", n.UpdateAvailable, updateText(n))
	}
	if ev := m.updateEvents(); strings.HasPrefix(ev[len(ev)-1], "failed") {
		t.Fatalf("events %q", ev)
	}

	// §0.6.
	m.rotateOverRelay(far, lap, [2]*relayConns{farConns, lapConns}, 1)
}

// TestDemoM8b (§0.7-§0.10): the two IPv6 offices, the printer, and the two
// branches with the same network, all in one network.
func TestDemoM8b(t *testing.T) {
	t.Parallel()
	m := lab8(t, officeACL8())
	doc := officeACL8(site6Rule(portHTTPS, portDiscard),
		aclRule{ID: "printer", Src: []string{"host:printer6"}, Dst: []string{"tag:syslog"}, Ports: []int{portSyslog}})
	// §0.7: site-to-site, each side with its own source.
	r1, r2 := m.offices6(true, true, doc)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	m.waitLANRule8(r1, a1IP6, b1IP6, portHTTPS, true)
	hostReach(t, a1, b1IP6, portHTTPS)
	if got := b1.lastSource(); got != a1IP6 {
		t.Fatalf("b1 saw %s, want a1's %s", got, a1IP6)
	}
	blockedLAN(t, a1, b1IP6, portSSH)
	blockedLAN(t, b1, a1IP6, portSSH)
	if ok, err := bulk6(a1, b1, b1IP6, 256<<10, convergeTimeout); !ok || err != nil {
		t.Fatalf("bulk a1 → b1: %v %v", ok, err)
	}

	// §0.8.
	logs := m.up8("logs", m.authKey("lab", "syslog"), m8Opts{serves: []uint16{portSyslog}})
	logs.waitRunning()
	m.waitLANRule8(r1, printerIP6, logs.IP6(), portSyslog, true)
	hostReach(t, r1.office.host("printer"), logs.IP6(), portSyslog)
	if got := logs.seen.all(); !slices.Contains(got, printerIP6) {
		t.Fatalf("logs saw %v, want the printer's %s", got, printerIP6)
	}

	// §0.9: two more routers, the branches.
	s7 := m.upRouter8("s7", branchOffice(t), m8Opts{})
	s8 := m.upRouter8("s8", branchOffice(t), m8Opts{})
	m.setSite("lab", "s7", 7)
	m.setSite("lab", "s8", 8)
	m.waitVia(s7, 7)
	m.waitVia(s8, 8)
	doc.Rules = append(doc.Rules, nasRule("nas8", "@site:8", portHTTPS))
	m.putACL8("lab", doc)
	var o m8Opts
	o.acceptRoutes = true
	lap := m.up8("laptop", m.authKey("lab", "laptop"), o)
	lap.waitRunning()
	m.waitViaRoute(lap, 8, s8)
	lap.reach(m.nasAt(lap, 8), portHTTPS)
	if got := s8.office.host("nas").lastSource(); got != s8.office.router[0] {
		t.Fatalf("the NAS saw %s, want its router's LAN IP", got)
	}
	lap.unreachable(m.nasAt(lap, 7), portHTTPS)

	// §0.10: branch 8 goes silent; branch 7 does not answer for it.
	m.goesSilent(s8)
	m.waitViaRoute(lap, 8, nil)
	lap.unreachable(m.nasAt(lap, 8), portHTTPS)
	if n := visits(s7); n != 0 {
		t.Fatalf("branch 7 got %d connections", n)
	}
	hostReach(t, a1, b1IP6, portHTTPS) // and the offices go on
}

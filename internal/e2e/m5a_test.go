package e2e

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
)

// M5a scenarios (§0 goals 4 and 5): groups
// of the identity provider in the ACL (stream G) and short names and tag
// DNS (stream N).

// dbaACL: the people of the IdP group dba-team (through group:dbas) reach
// tag:db on 5432; alice may enroll machines whatever her groups (members
// names her too), so a later sign-in is what changes her groups, not
// whether she may sign in.
func dbaACL() m5ACL {
	return m5ACL{
		TagOwners: labTags(),
		Groups:    map[string][]string{"group:dbas": {"idp:dba-team"}},
		Members:   []string{"group:dbas", "user:alice@example.com"},
		Rules:     []aclRule{{ID: "dbas", Src: []string{"group:dbas"}, Dst: []string{"tag:db"}, Ports: []int{5432}}},
	}
}

// TestM5aIdPGroups (§0.4): alice signs in with groups [dba-team]; the ACL
// says "group:dbas": ["idp:dba-team"], so her laptop reaches tag:db:5432.
// The provider takes her out of the group; on her next sign-in (here, the
// enrolment of a second machine) relnet stores the new groups and the
// first laptop loses the access in < 2 s, with a user.updated event.
func TestM5aIdPGroups(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM5(t, m5SSO)
	m.network("lab", "grants")
	m.requireM5(m5aGroups...)
	db := m.up5("db", m.authKey("lab", "db"), m5Opts{})
	db.listen(5432)
	m.putACL("lab", dbaACL())

	br := newBrowser(t)
	lap := m.enroll5("laptop", br, m5Opts{})
	u := m.user("alice@example.com")
	m.need("G2", slices.Equal(u.Groups, []string{"dba-team"}), "alice's groups after sign-in are %q, want [dba-team] (userGroupsSeen)", u.Groups)
	if u.GroupsUpdatedAt == nil {
		t.Error("alice has groups but no groups_updated_at")
	}
	conn := lap.connect(db.node, 5432)
	if res, err := m.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "user:alice@example.com", To: "node:db", Port: 5432}); err != nil || !res.Allowed {
		t.Errorf("access check user:alice → db:5432: %+v %v, want allowed (idp: resolved)", res, err)
	}

	m.idp.SetGroups("web-team") // the provider's admin moves her
	lap2 := m.enroll5("laptop2", br, m5Opts{})
	took := lap.eventuallyUnreachableNode(db.node, 5432, cutWithin)
	t.Logf("laptop lost db:5432 %s after alice signed in without dba-team", took.Round(time.Millisecond))
	waitCut(t, conn, "laptop → db:5432 after leaving dba-team")
	lap2.blocked(db.node, 5432)
	if u := m.user("alice@example.com"); !slices.Equal(u.Groups, []string{"web-team"}) {
		t.Errorf("alice's groups %q, want [web-team]", u.Groups)
	}
	ev := m.waitServerEvent("user.updated", func(e cc.Event) bool {
		var d struct {
			Removed []string `json:"groups_removed"`
		}
		return json.Unmarshal(e.Data, &d) == nil && slices.Contains(d.Removed, "dba-team")
	})
	t.Logf("event %s %s", ev.Type, ev.Data)

	// The claim disappears (provider misconfigured): no groups, fail closed.
	m.idp.SetGroups()
	m.enroll5("laptop3", br, m5Opts{})
	if u := m.user("alice@example.com"); len(u.Groups) != 0 {
		t.Errorf("groups without a claim: %q, want none", u.Groups)
	}
}

// TestM5aTagDNS (§0.5): db.tag.mesh answers the IPs of every tag:db node
// the asker may see, and nothing to one that sees none; Access.address of
// a grant to tag:db is db.tag.mesh:5432 (Q11); tag_names off removes the
// names. Short names (search, Q10) are off by default and, once the admin
// turns them on, reach the OS resolver of the agent as a search domain.
func TestM5aTagDNS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM5(t)
	m.network("lab", "grants")
	m.requireM5(m5aDNS...)
	db1 := m.up5("db1", m.authKey("lab", "db"), m5Opts{})
	db2 := m.up5("db2", m.authKey("lab", "db"), m5Opts{})
	runner := m.up5("runner", m.authKey("lab", "ci"), m5Opts{m4Opts: m4Opts{dns: true}})
	other := m.up5("other", m.authKey("lab"), m5Opts{m4Opts: m4Opts{dns: true}})
	db1.listen(5432)
	db2.listen(5432)
	m.putACL("lab", ciDB())

	want := []netip.Addr{db1.IP(), db2.IP()}
	slices.SortFunc(want, netip.Addr.Compare)
	runner.waitTagAs("db.tag.mesh", want)
	runner.waitTagAs("db.tag.lab.mesh", want)
	other.waitRcode("db.tag.mesh", dnsmessage.RCodeNameError) // sees no tag:db node
	runner.connectName("db.tag.mesh:5432")

	a := m.grant("lab", cc.AccessCreate{Subject: "node:other", Target: "tag:db", Ports: []int{5432}, TTL: "1h"})
	if a.Address == nil || *a.Address != "db.tag.mesh:5432" {
		t.Errorf("access to tag:db: address %v, want db.tag.mesh:5432", a.Address)
	}
	m.revoke("lab", a.ID)

	// Short names: off by default; on → the search domain reaches the OS.
	if s := runner.dnscfg.Current(); s != nil && len(s.Search) != 0 {
		t.Fatalf("search domains %q with search off (default), want none", s.Search)
	}
	on, off := true, false
	if _, err := m.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, Search: &on}); err != nil {
		t.Fatalf("dns set -search on: %v", err)
	}
	if nm := m.netmap(runner); nm.DNS == nil || !slices.Equal(nm.DNS.Search, []string{"mesh"}) {
		t.Fatalf("NetMap.dns.search %+v, want [mesh]", nm.DNS)
	}
	m.waitSearch(runner, []string{"mesh"})
	if _, err := m.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, Search: &off, TagNames: &off}); err != nil {
		t.Fatalf("dns set -search off -tag-names off: %v", err)
	}
	m.waitSearch(runner, nil)
	runner.waitRcode("db.tag.mesh", dnsmessage.RCodeNameError)
}

// waitTagAs waits until name resolves on n to exactly want (sorted).
func (n *m5node) waitTagAs(name string, want []netip.Addr) {
	n.e.t.Helper()
	r := n.resolver()
	deadline := time.Now().Add(convergeTimeout)
	var (
		got []netip.Addr
		err error
	)
	for time.Now().Before(deadline) {
		if got, err = r.lookup(name); err == nil {
			got = slices.Clone(got)
			slices.SortFunc(got, netip.Addr.Compare)
			if slices.Equal(got, want) {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	n.e.t.Fatalf("%s: %s resolves to %v (%v), want %v", n.name, name, got, err, want)
}

// waitSearch waits until n's OS resolver has exactly the search domains
// want (none: nil or empty). The agent side of search is block N2.
func (m *m5env) waitSearch(n *m5node, want []string) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	var got []string
	for {
		if s := n.dnscfg.Current(); s != nil {
			got = s.Search
		} else {
			got = nil
		}
		if slices.Equal(got, want) || (len(got) == 0 && len(want) == 0) {
			return
		}
		if time.Now().After(deadline) {
			m.need("N2", len(want) == 0, "%s: the agent never set search domains %q (dnscfg Settings.Search %q)", n.name, want, got)
			m.t.Fatalf("%s: search domains %q, want %q", n.name, got, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// eventuallyUnreachableNode is eventuallyUnreachable to peer's mesh IP.
func (n *m5node) eventuallyUnreachableNode(peer *node, port uint16, within time.Duration) time.Duration {
	n.e.t.Helper()
	return n.eventuallyUnreachable(peer.IP(), port, within)
}

// waitServerEvent waits for a server-wide event of type typ matching ok.
func (m *m5env) waitServerEvent(typ string, ok func(cc.Event) bool) cc.Event {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		l, err := m.admin.Events(context.Background(), cc.EventsQuery{Types: []string{typ}})
		if err != nil {
			m.t.Fatalf("events: %v", err)
		}
		for _, e := range l.Data {
			if ok(e) {
				return e
			}
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("no matching %s event after %s (%d of that type)", typ, convergeTimeout, len(l.Data))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

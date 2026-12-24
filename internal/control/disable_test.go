package control_test

// M5.1: nodes of people who stop being ACL members are disabled
// (docs/PROTOCOL-M51.md). Runs on SQLite and, with RELNET_TEST_PG, on
// PostgreSQL (newEnv).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

const (
	disACL1 = `{"groups": {"group:eng": ["user:alice@x.com"]}, "members": ["group:eng", "user:bob@x.com"],
 "rules": [{"id": "db", "src": ["group:eng", "user:bob@x.com"], "dst": ["tag:db"], "ports": [5432]}]}`
	// alice leaves group:eng (the members list itself does not change).
	disACL2 = `{"groups": {"group:eng": ["user:carol@x.com"]}, "members": ["group:eng", "user:bob@x.com"],
 "rules": [{"id": "db", "src": ["group:eng", "user:bob@x.com"], "dst": ["tag:db"], "ports": [5432]}]}`
)

// disNet is network lab (grants): db (tag:db, no owner), alice's laptop
// and bob's bobpc, both owned through SSO, under disACL1 (version 1).
func disNet(t *testing.T, e *env) *m4net {
	t.Helper()
	n := newM4Net(e, "lab", "grants")
	n.reg("db", "db")
	n.reg("laptop")
	n.reg("bobpc")
	n.own("laptop", "alice@x.com")
	n.own("bobpc", "bob@x.com")
	n.acl(disACL1)
	return n
}

func disEvents(e *env, after int64, types ...string) []string {
	var out []string
	for _, ev := range e.events(after) {
		if !slices.Contains(types, ev.Type) {
			continue
		}
		node, _ := ev.Data["name"].(string)
		reason := ""
		if d, ok := ev.Data["disabled"].(map[string]any); ok {
			reason = ":" + d["reason"].(string)
		}
		out = append(out, ev.Type+":"+node+reason)
	}
	return out
}

func (n *m4net) node(name string) *cc.Node {
	n.e.t.Helper()
	return must[*cc.Node](n.e.t)(n.e.admin.GetNode(context.Background(), n.name, name))
}

func aclVersion(t *testing.T, e *env) int64 {
	t.Helper()
	return must[*cc.ACL](t)(e.admin.GetACL(context.Background(), "lab")).Version
}

func wantMembersHaveNodes(t *testing.T, err error, want string) {
	t.Helper()
	var ae *cc.Error
	if !errors.As(err, &ae) || ae.Code != "members_have_nodes" || ae.Status != http.StatusConflict {
		t.Fatalf("want 409 members_have_nodes, got %v", err)
	}
	if got := memberNodes(ae.NodesToDisable); got != want {
		t.Fatalf("nodes_to_disable %s, want %s", got, want)
	}
}

// memberNodes renders a MemberNodes list as "user:a=n1,n2;user:b=n3".
func memberNodes(ms []cc.MemberNodes) string {
	var out []string
	for _, m := range ms {
		var ns []string
		for _, n := range m.Nodes {
			ns = append(ns, n.Name)
		}
		if m.UserID == "" {
			return "missing user_id"
		}
		out = append(out, m.User+"="+strings.Join(ns, ","))
	}
	return strings.Join(out, ";")
}

// PUT acl: 409 without confirmation (nothing changes), the preview in
// validate, then ?disable_nodes=true applies it and disables the laptop.
func TestDIS_ACLChangeDisablesExMembers(t *testing.T) {
	e := newEnv(t)
	n := disNet(t, e)
	ctx := context.Background()
	if !slices.Contains(peerNames(n.netmap("db")), "laptop") {
		t.Fatalf("db peers %q", peerNames(n.netmap("db")))
	}
	seq := e.lastSeq()
	_, err := putACL(t, e, "lab", disACL2)
	wantMembersHaveNodes(t, err, "user:alice@x.com=laptop")
	if v := aclVersion(t, e); v != 1 || n.node("laptop").Disabled != nil || len(disEvents(e, seq, "node.disabled", "acl.updated")) != 0 {
		t.Fatalf("a refused change changed something: version %d, laptop %+v", v, n.node("laptop").Disabled)
	}
	// validate previews it (and changes nothing).
	v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(disACL2)))
	if !v.Valid || memberNodes(v.NodesToDisable) != "user:alice@x.com=laptop" || aclVersion(t, e) != 1 {
		t.Fatalf("validate: valid %v nodes_to_disable %s", v.Valid, memberNodes(v.NodesToDisable))
	}
	if v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(disACL1))); v.NodesToDisable == nil || len(v.NodesToDisable) != 0 {
		t.Fatalf("no change, nodes_to_disable %+v", v.NodesToDisable)
	}
	// A bad confirmation is 400.
	_, err = e.admin.Do(ctx, "PUT", "/v1/networks/lab/acl?disable_nodes=yes", json.RawMessage(disACL2), nil, nil)
	wantCode(t, err, "invalid_request")

	e.clock.Advance(time.Minute)
	a := must[*cc.ACL](t)(e.admin.PutACLWith(ctx, "lab", []byte(disACL2), 1, true))
	if a.Version != 2 {
		t.Fatalf("version %d", a.Version)
	}
	d := n.node("laptop").Disabled
	if d == nil || d.Reason != "member_removed" || !strings.HasPrefix(d.By, "token:") || !d.At.Equal(testEpoch.Add(time.Minute)) {
		t.Fatalf("laptop disabled %+v", d)
	}
	if n.node("bobpc").Disabled != nil || n.node("db").Disabled != nil {
		t.Fatal("someone else was disabled")
	}
	if ev := disEvents(e, seq, "node.disabled", "acl.updated"); !slices.Equal(ev, []string{"node.disabled:laptop:member_removed", "acl.updated:"}) {
		t.Fatalf("events %q", ev)
	}
	// Out of every map; its own map is empty but it still polls.
	if p := peerNames(n.netmap("db")); slices.Contains(p, "laptop") || !slices.Contains(p, "bobpc") {
		t.Fatalf("db peers %q", p)
	}
	m := n.netmap("laptop")
	if m.Disabled == nil || m.Disabled.Reason != "member_removed" || len(m.Peers) != 0 || m.NextChangeAt != nil {
		t.Fatalf("laptop map: disabled %+v peers %q", m.Disabled, peerNames(m))
	}
	for _, r := range m.DNS.Records {
		if !strings.Contains(r.Name, "laptop") && !strings.Contains(r.Value, "laptop") {
			t.Fatalf("a disabled node's zone names another node: %+v", r)
		}
	}
	if m := n.netmap("bobpc"); m.Disabled != nil {
		t.Fatalf("bobpc map disabled %+v", m.Disabled)
	}
	self := must[*cc.Node](t)(e.client(n.nodes["laptop"].NodeKey).Self(ctx))
	if self.Disabled == nil || self.Disabled.Reason != "member_removed" {
		t.Fatalf("GET /v1/self disabled %+v", self.Disabled)
	}
	// access/check: unreachable both ways.
	if r := n.check("node:laptop", "node:db", 5432); r.Allowed || r.Reason != "node_disabled" {
		t.Fatalf("laptop → db %+v", r)
	}
	if r := n.check("node:db", "node:laptop", 22); r.Allowed || r.Reason != "node_disabled" {
		t.Fatalf("db → laptop %+v", r)
	}
	if r := n.check("node:bobpc", "node:db", 5432); !r.Allowed {
		t.Fatalf("bobpc → db %+v", r)
	}
	// Listed, with its state.
	nodes := must[[]cc.Node](t)(e.admin.ListNodes(ctx, "lab"))
	found := false
	for _, x := range nodes {
		found = found || (x.Name == "laptop" && x.Disabled != nil)
	}
	if !found {
		t.Fatal("the list lost the disabled laptop")
	}
	// Enable refuses while alice is not a member.
	_, err = e.admin.EnableNode(ctx, "lab", "laptop")
	wantCode(t, err, "not_member")
	// The same document again: identical, nothing to confirm.
	must[*cc.ACL](t)(putACL(t, e, "lab", disACL2))
}

// Rollback: back to a version where alice is a member does not enable her
// laptop; an admin does (node.enabled); rolling forward again needs the
// confirmation.
func TestDIS_RollbackAndEnable(t *testing.T) {
	e := newEnv(t)
	n := disNet(t, e)
	ctx := context.Background()
	must[*cc.ACL](t)(e.admin.PutACLWith(ctx, "lab", []byte(disACL2), 0, true))
	if a := must[*cc.ACL](t)(e.admin.RollbackACL(ctx, "lab", 1)); a.Version != 3 {
		t.Fatalf("rollback version %d", a.Version)
	}
	if n.node("laptop").Disabled == nil || len(n.netmap("laptop").Peers) != 0 {
		t.Fatal("re-adding a member enabled the laptop by itself")
	}
	seq := e.lastSeq()
	en := must[*cc.Node](t)(e.admin.EnableNode(ctx, "lab", "laptop"))
	if en.Disabled != nil {
		t.Fatalf("enable answered %+v", en.Disabled)
	}
	must[*cc.Node](t)(e.admin.EnableNode(ctx, "lab", n.id("laptop"))) // idempotent, by id too
	if ev := disEvents(e, seq, "node.enabled", "node.disabled"); !slices.Equal(ev, []string{"node.enabled:laptop"}) {
		t.Fatalf("events %q", ev)
	}
	if !slices.Contains(peerNames(n.netmap("db")), "laptop") || !slices.Contains(peerNames(n.netmap("laptop")), "db") ||
		n.netmap("laptop").Disabled != nil {
		t.Fatal("enabled laptop not back in the maps")
	}
	// Rolling forward to version 2 takes alice out again.
	_, err := e.admin.RollbackACL(ctx, "lab", 2)
	wantMembersHaveNodes(t, err, "user:alice@x.com=laptop")
	if aclVersion(t, e) != 3 || n.node("laptop").Disabled != nil {
		t.Fatal("a refused rollback changed something")
	}
	seq = e.lastSeq()
	if a := must[*cc.ACL](t)(e.admin.RollbackACLWith(ctx, "lab", 2, true)); a.Version != 4 {
		t.Fatalf("version %d", a.Version)
	}
	if ev := disEvents(e, seq, "node.disabled"); !slices.Equal(ev, []string{"node.disabled:laptop:member_removed"}) {
		t.Fatalf("events %q", ev)
	}
}

// The admin endpoints: by name or id, idempotent, one event per change; a
// node without an owner (or in a network without an ACL) enables freely.
func TestDIS_AdminDisableEnable(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	n := disNet(t, e)
	ctx := context.Background()
	seq := e.lastSeq()
	d1 := must[*cc.Node](t)(e.admin.DisableNode(ctx, "lab", "db"))
	e.clock.Advance(time.Minute)
	d2 := must[*cc.Node](t)(e.admin.DisableNode(ctx, "lab", n.id("db")))
	if d1.Disabled == nil || d1.Disabled.Reason != "admin" || d2.Disabled == nil || !d2.Disabled.At.Equal(d1.Disabled.At) {
		t.Fatalf("disable: %+v then %+v", d1.Disabled, d2.Disabled)
	}
	if p := peerNames(n.netmap("laptop")); slices.Contains(p, "db") {
		t.Fatalf("laptop still sees the disabled db: %q", p)
	}
	// A disabled admin-reason node with no owner enables freely.
	must[*cc.Node](t)(e.admin.EnableNode(ctx, "lab", "db"))
	must[*cc.Node](t)(e.admin.EnableNode(ctx, "lab", "db"))
	if ev := disEvents(e, seq, "node.disabled", "node.enabled"); !slices.Equal(ev, []string{"node.disabled:db:admin", "node.enabled:db"}) {
		t.Fatalf("events %q", ev)
	}
	if !slices.Contains(peerNames(n.netmap("laptop")), "db") {
		t.Fatal("db not back")
	}
	// alice is a member: her laptop, disabled by an admin, enables.
	must[*cc.Node](t)(e.admin.DisableNode(ctx, "lab", "laptop"))
	must[*cc.Node](t)(e.admin.EnableNode(ctx, "lab", "laptop"))
	_, err := e.admin.DisableNode(ctx, "lab", "nope")
	wantCode(t, err, "not_found")
	// A network without an ACL: members do not apply.
	o := newM4Net(e, "other", "grants")
	o.reg("x")
	o.own("x", "alice@x.com")
	must[*cc.Node](t)(e.admin.DisableNode(ctx, "other", "x"))
	if must[*cc.Node](t)(e.admin.EnableNode(ctx, "other", "x")).Disabled != nil {
		t.Fatal("enable in a network without ACL")
	}
	// Webhooks can subscribe to both events.
	must[*cc.Webhook](t)(e.admin.CreateWebhook(ctx, "lab", cc.WebhookCreate{URL: "https://hooks.example.com/x",
		EventTypes: []string{"node.disabled", "node.enabled"}}))
}

// A disabled router is not eligible: its prefixes fail over at once; once
// enabled it does not take them back.
func TestDIS_RouterFailover(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	for _, r := range []string{"r1", "r2"} {
		n.regRT(r, "router")
		n.announce(r, "10.20.0.0/24")
		must[*cc.Node](t)(n.approve(r, "10.20.0.0/24"))
	}
	n.regRT("ci", "ci")
	n.acl(`{"rules": [{"id": "lan", "src": ["tag:ci"], "dst": ["10.20.0.0/24"], "all_ports": true}]}`)
	via := func() string {
		for _, p := range n.netmap("ci").Peers {
			if len(p.Routes) > 0 {
				return p.Name
			}
		}
		return ""
	}
	if n.routesOf("r1").Primary == nil || via() != "r1" {
		t.Fatalf("primary r1? %v via %s", n.routesOf("r1").Primary, via())
	}
	seq := e.lastSeq()
	must[*cc.Node](t)(e.admin.DisableNode(context.Background(), "lab", "r1"))
	if len(n.routesOf("r1").Primary) != 0 || len(n.routesOf("r2").Primary) != 1 || via() != "r2" {
		t.Fatalf("after disabling r1: r1 %v r2 %v via %s", n.routesOf("r1").Primary, n.routesOf("r2").Primary, via())
	}
	if !hasEvent(e, seq, "node.routes_changed") {
		t.Fatal("no node.routes_changed")
	}
	if r := n.check("node:ci", "10.20.0.7", 22); r.Via == nil || *r.Via != "r2" {
		t.Fatalf("check via %+v", r.Via)
	}
	// The sweeper does not make it primary again either.
	n.poll("r1")
	n.poll("r2")
	e.sweep()
	if via() != "r2" {
		t.Fatalf("sweep: via %s", via())
	}
	must[*cc.Node](t)(e.admin.EnableNode(context.Background(), "lab", "r1"))
	n.poll("r1")
	e.sweep()
	if via() != "r2" {
		t.Fatalf("enabled r1 took the prefix back: via %s", via())
	}
	// r2 disabled: r1 again.
	must[*cc.Node](t)(e.admin.DisableNode(context.Background(), "lab", "r2"))
	if via() != "r1" {
		t.Fatalf("after disabling r2: via %s", via())
	}
}

// IdP groups: a sign-in that drops the group making someone a member
// disables their nodes in that network (idp_group_removed); someone who
// is still a member another way keeps theirs.
func TestDIS_IdPGroupLoss(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	s.grpPutACL("lab", `{"groups": {"group:eng": ["idp:eng"]}, "members": ["group:eng", "user:bob@x.com"]}`)
	st, alice := s.grpEnrol("alice@x.com", "sub-alice", []string{"eng"}, cc.InteractiveRegister{Name: "laptop"})
	if st != http.StatusOK {
		t.Fatalf("alice enrols: %d", st)
	}
	if st, _ := s.grpEnrol("bob@x.com", "sub-bob", []string{"eng"}, cc.InteractiveRegister{Name: "bobpc"}); st != http.StatusOK {
		t.Fatalf("bob enrols: %d", st)
	}
	// The preview resolves idp: like enrolment does.
	v := s.grpValidate(`{"groups": {"group:eng": []}, "members": ["group:eng", "user:bob@x.com"]}`)
	if got := memberNodes(v.NodesToDisable); got != "user:alice@x.com=laptop" {
		t.Fatalf("preview %s", got)
	}
	seq := s.lastSeq()
	s.grpLogin("alice@x.com", "sub-alice", "other")
	s.grpLogin("bob@x.com", "sub-bob")
	laptop := must[*cc.Node](t)(s.admin.GetNode(ctx, "lab", "laptop"))
	if d := laptop.Disabled; d == nil || d.Reason != "idp_group_removed" || d.By != "idp" {
		t.Fatalf("laptop disabled %+v", d)
	}
	if d := must[*cc.Node](t)(s.admin.GetNode(ctx, "lab", "bobpc")).Disabled; d != nil {
		t.Fatalf("bob is still a member, bobpc disabled %+v", d)
	}
	if ev := disEvents(s.env, seq, "node.disabled"); !slices.Equal(ev, []string{"node.disabled:laptop:idp_group_removed"}) {
		t.Fatalf("events %q", ev)
	}
	if m := must[*cc.NetMap](t)(s.api(alice.NodeKey).NetMap(ctx, -1, 0)); m.Disabled == nil || len(m.Peers) != 0 {
		t.Fatalf("laptop map %+v %q", m.Disabled, peerNames(m))
	}
	_, err := s.admin.EnableNode(ctx, "lab", "laptop")
	wantCode(t, err, "not_member")
	// Back in the group: an admin may enable it.
	s.grpLogin("alice@x.com", "sub-alice", "eng")
	must[*cc.Node](t)(s.admin.EnableNode(ctx, "lab", "laptop"))
	if m := must[*cc.NetMap](t)(s.api(alice.NodeKey).NetMap(ctx, -1, 0)); m.Disabled != nil {
		t.Fatalf("enabled laptop map %+v", m.Disabled)
	}
}

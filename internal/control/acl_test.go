package control_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

// ---- stream A (A3): ACL endpoints, versions, cache, access/check ----

const aclCIDBDoc = `{"rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}],
	"tests": [{"from": "tag:ci", "to": "tag:db", "port": 5432, "expect": "allow"},
	          {"from": "tag:ci", "to": "tag:db", "port": 22, "expect": "deny"}]}`

// aclNet is a "lab" network (policy pol) with nodes ci (tag ci), db (tag
// db) and other.
func aclNet(t *testing.T, e *env, pol string) map[string]*cc.RegisterResponse {
	t.Helper()
	nodes := grantsNet(t, e, pol, "other")
	nodes["ci"] = register(t, e, "ci", "ci")
	nodes["db"] = register(t, e, "db", "db")
	return nodes
}

// aclOwn makes node r a machine person email enrolled by SSO (what S3
// will do), so user: can be tested without S.
func aclOwn(t *testing.T, e *env, r *cc.RegisterResponse, email string) {
	t.Helper()
	id := "usr_" + strings.NewReplacer("@", "_", ".", "_").Replace(email)
	if _, err := e.db.Exec(`INSERT INTO users (id, issuer, sub, email, created_at) VALUES (?, 'https://idp.test', ?, ?, 1) ON CONFLICT DO NOTHING`, id, id, email); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(`UPDATE nodes SET owner_user_pk = (SELECT pk FROM users WHERE id = ?) WHERE id = ?`, id, r.Node.ID); err != nil {
		t.Fatal(err)
	}
}

func aclPeer(m *cc.NetMap, name string) *cc.NetMapPeer {
	for i := range m.Peers {
		if m.Peers[i].Name == name {
			return &m.Peers[i]
		}
	}
	return nil
}

func aclEvents(e *env, after int64, typ string) []storedEvent {
	var out []storedEvent
	for _, ev := range e.events(after) {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func aclValidation(t *testing.T, err error, code string) *cc.ACLValidation {
	t.Helper()
	wantCode(t, err, code)
	v := err.(*cc.Error).Validation
	if v == nil {
		t.Fatalf("%s without validation", code)
	}
	return v
}

func TestACL_GetPutVersionsAndEvents(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nodes := aclNet(t, e, "grants")

	// No ACL: version 0, ETag "v0", empty document.
	var a cc.ACL
	_, h, err := e.admin.DoHeader(ctx, "GET", "/v1/networks/lab/acl", nil, &a, nil)
	if err != nil || a.Version != 0 || h.Get("ETag") != `"v0"` || a.Author != "" || a.CreatedAt != nil {
		t.Fatalf("empty ACL: %+v %v %v", a, h.Get("ETag"), err)
	}
	var doc map[string]any
	if err := json.Unmarshal(a.Document, &doc); err != nil || len(doc["rules"].([]any)) != 0 {
		t.Fatalf("empty document %s", a.Document)
	}

	// PUT with If-Match "v0" creates version 1, bumps and emits acl.updated.
	mapV := netmapOf(t, e, nodes["db"]).Version
	seq := e.lastSeq()
	v1 := must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(aclCIDBDoc), 0))
	if v1.Version != 1 || !strings.HasPrefix(v1.Author, "token:") || v1.CreatedAt == nil || len(v1.Warnings) != 0 {
		t.Fatalf("v1 %+v", v1)
	}
	if m := netmapOf(t, e, nodes["db"]); m.Version == mapV || aclPeer(m, "ci") == nil {
		t.Fatalf("db's map not bumped or ci missing: %+v", m)
	}
	evs := aclEvents(e, seq, "acl.updated")
	if len(evs) != 1 || evs[0].Data["version"] != float64(1) || evs[0].Data["author"] != v1.Author ||
		evs[0].NetworkID == nil {
		t.Fatalf("events %+v", evs)
	}

	// The same document again (other formatting and key order): no new
	// version, no event, no bump.
	seq, mapV = e.lastSeq(), netmapOf(t, e, nodes["db"]).Version
	same := `{"tests": [{"from": "tag:ci", "to": "tag:db", "port": 5432, "expect": "allow"},
		{"expect": "deny", "from": "tag:ci", "to": "tag:db", "port": 22}],
		"groups": {}, "rules": [{"src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432], "id": "ci-db"}]}`
	if again := must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(same), 1)); again.Version != 1 {
		t.Fatalf("identical document made version %d", again.Version)
	}
	if len(aclEvents(e, seq, "acl.updated")) != 0 || netmapOf(t, e, nodes["db"]).Version != mapV {
		t.Fatal("identical document emitted or bumped")
	}

	// If-Match with a stale version: 412 and nothing changes.
	allPorts := `{"rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["tag:db"], "all_ports": true}]}`
	_, err = e.admin.PutACL(ctx, "lab", []byte(allPorts), 7)
	wantCode(t, err, "precondition_failed")
	if cur := must[*cc.ACL](t)(e.admin.GetACL(ctx, "lab")); cur.Version != 1 {
		t.Fatalf("412 changed the ACL: %+v", cur)
	}
	v2 := must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(allPorts), 1))
	if v2.Version != 2 {
		t.Fatalf("v2 %+v", v2)
	}
	// The cache follows the version: db's map has the new rule at once.
	if p := aclPeer(netmapOf(t, e, nodes["db"]), "ci"); p == nil || len(p.AllowedIn) != 1 || !p.AllowedIn[0].All ||
		*p.AllowedIn[0].ACLRule != "v2:ci-db" {
		t.Fatalf("db's map after v2: %+v", p)
	}

	// History, newest first; one version; 404s.
	vs := must[[]cc.ACL](t)(e.admin.ACLVersions(ctx, "lab"))
	if len(vs) != 2 || vs[0].Version != 2 || vs[1].Version != 1 {
		t.Fatalf("versions %+v", vs)
	}
	if got := must[*cc.ACL](t)(e.admin.ACLVersion(ctx, "lab", 1)); got.Version != 1 || !strings.Contains(string(got.Document), `"ports":[5432]`) {
		t.Fatalf("version 1: %+v %s", got, got.Document)
	}
	_, err = e.admin.ACLVersion(ctx, "lab", 3)
	wantCode(t, err, "not_found")
	_, err = e.admin.Do(ctx, "GET", "/v1/networks/lab/acl/versions/x", nil, nil, nil)
	wantCode(t, err, "not_found")
}

func TestACL_InvalidDocumentsChangeNothing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nodes := aclNet(t, e, "grants")
	mapV := netmapOf(t, e, nodes["db"]).Version
	seq := e.lastSeq()
	cases := []struct {
		name, doc, code, path string
	}{
		{"unknown field", `{"rulez": []}`, "acl_invalid", ""},
		{"bad selector", `{"rules": [{"src": ["ci"], "dst": ["tag:db"], "ports": [1]}]}`, "acl_invalid", "rules[0].src[0]"},
		{"undefined tag", `{"rules": [{"src": ["tag:ci"], "dst": ["tag:nope"], "ports": [1]}]}`, "acl_invalid", "rules[0].dst[0]"},
		{"tag defined by tag_owners", `{"tag_owners": {"tag:nope": []}, "rules": [{"src": ["tag:ci"], "dst": ["tag:nope"], "ports": [1]}],
			"tests": [{"from": "tag:ci", "to": "tag:nope", "port": 2, "expect": "allow"}]}`, "acl_test_failed", ""},
		{"undefined group", `{"rules": [{"src": ["group:x"], "dst": ["tag:db"], "ports": [1]}]}`, "acl_invalid", "rules[0].src[0]"},
		{"giant", `{"rules": [], "description": "` + strings.Repeat("x", 300<<10) + `"}`, "acl_invalid", ""},
		{"failing test", `{"rules": [{"src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}],
			"tests": [{"from": "tag:ci", "to": "tag:db", "port": 22, "expect": "allow"}]}`, "acl_test_failed", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.admin.PutACL(ctx, "lab", []byte(tc.doc), 0)
			v := aclValidation(t, err, tc.code)
			if err.(*cc.Error).Status != http.StatusUnprocessableEntity || v.Valid {
				t.Fatalf("%v %+v", err, v)
			}
			if tc.code == "acl_invalid" && (len(v.Errors) == 0 || (tc.path != "" && v.Errors[0].Path != tc.path)) {
				t.Fatalf("errors %+v", v.Errors)
			}
			if tc.code == "acl_test_failed" && (len(v.Tests) == 0 || v.Tests[0].Passed || v.Tests[0].Got != "deny") {
				t.Fatalf("tests %+v", v.Tests)
			}
		})
	}
	if cur := must[*cc.ACL](t)(e.admin.GetACL(ctx, "lab")); cur.Version != 0 {
		t.Fatalf("an invalid PUT created version %d", cur.Version)
	}
	if netmapOf(t, e, nodes["db"]).Version != mapV || len(e.events(seq)) != 0 {
		t.Fatal("an invalid PUT bumped or emitted")
	}
}

func TestACL_ValidateDiffAndIsolated(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nodes := aclNet(t, e, "grants")
	nodes["web"] = register(t, e, "web", "web")
	must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:other", Target: "node:web", Ports: []int{80}}))
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(`{"rules": [
		{"id": "a", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]},
		{"id": "b", "src": ["tag:db"], "dst": ["tag:web"], "all_ports": true}]}`), 0))
	seq := e.lastSeq()

	v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(`{"rules": [
		{"id": "a", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [22, 5432]},
		{"id": "b", "src": ["tag:db"], "dst": ["tag:web"], "ports": [443]}],
		"tests": [{"from": "tag:ci", "to": "tag:db", "port": 22, "expect": "allow"}]}`)))
	str := func(ps []cc.ACLPair) string {
		var out []string
		for _, p := range ps {
			out = append(out, fmt.Sprintf("%s→%s all=%v %v", p.From, p.To, p.All, p.Ports))
		}
		return strings.Join(out, "; ")
	}
	if !v.Valid || len(v.Errors) != 0 || len(v.Tests) != 1 || !v.Tests[0].Passed {
		t.Fatalf("validate %+v", v)
	}
	if got := str(v.Diff.Added); got != "ci→db all=false [22]; db→web all=false [443]" {
		t.Fatalf("added %s", got)
	}
	if got := str(v.Diff.Removed); got != "db→web all=true []" {
		t.Fatalf("removed %s", got)
	}
	if len(v.IsolatedNodes) != 0 {
		t.Fatalf("isolated %v", v.IsolatedNodes)
	}

	// Dropping every rule isolates ci and db (other and web keep their grant).
	v = must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(`{"rules": []}`)))
	if !slices.Equal(v.IsolatedNodes, []string{"ci", "db"}) || len(v.Diff.Removed) != 2 || len(v.Diff.Added) != 0 {
		t.Fatalf("empty ACL: %+v", v)
	}

	// Invalid documents: 200 with valid false and the errors; failing tests too.
	v = must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(`{"rules": [{"src": ["tag:nope"], "dst": ["*"], "ports": [1]}]}`)))
	if v.Valid || len(v.Errors) != 1 || v.Errors[0].Path != "rules[0].src[0]" {
		t.Fatalf("invalid: %+v", v)
	}
	v = must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(`{"tests": [{"from": "tag:ci", "to": "tag:db", "port": 1, "expect": "allow"}]}`)))
	if v.Valid || v.Tests[0].Passed || len(v.Diff.Removed) == 0 {
		t.Fatalf("failing test: %+v", v)
	}

	// validate writes nothing.
	if cur := must[*cc.ACL](t)(e.admin.GetACL(ctx, "lab")); cur.Version != 1 || len(e.events(seq)) != 0 {
		t.Fatalf("validate changed something: %+v", cur)
	}
}

func TestACL_Rollback(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nodes := aclNet(t, e, "grants")
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(aclCIDBDoc), 0))
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(`{"rules": []}`), 1))
	if aclPeer(netmapOf(t, e, nodes["db"]), "ci") != nil {
		t.Fatal("v2 has no rules but db still sees ci")
	}
	seq := e.lastSeq()
	var a cc.ACL
	_, h, err := e.admin.DoHeader(ctx, "POST", "/v1/networks/lab/acl/rollback", cc.ACLRollback{Version: 1}, &a,
		http.Header{"Idempotency-Key": {"rb-1"}})
	if err != nil || a.Version != 3 || h.Get("ETag") != `"v3"` {
		t.Fatalf("rollback: %+v %v", a, err)
	}
	if p := aclPeer(netmapOf(t, e, nodes["db"]), "ci"); p == nil || *p.AllowedIn[0].ACLRule != "v3:ci-db" {
		t.Fatalf("after rollback: %+v", p)
	}
	if evs := aclEvents(e, seq, "acl.updated"); len(evs) != 1 || evs[0].Data["version"] != float64(3) {
		t.Fatalf("events %+v", evs)
	}
	// Replaying the same Idempotency-Key gives the same answer, no version.
	var again cc.ACL
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/acl/rollback", cc.ACLRollback{Version: 1}, &again,
		http.Header{"Idempotency-Key": {"rb-1"}}))
	if again.Version != 3 || must[*cc.ACL](t)(e.admin.GetACL(ctx, "lab")).Version != 3 {
		t.Fatal("replay made a new version")
	}
	// Rolling back to the version in force: no new version.
	if r := must[*cc.ACL](t)(e.admin.RollbackACL(ctx, "lab", 1)); r.Version != 3 {
		t.Fatalf("rollback to the same document made version %d", r.Version)
	}
	_, err = e.admin.RollbackACL(ctx, "lab", 9)
	wantCode(t, err, "not_found")
	_, err = e.admin.RollbackACL(ctx, "lab", 0)
	wantCode(t, err, "validation_failed")

	// Rollback validates again: once no node carries tag:ci (and no
	// tag_owners defines it), version 1 no longer applies.
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab/nodes/"+nodes["ci"].Node.ID, nil, nil, nil))
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(`{"rules": []}`), 3))
	_, err = e.admin.RollbackACL(ctx, "lab", 1)
	if v := aclValidation(t, err, "acl_invalid"); v.Errors[0].Path != "rules[0].src[0]" {
		t.Fatalf("rollback errors %+v", v.Errors)
	}
}

func TestACL_OpenNetworkWarnsAndDoesNotEnforce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nodes := aclNet(t, e, "open")
	a := must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(aclCIDBDoc), 0))
	if a.Version != 1 || len(a.Warnings) != 1 || a.Warnings[0].Code != "acl_not_enforced" {
		t.Fatalf("open: %+v", a)
	}
	if got := must[*cc.ACL](t)(e.admin.GetACL(ctx, "lab")); len(got.Warnings) != 1 {
		t.Fatalf("GET in open: %+v", got)
	}
	p := aclPeer(netmapOf(t, e, nodes["db"]), "other")
	if p == nil || p.AllowedIn[0].Source != "mesh" {
		t.Fatalf("open mesh: %+v", p)
	}
	res := must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "node:ci", To: "node:db", Port: 22}))
	if !res.Allowed || res.Reason != "open_mesh" || len(res.ACLRules) != 0 {
		t.Fatalf("check in open: %+v", res)
	}
	// Switching to grants enforces it.
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{Policy: "grants"}))
	if aclPeer(netmapOf(t, e, nodes["db"]), "other") != nil || aclPeer(netmapOf(t, e, nodes["db"]), "ci") == nil {
		t.Fatal("grants: the ACL is not enforced")
	}
}

// access/check: reasons by Source (PROTOCOL-M4 §2.3), user: as a
// hypothetical SSO machine (Q3), identities outside the ACL (Q29).
func TestACL_AccessCheck(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nodes := aclNet(t, e, "grants")
	nodes["lap-a"] = register(t, e, "lap-a")
	aclOwn(t, e, nodes["lap-a"], "alice@x.com")
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(`{"groups": {"group:dbas": ["user:alice@x.com"]},
		"rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]},
		          {"id": "dbas", "src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432, 22]}]}`), 0))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:ci", Target: "node:db", Ports: []int{5432}}))
	bot := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:alice@x.com", Target: "node:other", Ports: []int{80}}))
	check := func(from, to string, port int) *cc.AccessCheckResult {
		return must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: from, To: to, Port: port}))
	}

	if r := check("node:ci", "node:db", 5432); !r.Allowed || r.Reason != "grant" || !slices.Equal(r.AccessIDs, []string{acc.ID}) ||
		!slices.Equal(r.ACLRules, []string{"v1:ci-db"}) {
		t.Fatalf("grant and acl: %+v", r)
	}
	if r := check("node:lap-a", "node:db", 22); !r.Allowed || r.Reason != "acl" || len(r.AccessIDs) != 0 ||
		!slices.Equal(r.ACLRules, []string{"v1:dbas"}) {
		t.Fatalf("acl only: %+v", r)
	}
	// user: answers as an untagged SSO machine of that person, whether or
	// not one exists.
	if r := check("user:alice@x.com", "node:db", 22); !r.Allowed || r.Reason != "acl" {
		t.Fatalf("user: through a group: %+v", r)
	}
	if r := check("user:bob@x.com", "node:db", 22); r.Allowed || r.Reason != "no_grant" {
		t.Fatalf("user: not in the ACL: %+v", r)
	}
	// An identity with the same email is not the person: only its grant.
	if r := check("agent:alice@x.com", "node:db", 22); r.Allowed {
		t.Fatalf("identity through the ACL: %+v", r)
	}
	if r := check("agent:alice@x.com", "node:other", 80); !r.Allowed || r.Reason != "grant" || !slices.Equal(r.AccessIDs, []string{bot.ID}) {
		t.Fatalf("identity's own grant: %+v", r)
	}
	if r := check("node:db", "node:ci", 5432); r.Allowed || r.Reason != "no_grant" {
		t.Fatalf("one-way: %+v", r)
	}
	_, err := e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "user:Alice@X.com", To: "node:db", Port: 22})
	wantCode(t, err, "validation_failed")
}

// The relay forwards exactly where the maps say, with an ACL, through
// changes of version and a rollback.
func TestACL_RelayPeersEqualNetmap(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	peers := []*relayPeer{e.relayPeer("lab", "", "ci", "ci"), e.relayPeer("lab", "", "db", "db"),
		e.relayPeer("lab", "", "web", "web"), e.relayPeer("lab", "", "other")}
	e.relayMatchesNetmaps("no ACL", peers)
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(aclCIDBDoc), 0))
	e.relayMatchesNetmaps("v1", peers)
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(`{"rules": [{"src": ["*"], "dst": ["tag:web"], "ports": [443]}]}`), 1))
	e.relayMatchesNetmaps("v2", peers)
	must[*cc.ACL](t)(e.admin.RollbackACL(ctx, "lab", 1))
	e.relayMatchesNetmaps("rollback", peers)
}

// A network deleted and created again with the same name starts without an
// ACL: nothing cached from the old one leaks.
func TestACL_RecreatedNetworkHasNoACL(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nodes := aclNet(t, e, "grants")
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(aclCIDBDoc), 0))
	if aclPeer(netmapOf(t, e, nodes["db"]), "ci") == nil {
		t.Fatal("v1 not applied")
	}
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab", nil, nil, nil))
	nodes = aclNet(t, e, "grants")
	if cur := must[*cc.ACL](t)(e.admin.GetACL(ctx, "lab")); cur.Version != 0 {
		t.Fatalf("recreated network has version %d", cur.Version)
	}
	if p := aclPeer(netmapOf(t, e, nodes["db"]), "ci"); p != nil {
		t.Fatalf("the old network's ACL leaked: %+v", p)
	}
}

// A network-scoped token manages its own network's ACL (and only it); the
// author says which token.
func TestACL_NetworkTokenScope(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	aclNet(t, e, "grants")
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "b"}))
	var tok struct{ ID, Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "lab"}, &tok, nil))
	scoped := e.client(tok.Token)
	a := must[*cc.ACL](t)(scoped.PutACL(ctx, "lab", []byte(aclCIDBDoc), 0))
	if a.Author != "token:"+tok.ID {
		t.Fatalf("author %q, token %q", a.Author, tok.ID)
	}
	for _, f := range []func() error{
		func() error { _, err := scoped.PutACL(ctx, "b", []byte(`{}`), 0); return err },
		func() error { _, err := scoped.ValidateACL(ctx, "b", []byte(`{}`)); return err },
		func() error { _, err := scoped.ACLVersions(ctx, "b"); return err },
		func() error { _, err := scoped.RollbackACL(ctx, "b", 1); return err },
	} {
		wantCode(t, f(), "not_found")
	}
}

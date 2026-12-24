package control_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/acl"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/oidc/oidctest"
)

// G2/G3: identity provider groups in the control server (docs/PROTOCOL-M5.md
// "Groups"): stored on every sign-in, idp:<g> inside ACL groups, admins by
// group, and every way they must not grant anything.

// grpLogin runs relnet login's browser part as (email, sub) with groups and
// returns the status where the browser stopped: 302 to the CLI's loopback
// = admin, 403 = refused. The groups are stored either way.
func (s *ssoT) grpLogin(email, sub string, groups ...string) (int, string) {
	s.t.Helper()
	s.idp.SetUser(email, sub, true, groups...)
	st, _ := s.startAdmin("cli-state")
	resp, _ := get(s.t, s.browser(nil), st.URL)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode == http.StatusFound && loc.Host == "127.0.0.1:1" {
		return http.StatusFound, loc.Query().Get("code")
	}
	return resp.StatusCode, ""
}

func (s *ssoT) grpUser(email string) *cc.User {
	s.t.Helper()
	for _, u := range must[[]cc.User](s.t)(s.admin.ListUsers(context.Background())) {
		if u.Email == email {
			return &u
		}
	}
	s.t.Fatalf("no user %s", email)
	return nil
}

func (s *ssoT) grpPutACL(network, doc string) {
	s.t.Helper()
	if _, err := s.admin.PutACL(context.Background(), network, []byte(doc), 0); err != nil {
		s.t.Fatalf("PUT acl: %v", err)
	}
}

// grpEnrol enrols a machine as (email, sub) with groups; it returns the
// confirmation page's status and, when approved, the registration.
func (s *ssoT) grpEnrol(email, sub string, groups []string, req cc.InteractiveRegister) (int, *cc.RegisterResponse) {
	s.t.Helper()
	st := s.enrol(req)
	b := s.browser(nil)
	s.idp.SetUser(email, sub, true, groups...)
	resp, page := get(s.t, b, st.URL)
	m := ssoCSRF.FindStringSubmatch(page)
	if resp.StatusCode != http.StatusOK || m == nil {
		return resp.StatusCode, nil
	}
	if s.answer(b, st.ID, "approve", m[1]) != http.StatusOK {
		s.t.Fatal("approve")
	}
	return http.StatusOK, must[*cc.InteractiveResult](s.t)(s.api("").PollInteractive(context.Background(), st.ID, st.PollToken, 0)).Register
}

// grpNet is network lab (grants) with a db server (tag:db, auth key) and
// an ACL where only the provider group dba-team reaches it.
func (s *ssoT) grpNet() *cc.RegisterResponse {
	s.t.Helper()
	ctx := context.Background()
	must[*cc.Network](s.t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	k := must[*cc.AuthKey](s.t)(s.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Tags: []string{"db"}}))
	db := must[*cc.RegisterResponse](s.t)(s.api(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(s.t), Name: "db"}))
	s.grpPutACL("lab", `{"groups": {"group:dbas": ["idp:dba-team"]}, "members": ["group:dbas"],
		"tag_owners": {"tag:db": ["group:dbas"]},
		"rules": [{"id": "dbas", "src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432]}]}`)
	return db
}

func grpEvents(e *env, after int64, typ string) []storedEvent {
	var out []storedEvent
	for _, ev := range e.events(after) {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func strs(v any) []string {
	out := []string{}
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

// Every sign-in stores the groups; a change is user.updated (server level)
// with what was added and removed; no change, no event.
func TestGRP_SignInStoresGroups(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	seq := s.lastSeq()
	if st, _ := s.grpLogin("admin@x.com", "sub-admin"); st != http.StatusFound {
		t.Fatalf("admin login %d", st)
	}
	u := s.grpUser("admin@x.com")
	if len(u.Groups) != 0 || u.GroupsUpdatedAt == nil || !u.GroupsUpdatedAt.Equal(testEpoch) {
		t.Fatalf("first sign-in without groups: %q at %v", u.Groups, u.GroupsUpdatedAt)
	}
	if ev := grpEvents(s.env, seq, "user.updated"); len(ev) != 0 {
		t.Fatalf("user.updated without a change: %v", ev)
	}
	s.clock.Advance(time.Minute)
	seq = s.lastSeq()
	s.grpLogin("admin@x.com", "sub-admin", "/eng/ops", "dba-team", "dba-team")
	u = s.grpUser("admin@x.com")
	if !slices.Equal(u.Groups, []string{"/eng/ops", "dba-team"}) || !u.GroupsUpdatedAt.Equal(testEpoch.Add(time.Minute)) {
		t.Fatalf("groups %q at %v", u.Groups, u.GroupsUpdatedAt)
	}
	ev := grpEvents(s.env, seq, "user.updated")
	if len(ev) != 1 || ev[0].NetworkID != nil || !slices.Equal(strs(ev[0].Data["groups_added"]), []string{"/eng/ops", "dba-team"}) ||
		len(strs(ev[0].Data["groups_removed"])) != 0 || ev[0].Data["user"].(map[string]any)["email"] != "admin@x.com" ||
		!slices.Equal(strs(ev[0].Data["user"].(map[string]any)["groups"]), []string{"/eng/ops", "dba-team"}) {
		t.Fatalf("user.updated %+v", ev)
	}
	// Same groups (other order): nothing changes.
	s.clock.Advance(time.Minute)
	seq = s.lastSeq()
	s.grpLogin("admin@x.com", "sub-admin", "dba-team", "/eng/ops")
	if u := s.grpUser("admin@x.com"); !u.GroupsUpdatedAt.Equal(testEpoch.Add(time.Minute)) || len(grpEvents(s.env, seq, "user.updated")) != 0 {
		t.Fatalf("unchanged groups: at %v, events %v", u.GroupsUpdatedAt, grpEvents(s.env, seq, "user.updated"))
	}
	// One out, one in.
	seq = s.lastSeq()
	s.grpLogin("admin@x.com", "sub-admin", "dba-team", "ops")
	ev = grpEvents(s.env, seq, "user.updated")
	if len(ev) != 1 || !slices.Equal(strs(ev[0].Data["groups_added"]), []string{"ops"}) || !slices.Equal(strs(ev[0].Data["groups_removed"]), []string{"/eng/ops"}) {
		t.Fatalf("user.updated %+v", ev)
	}
	got := must[*cc.User](t)(s.admin.GetUser(ctx, u.ID))
	if !slices.Equal(got.Groups, []string{"dba-team", "ops"}) {
		t.Fatalf("GET user %q", got.Groups)
	}
	// Refused sign-ins (not an admin) still store what the provider said.
	s.grpLogin("bob@x.com", "sub-bob", "dba-team")
	if u := s.grpUser("bob@x.com"); !slices.Equal(u.Groups, []string{"dba-team"}) {
		t.Fatalf("bob %q", u.Groups)
	}
}

// Missing, malformed or overage claims are no groups (fail closed), with a
// warning in the log; a provider that puts them in userinfo works.
func TestGRP_ClaimShapes(t *testing.T) {
	s := newSSO(t, false)
	for _, tc := range []struct {
		where string
		want  []string
		warn  bool
	}{
		{oidctest.GroupsInIDToken, []string{"dba-team"}, false},
		{oidctest.GroupsMalformed, []string{}, true},
		{oidctest.GroupsInIDToken, []string{"dba-team"}, false},
		{oidctest.GroupsOverage, []string{}, true},
		{oidctest.GroupsInUserinfo, []string{"dba-team"}, false},
		{"none", []string{}, true},
	} {
		s.idp.SetGroupsClaim("groups", tc.where)
		before := len(s.logs.String())
		if tc.where == "none" {
			s.idp.SetGroupsClaim("groups", oidctest.GroupsInIDToken)
			s.grpLogin("admin@x.com", "sub-admin")
		} else {
			s.grpLogin("admin@x.com", "sub-admin", "dba-team")
		}
		if u := s.grpUser("admin@x.com"); !slices.Equal(u.Groups, tc.want) {
			t.Fatalf("%s: groups %q", tc.where, u.Groups)
		}
		if warned := strings.Contains(s.logs.String()[before:], `no usable "groups" claim`); warned != tc.warn {
			t.Fatalf("%s: warning %v:\n%s", tc.where, warned, s.logs.String()[before:])
		}
	}
}

// The demo's scenario: idp:dba-team inside group:dbas lets alice enrol and
// reach the db; leaving the group at the provider and signing in again
// takes it away at once (bump, long-poll wakes).
func TestGRP_GroupGivesAndTakesAccess(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	db := s.grpNet()
	// Not in the group: not a member.
	if st, _ := s.grpEnrol("bob@x.com", "sub-bob", []string{"DBA-team", "dba-team-2"}, cc.InteractiveRegister{Name: "bobs"}); st != http.StatusForbidden {
		t.Fatalf("bob enrols: %d", st)
	}
	st, reg := s.grpEnrol("alice@x.com", "sub-alice", []string{"dba-team"}, cc.InteractiveRegister{Name: "laptop"})
	if st != http.StatusOK {
		t.Fatalf("alice enrols: %d", st)
	}
	laptop, dbc := s.api(reg.NodeKey), s.api(db.NodeKey)
	if m := must[*cc.NetMap](t)(laptop.NetMap(ctx, -1, 0)); !slices.Contains(peerNames(m), "db") {
		t.Fatalf("laptop peers %q", peerNames(m))
	}
	m := must[*cc.NetMap](t)(dbc.NetMap(ctx, -1, 0))
	if !slices.Contains(peerNames(m), "laptop") {
		t.Fatalf("db peers %q", peerNames(m))
	}
	// db long-polls; alice leaves dba-team and reauths.
	woke := make(chan *cc.NetMap, 1)
	go func() {
		m, err := dbc.NetMap(ctx, m.Version, 10*time.Second)
		if err != nil {
			t.Error(err)
		}
		woke <- m
	}()
	time.Sleep(50 * time.Millisecond)
	seq := s.lastSeq()
	ra := must[*cc.InteractiveStarted](t)(laptop.Reauth(ctx))
	s.idp.SetUser("alice@x.com", "sub-alice", true)
	start := time.Now()
	if resp, _ := get(t, s.browser(nil), ra.URL); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("reauth without the group: %d (she is no longer a member)", resp.StatusCode)
	}
	select {
	case m := <-woke:
		if m == nil || slices.Contains(peerNames(m), "laptop") {
			t.Fatalf("db still sees the laptop: %+v", m)
		}
	case <-time.After(time.Second):
		t.Fatal("the db's long-poll did not wake within 1 s")
	}
	t.Logf("access removed in %v", time.Since(start))
	if m := must[*cc.NetMap](t)(laptop.NetMap(ctx, -1, 0)); slices.Contains(peerNames(m), "db") {
		t.Fatalf("laptop still sees db: %q", peerNames(m))
	}
	if ev := grpEvents(s.env, seq, "user.updated"); len(ev) != 1 || !slices.Equal(strs(ev[0].Data["groups_removed"]), []string{"dba-team"}) {
		t.Fatalf("user.updated %v", ev)
	}
	// M5.1: losing the group disabled the laptop (idp_group_removed).
	if m := must[*cc.NetMap](t)(laptop.NetMap(ctx, -1, 0)); m.Disabled == nil || m.Disabled.Reason != "idp_group_removed" {
		t.Fatalf("laptop map disabled = %+v", m.Disabled)
	}
	// Back in the group (any sign-in, here an admin login that is refused):
	// still disabled until an admin enables it; then access is back.
	s.grpLogin("alice@x.com", "sub-alice", "dba-team")
	if m := must[*cc.NetMap](t)(laptop.NetMap(ctx, -1, 0)); m.Disabled == nil || len(m.Peers) != 0 {
		t.Fatalf("back in the group, still disabled: %+v, peers %q", m.Disabled, peerNames(m))
	}
	must[*cc.Node](t)(s.admin.EnableNode(ctx, "lab", "laptop"))
	if m := must[*cc.NetMap](t)(laptop.NetMap(ctx, -1, 0)); !slices.Contains(peerNames(m), "db") {
		t.Fatalf("back in the group, laptop peers %q", peerNames(m))
	}
}

// tag_owners through a group with idp: members.
func TestGRP_TagOwnersThroughIdP(t *testing.T) {
	s := newSSO(t, false)
	s.grpNet()
	s.grpPutACL("lab", `{"groups": {"group:dbas": ["idp:/dba-team"], "group:all": ["idp:staff"]},
		"members": ["group:all"], "tag_owners": {"tag:db": ["group:dbas"]},
		"rules": [{"src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432]}]}`)
	if st, _ := s.grpEnrol("carol@x.com", "sub-carol", []string{"staff"}, cc.InteractiveRegister{Name: "c1", Tags: []string{"db"}}); st != http.StatusForbidden {
		t.Fatalf("tag without the owning group: %d", st)
	}
	// Keycloak-style full path, matched exactly.
	if st, _ := s.grpEnrol("carol@x.com", "sub-carol", []string{"staff", "dba-team"}, cc.InteractiveRegister{Name: "c2", Tags: []string{"db"}}); st != http.StatusForbidden {
		t.Fatalf("dba-team is not /dba-team: %d", st)
	}
	if st, _ := s.grpEnrol("carol@x.com", "sub-carol", []string{"staff", "/dba-team"}, cc.InteractiveRegister{Name: "c3", Tags: []string{"db"}}); st != http.StatusOK {
		t.Fatalf("owner through /dba-team: %d", st)
	}
}

// Admins by provider group (Q27): exact and case-sensitive, from this
// sign-in's groups; leaving the group ends it at the next login.
func TestGRP_AdminByGroup(t *testing.T) {
	s := newSSO(t, false, func(o *control.OIDCConfig, _ *control.Config) {
		o.Admins = []string{" idp:relnet-admins ", "idp:a|b", "idp:"}
	})
	ctx := context.Background()
	st, code := s.grpLogin("carol@x.com", "sub-carol", "staff", "relnet-admins")
	if st != http.StatusFound || code == "" {
		t.Fatalf("carol in relnet-admins: %d", st)
	}
	for _, tc := range []struct {
		email  string
		groups []string
		admin  bool
	}{
		{"dave@x.com", []string{"Relnet-Admins"}, false},
		{"dave@x.com", []string{"relnet-admins-old", "relnet"}, false},
		{"dave@x.com", []string{""}, false},
		{"dave@x.com", nil, false},
		{"erin@x.com", []string{"a|b"}, true}, // not read as <iss>|<sub>
		{"carol@x.com", []string{"staff"}, false},
	} {
		if st, _ := s.grpLogin(tc.email, "sub-"+tc.email, tc.groups...); (st == http.StatusFound) != tc.admin {
			t.Errorf("%s %q: status %d, admin %v", tc.email, tc.groups, st, tc.admin)
		}
	}
	// idp:a|b never matches as "<iss>|<sub>".
	if st, _ := s.grpLogin("a", "b"); st == http.StatusFound {
		t.Error(`"a|b" matched as issuer|sub`)
	}
	_ = ctx
	// Groups off: idp: admins match nobody.
	off := newSSO(t, false, func(o *control.OIDCConfig, _ *control.Config) {
		o.Admins, o.GroupsClaim = []string{"idp:relnet-admins"}, ""
	})
	if st, _ := off.grpLogin("carol@x.com", "sub-carol", "relnet-admins"); st != http.StatusForbidden {
		t.Fatalf("groups off, idp: admin: %d", st)
	}
}

// grpValidate validates doc in network lab and returns its test results.
func (s *ssoT) grpValidate(doc string) *cc.ACLValidation {
	s.t.Helper()
	return must[*cc.ACLValidation](s.t)(s.admin.ValidateACL(context.Background(), "lab", []byte(doc)))
}

const grpTestDoc = `{"groups": {"group:dbas": ["idp:dba-team"]}, "tag_owners": {"tag:db": ["user:ops@x.com"]},
	"rules": [{"src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432]}],
	"tests": [{"from": "user:%s", "to": "tag:db", "port": 5432, "expect": "allow"}]}`

func grpAllowed(s *ssoT, email string) bool {
	s.t.Helper()
	v := s.grpValidate(strings.Replace(grpTestDoc, "%s", email, 1))
	if len(v.Errors) > 0 {
		s.t.Fatalf("validate: %+v", v.Errors)
	}
	return v.Valid
}

// Groups stored under another issuer, or with groups off, resolve to
// nobody; an ACL without idp: does not depend on the provider at all.
func TestGRP_GroupsOfOtherIssuerOrOff(t *testing.T) {
	s := newSSO(t, false)
	must[*cc.Network](t)(s.admin.CreateNetworkWith(context.Background(), cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	s.grpLogin("alice@x.com", "sub-alice", "dba-team")
	if _, err := s.db.Exec(`INSERT INTO users (id, issuer, sub, email, name, created_at, last_login_at, groups, groups_updated_at)
		VALUES ('usr_old', 'https://old-idp.example', 'x', 'bob@x.com', 'Bob', 1, 1, '["dba-team"]', 1)`); err != nil {
		t.Fatal(err)
	}
	if !grpAllowed(s, "alice@x.com") {
		t.Fatal("alice (this issuer, dba-team) not resolved")
	}
	if grpAllowed(s, "bob@x.com") {
		t.Fatal("bob's groups from another issuer count")
	}
	// The same database with groups off: nobody.
	off := newSSO(t, false, func(o *control.OIDCConfig, _ *control.Config) { o.GroupsClaim = "" })
	must[*cc.Network](t)(off.admin.CreateNetworkWith(context.Background(), cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	if _, err := off.db.Exec(`INSERT INTO users (id, issuer, sub, email, name, created_at, last_login_at, groups, groups_updated_at)
		VALUES ('usr_a', ?, 'sub-alice', 'alice@x.com', 'Alice', 1, 1, '["dba-team"]', 1)`, off.idp.URL()); err != nil {
		t.Fatal(err)
	}
	if grpAllowed(off, "alice@x.com") {
		t.Fatal("stored groups count with groups off")
	}
	// A sign-in with groups off stores none (fail closed).
	off.grpLogin("alice@x.com", "sub-alice", "dba-team")
	if u := off.grpUser("alice@x.com"); len(u.Groups) != 0 {
		t.Fatalf("groups off stored %q", u.Groups)
	}
}

// idp: only inside groups: anywhere else the ACL is refused.
func TestGRP_IdPOnlyInsideGroups(t *testing.T) {
	s := newSSO(t, false)
	must[*cc.Network](t)(s.admin.CreateNetworkWith(context.Background(), cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	for _, doc := range []string{
		`{"members": ["idp:dba-team"]}`,
		`{"rules": [{"src": ["idp:dba-team"], "dst": ["*"], "all_ports": true}]}`,
		`{"groups": {"group:a": ["idp:dba team"]}}`,
	} {
		_, err := s.admin.PutACL(context.Background(), "lab", []byte(doc), 0)
		wantCode(t, err, "acl_invalid")
	}
}

// The compiled-ACL cache never keeps someone in a group after the person
// behind the email changes: user deleted and the email reused, or the
// person's email changed at the provider.
func TestGRP_StaleGroupsAfterDeleteOrEmailChange(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	s.grpNet()
	enrols := func(email, sub string, groups ...string) bool {
		st, _ := s.grpEnrol(email, sub, groups, cc.InteractiveRegister{})
		return st == http.StatusOK
	}
	if !enrols("alice@x.com", "sub-alice", "dba-team") {
		t.Fatal("alice cannot enrol")
	}
	if err := s.admin.DeleteUser(ctx, s.grpUser("alice@x.com").ID); err != nil {
		t.Fatal(err)
	}
	if enrols("alice@x.com", "sub-impostor") {
		t.Fatal("a new person with alice's email inherited her groups")
	}
	// Email change at the provider (same person, same groups).
	if !enrols("frank@x.com", "sub-frank", "dba-team") {
		t.Fatal("frank cannot enrol")
	}
	if !enrols("frank2@x.com", "sub-frank", "dba-team") {
		t.Fatal("frank (new email) cannot enrol")
	}
	if enrols("frank@x.com", "sub-other") {
		t.Fatal("frank's old email kept his groups")
	}
}

// relnet users list shows groups (JSON of GET /v1/users).
func TestGRP_UsersAPI(t *testing.T) {
	s := newSSO(t, false)
	s.grpLogin("bob@x.com", "sub-bob", "b", "a")
	var raw struct {
		Data []map[string]json.RawMessage `json:"data"`
	}
	if _, err := s.admin.Do(context.Background(), "GET", "/v1/users", nil, &raw, nil); err != nil {
		t.Fatal(err)
	}
	if len(raw.Data) != 1 || string(raw.Data[0]["groups"]) != `["b","a"]` || string(raw.Data[0]["groups_updated_at"]) == "null" {
		t.Fatalf("users %s %s", raw.Data[0]["groups"], raw.Data[0]["groups_updated_at"])
	}
}

var _ = acl.IdPPrefix

// Q9: an ACL with idp: groups in a network whose human_key_expiry is long
// (or off) carries the idp_groups_stale warning, in acl validate too; a
// short expiry makes it go away.
func TestGRP_IdPExpiryWarningInACL(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	doc := []byte(`{"groups": {"group:dbas": ["idp:dba-team"]}, "members": ["group:dbas"]}`)
	stale := func(ws []cc.Warning) bool {
		return slices.ContainsFunc(ws, func(w cc.Warning) bool { return w.Code == "idp_groups_stale" })
	}
	if v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", doc)); !v.Valid || !stale(v.Warnings) {
		t.Fatalf("validate: %+v", v)
	}
	if a := must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", doc, 0)); !stale(a.Warnings) {
		t.Fatalf("put: %+v", a.Warnings)
	}
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{HumanKeyExpiry: cc.Some("7d")}))
	if a := must[*cc.ACL](t)(e.admin.GetACL(ctx, "lab")); stale(a.Warnings) {
		t.Fatalf("7d expiry still warns: %+v", a.Warnings)
	}
	if v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(`{"members": ["tag:x"]}`))); v.Warnings == nil || stale(v.Warnings) {
		t.Fatalf("no idp: %+v", v.Warnings)
	}
}

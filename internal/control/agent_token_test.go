package control_test

// Agent tokens (agent_token.go): bound to one network and one agent:<name>,
// and closed to every route but the few that ask for access.

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb"
	"relnet/internal/pgdb/pgdbtest"
)

// What each route of server.go does with an agent token. A new route fails
// TestAgentToken_EveryRoute until somebody puts it in one of these lists.
const (
	// It gets through: also in agentRoutes, and nothing here may tell it
	// about anybody else's access.
	agentAllowed = `
GET /v1/whoami
GET /v1/me/targets
GET /v1/me/access
POST /v1/me/access/check
GET /v1/me/access-requests
POST /v1/me/access-requests
GET /v1/me/access-requests/{id}
DELETE /v1/me/access-requests/{id}
POST /v1/me/access-requests/{id}/claim`

	// 403 forbidden.
	agentClosed = `
GET /v1/networks
POST /v1/networks
GET /v1/networks/{network}
PATCH /v1/networks/{network}
DELETE /v1/networks/{network}
GET /v1/api-tokens
POST /v1/api-tokens
DELETE /v1/api-tokens/{id}
POST /v1/api-tokens/{id}/rotate
GET /v1/networks/{network}/auth-keys
POST /v1/networks/{network}/auth-keys
GET /v1/networks/{network}/auth-keys/{id}
DELETE /v1/networks/{network}/auth-keys/{id}
POST /v1/networks/{network}/auth-keys/{id}/rotate
GET /v1/networks/{network}/dns
PUT /v1/networks/{network}/dns
GET /v1/networks/{network}/acl
PUT /v1/networks/{network}/acl
POST /v1/networks/{network}/acl/validate
GET /v1/networks/{network}/acl/versions
GET /v1/networks/{network}/acl/versions/{version}
POST /v1/networks/{network}/acl/rollback
GET /v1/networks/{network}/nodes
GET /v1/networks/{network}/nodes/{id}
PATCH /v1/networks/{network}/nodes/{id}
DELETE /v1/networks/{network}/nodes/{id}
POST /v1/networks/{network}/nodes/{id}/rotate
POST /v1/networks/{network}/nodes/{id}/renew
POST /v1/networks/{network}/nodes/{id}/disable
POST /v1/networks/{network}/nodes/{id}/enable
POST /v1/networks/{network}/nodes/{id}/update
DELETE /v1/networks/{network}/nodes/{id}/update
GET /v1/networks/{network}/routes
PUT /v1/networks/{network}/nodes/{id}/routes
GET /v1/networks/{network}/access
POST /v1/networks/{network}/access
POST /v1/networks/{network}/access/check
GET /v1/networks/{network}/access/{id}
DELETE /v1/networks/{network}/access/{id}
PATCH /v1/networks/{network}/access/{id}
GET /v1/networks/{network}/access-requests
GET /v1/networks/{network}/access-requests/{id}
POST /v1/networks/{network}/access-requests/{id}/approve
POST /v1/networks/{network}/access-requests/{id}/deny
GET /v1/events
GET /v1/server/instances
GET /v1/server/relay
GET /v1/server/release
PATCH /v1/server/release
POST /v1/server/update
GET /v1/users
GET /v1/users/{id}
PATCH /v1/users/{id}
DELETE /v1/users/{id}
POST /v1/users/{id}/password-reset
DELETE /v1/users/{id}/totp
POST /v1/users/{id}/refresh
GET /v1/roles
POST /v1/roles
PATCH /v1/roles/{id}
DELETE /v1/roles/{id}
GET /v1/networks/{network}/invites
POST /v1/networks/{network}/invites
DELETE /v1/networks/{network}/invites/{id}
GET /v1/networks/{network}/webhooks
POST /v1/networks/{network}/webhooks
GET /v1/networks/{network}/webhooks/{id}
PATCH /v1/networks/{network}/webhooks/{id}
DELETE /v1/networks/{network}/webhooks/{id}
GET /v1/networks/{network}/webhooks/{id}/deliveries
POST /v1/networks/{network}/webhooks/{id}/test
GET /v1/me
GET /v1/me/machines
DELETE /v1/me/machines/{id}
POST /v1/me/auth-keys
PUT /v1/me/password
POST /v1/me/totp
POST /v1/me/totp/confirm
POST /v1/me/totp/disable
GET /v1/me/sessions
DELETE /v1/me/sessions
DELETE /v1/me/sessions/{id}`

	// They take another credential (auth key, node key, cluster key): an
	// agent token is as good as none, 401.
	agentWrongCredential = `
POST /v1/register
GET /v1/self
PATCH /v1/self
DELETE /v1/self
GET /v1/self/netmap
POST /v1/self/rotate
POST /v1/self/reauth
GET /v1/self/update/binary
GET /v1/register/interactive/{id}
GET /v1/relay
GET /v1/cluster/relay`

	// They take no credential, or one in the body: nobody looks at the
	// token, and it opens nothing it would not open without it.
	agentPublic = `
GET /v1/openapi.yaml
GET /healthz
GET /install.sh
GET /v1/setup
POST /v1/setup
POST /v1/auth/session
DELETE /v1/auth/session
POST /v1/auth/login
POST /v1/auth/login/{id}/token
POST /v1/auth/login/{id}/approve
POST /v1/auth/login/{id}/deny
GET /v1/auth/oidc/start
GET /v1/auth/oidc/callback
POST /v1/register/interactive
POST /v1/invites/lookup
POST /v1/invites/accept
POST /v1/password-resets/lookup
POST /v1/password-resets/accept`
)

func TestAgentToken_EveryRoute(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	var registered []string
	for _, m := range regexp.MustCompile(`mux\.Handle(?:Func)?\("([^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		if m[1] != "/" { // the panel and the 404
			registered = append(registered, m[1])
		}
	}
	// Any other way of registering a route would escape the walk.
	if n := strings.Count(string(src), "mux.Handle"); n != len(registered)+1 {
		t.Fatalf("%d routes found, %d registrations in server.go", len(registered)+1, n)
	}

	e := newEnv(t, withRelay)
	tok := e.agentToken("lab", "agent:bot")
	// what the answer must be, per list
	lists := []struct {
		name, routes string
		ok           func(status int, code string) bool
	}{
		{"allowed", agentAllowed, func(st int, _ string) bool { return st != 401 && st != 403 }},
		{"closed", agentClosed, func(st int, code string) bool { return st == 403 && code == "forbidden" }},
		{"wrong credential", agentWrongCredential, func(st int, code string) bool { return st == 401 || code == "oidc_disabled" }},
		{"public", agentPublic, func(int, string) bool { return true }},
	}
	decided := map[string]bool{}
	for _, l := range lists {
		for _, route := range strings.Split(strings.TrimSpace(l.routes), "\n") {
			if decided[route] {
				t.Errorf("%s is listed twice", route)
			}
			decided[route] = true
			if !slices.Contains(registered, route) {
				t.Errorf("%s is listed but not in server.go", route)
				continue
			}
			if got := control.AgentRoute(route); got != (l.name == "allowed") {
				t.Errorf("%s: in agentRoutes = %v, but listed as %s", route, got, l.name)
			}
			if st, code := e.raw(tok, route); !l.ok(st, code) {
				t.Errorf("%s (%s) = %d %q", route, l.name, st, code)
			}
		}
	}
	for _, route := range registered {
		if !decided[route] {
			t.Errorf("%s: what may an agent token do with it? Add it to one of the lists (closed, unless it is about its own access)", route)
		}
	}
}

// raw sends route (its parameters filled in) with token and an empty object
// as body.
func (e *env) raw(token, route string) (int, string) {
	e.t.Helper()
	method, path, _ := strings.Cut(route, " ")
	path = strings.NewReplacer("{network}", "lab", "{version}", "1", "{id}", "x").Replace(path)
	var body any
	if method != http.MethodGet && method != http.MethodDelete {
		body = obj{}
	}
	st, err := e.client(token).Do(context.Background(), method, path, body, nil, nil)
	var ae *cc.Error
	if err != nil {
		ae, _ = err.(*cc.Error)
	}
	if ae == nil {
		return st, ""
	}
	return ae.Status, ae.Code
}

// agentToken creates network if needed and an agent token in it.
func (e *env) agentToken(network, subject string) string {
	e.t.Helper()
	ctx := context.Background()
	if _, err := e.admin.GetNetwork(ctx, network); err != nil {
		must[*cc.Network](e.t)(e.admin.CreateNetwork(ctx, network))
	}
	return must[*cc.APIToken](e.t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: network, Subject: subject})).Token
}

func TestAgentToken_Create(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	lab := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	seq := e.lastSeq()
	tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: "agent:deploy-bot", Description: "CI"}))
	if tok.Subject == nil || *tok.Subject != "agent:deploy-bot" || tok.NetworkID == nil || *tok.NetworkID != lab.ID || !strings.HasPrefix(tok.Token, "rlg_") {
		t.Fatalf("created %+v", tok)
	}
	evs := e.events(seq)
	if len(evs) != 1 || evs[0].Type != "api_token.created" || evs[0].Data["subject"] != "agent:deploy-bot" || strings.Contains(evs[0].Raw, tok.Token) {
		t.Fatalf("events %+v", evs)
	}
	plain := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab"}))
	if plain.Subject != nil || !strings.HasPrefix(plain.Token, "rlt_") {
		t.Fatalf("ordinary token %+v", plain)
	}
	for _, x := range must[[]cc.APIToken](t)(e.admin.ListAPITokens(ctx)) {
		if (x.Subject != nil) != (x.ID == tok.ID) {
			t.Errorf("listed %+v", x)
		}
	}

	var who struct {
		NetworkID   *string  `json:"network_id"`
		User        any      `json:"user"`
		Admin       bool     `json:"admin"`
		Permissions []string `json:"permissions"`
		Subject     *string  `json:"subject"`
	}
	if _, err := e.client(tok.Token).Do(ctx, "GET", "/v1/whoami", nil, &who, nil); err != nil {
		t.Fatal(err)
	}
	if who.Admin || who.Permissions == nil || len(who.Permissions) != 0 || who.User != nil ||
		who.Subject == nil || *who.Subject != "agent:deploy-bot" || who.NetworkID == nil || *who.NetworkID != lab.ID {
		t.Fatalf("whoami %+v", who)
	}

	for _, s := range []string{"bot", "agent:", "agent:---", "agent:a b", "agent:a\n", "Agent:bot", "user:ana@example.com", "node:db", "tag:ci", "service:x", "agent:" + strings.Repeat("a", 129)} {
		_, err := e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: s})
		if err == nil {
			t.Errorf("subject %q accepted", s)
			continue
		}
		wantCode(t, err, "validation_failed")
	}
	_, err := e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Subject: "agent:bot"})
	wantCode(t, err, "validation_failed")
	_, err = e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "nope", Subject: "agent:bot"})
	wantCode(t, err, "not_found")
}

// A rotation keeps the binding, with the new secret and with the old one
// during its grace; expiry and deletion end it.
func TestAgentToken_RotateExpireDelete(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: "agent:bot", TTL: "2h"}))
	limited := func(secret string) {
		t.Helper()
		c := e.client(secret)
		w := must[*cc.Whoami](t)(c.Whoami(ctx))
		if w.TokenID != tok.ID || w.Subject == nil || *w.Subject != "agent:bot" {
			t.Fatalf("whoami %+v", w)
		}
		_, err := c.ListNodes(ctx, "lab")
		wantCode(t, err, "forbidden")
	}
	limited(tok.Token)

	var rot cc.APIToken
	if _, err := e.admin.Do(ctx, "POST", "/v1/api-tokens/"+tok.ID+"/rotate", nil, &rot, nil); err != nil {
		t.Fatal(err)
	}
	if rot.Subject == nil || *rot.Subject != "agent:bot" || !strings.HasPrefix(rot.Token, "rlg_") || rot.Token == tok.Token {
		t.Fatalf("rotated %+v", rot)
	}
	limited(rot.Token)
	limited(tok.Token)

	e.clock.Advance(2 * time.Hour)
	_, err := e.client(rot.Token).Whoami(ctx)
	wantCode(t, err, "unauthorized")

	again := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: "agent:bot"}))
	if err := e.admin.RevokeAPIToken(ctx, again.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.client(again.Token).Whoami(ctx)
	wantCode(t, err, "unauthorized")
}

// GET /v1/me/access of an agent token: the active grants of its own subject
// in its own network. A person cannot claim, nor an admin's token request.
func TestAgentToken_MyAccess(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "other"))
	grant := func(network, subject, target string) string {
		return must[*cc.Access](t)(e.admin.CreateAccess(ctx, network, cc.AccessCreate{Subject: subject, Target: target, Ports: []int{22}})).ID
	}
	mine := grant("lab", "agent:bot", "node:db")
	revoked := grant("lab", "agent:bot", "tag:x")
	if err := e.admin.RevokeAccess(ctx, "lab", revoked); err != nil {
		t.Fatal(err)
	}
	grant("lab", "agent:bot2", "node:db")
	grant("lab", "tag:ci", "node:db")
	grant("other", "agent:bot", "tag:x")
	got := must[[]cc.Access](t)(e.client(e.agentToken("lab", "agent:bot")).ListMyAccess(ctx))
	if len(got) != 1 || got[0].ID != mine || got[0].JoinKey != "" {
		t.Fatalf("own access %+v", got)
	}

	_, err := e.admin.ListMyAccess(ctx) // an admin's API token is nobody
	wantCode(t, err, "forbidden")
	_, err = e.admin.ClaimAccessRequest(ctx, "x")
	wantCode(t, err, "forbidden")
	admin.wantCode(403, "forbidden", "POST", "/v1/me/access-requests/x/claim", nil)
	admin.want(200, "GET", "/v1/me/access", nil, nil)
}

// v17 seeds: the same rows on both engines.
var v17Rows = []string{
	`INSERT INTO networks (pk, id, name, version, created_at) VALUES (1, 'net_a', 'lab', 9, 1)`,
	`INSERT INTO api_tokens (pk, id, network_pk, hash, description, created_at) VALUES (1, 'tok_a', 1, x'04', 'ci', 1)`,
	`INSERT INTO users (pk, id, issuer, sub, email, name, created_at) VALUES (1, 'usr_a', 'local', 's', 'a@x.com', 'A', 1)`,
}

// checkV18: old tokens are not agents', and a request outlives whoever made
// it (nobody then: neither column points at them).
func checkV18(t *testing.T, db *sql.DB) {
	t.Helper()
	var subject sql.NullString
	if err := db.QueryRow(`SELECT subject FROM api_tokens WHERE id = 'tok_a'`).Scan(&subject); err != nil || subject.Valid {
		t.Fatalf("subject of an old token: %v %v", subject, err)
	}
	for _, q := range []string{
		`INSERT INTO access_requests (id, network_pk, requester_user_pk, subject, target, ports, ttl_ms, reason, created_at, expires_at)
			VALUES ('areq_u', 1, 1, 'user:a@x.com', 'node:db', '[22]', 1, 'r', 1, 2)`,
		`INSERT INTO access_requests (id, network_pk, requester_token_pk, subject, target, ports, ttl_ms, reason, created_at, expires_at)
			VALUES ('areq_t', 1, 1, 'agent:bot', 'node:db', '[22]', 1, 'r', 1, 2)`,
		`DELETE FROM users WHERE id = 'usr_a'`,
		`DELETE FROM api_tokens WHERE id = 'tok_a'`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM access_requests WHERE status = 'pending' AND requester_user_pk IS NULL AND requester_token_pk IS NULL`).
		Scan(&n); err != nil || n != 2 {
		t.Fatalf("requests left: %d %v", n, err)
	}
	if _, err := db.Exec(`DELETE FROM networks WHERE id = 'net_a'`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM access_requests`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("requests of a deleted network: %d %v", n, err)
	}
}

func TestMigrationV17ToV18Requests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v17.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range append(append(slices.Clone(control.Migrations[:17]), `PRAGMA user_version = 17`), v17Rows...) {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	old.Close()
	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkV18(t, db)
}

// The same on PostgreSQL (RELNET_TEST_PG).
func TestPG_MigrationV17ToV18Requests(t *testing.T) {
	if !pgdbtest.Enabled() {
		t.Skip("needs " + pgdbtest.Env)
	}
	dsn := pgdbtest.DSN(t)
	old, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := control.MigratePGTo(old, 17); err != nil {
		t.Fatal(err)
	}
	for _, q := range v17Rows {
		if _, err := old.Exec(strings.ReplaceAll(q, "x'04'", `'\x04'::bytea`)); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	old.Close()
	db, err := control.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkV18(t, db)
}

// The panel's cookie does not get an agent token any further.
func TestAgentToken_AsCookie(t *testing.T) {
	e := newEnv(t)
	tok := e.agentToken("lab", "agent:bot")
	for path, want := range map[string]int{"/v1/whoami": 200, "/v1/networks": 403, "/v1/me": 403} {
		req, _ := http.NewRequest("GET", e.url+path, bytes.NewReader(nil))
		req.AddCookie(&http.Cookie{Name: "relnet_session", Value: tok})
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s with the token as cookie = %d, want %d", path, res.StatusCode, want)
		}
	}
}

package control_test

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/policy"
)

// The M1 acceptance flow: two nodes register, each sees the other in its
// network map, and when one expires the other's long-poll returns without it.
func TestTwoNodesSeeEachOtherUntilOneExpires(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	net := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, net.Name, cc.AuthKeyCreate{Reusable: true, TTL: "1h"}))

	ra := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "alpha"}))
	rb := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "beta", TTL: "10m"}))
	if ra.Node.IP == rb.Node.IP || !strings.HasPrefix(ra.Node.IP, "100.") {
		t.Fatalf("bad IPs %s %s", ra.Node.IP, rb.Node.IP)
	}

	a, b := e.client(ra.NodeKey), e.client(rb.NodeKey)
	ma := must[*cc.NetMap](t)(a.NetMap(ctx, -1, 0))
	mb := must[*cc.NetMap](t)(b.NetMap(ctx, -1, 0))
	if !slices.Equal(peerNames(ma), []string{"beta"}) || !slices.Equal(peerNames(mb), []string{"alpha"}) {
		t.Fatalf("peers: a=%v b=%v", peerNames(ma), peerNames(mb))
	}
	if ma.Peers[0].PublicKey != rb.Node.PublicKey || ma.Self.Name != "alpha" {
		t.Fatalf("unexpected map %+v", ma)
	}

	// Nothing changes: the long-poll times out with 304.
	if m, err := a.NetMap(ctx, ma.Version, time.Second); err != nil || m != nil {
		t.Fatalf("want 304, got %+v %v", m, err)
	}

	// alpha waits for a change; beta's TTL passes and the sweeper runs.
	got := make(chan *cc.NetMap, 1)
	go func() {
		m, err := a.NetMap(ctx, ma.Version, 30*time.Second)
		if err != nil {
			t.Error(err)
		}
		got <- m
	}()
	time.Sleep(100 * time.Millisecond) // let the poll start waiting
	e.clock.Advance(11 * time.Minute)
	e.sweep()

	select {
	case m := <-got:
		if m == nil || len(m.Peers) != 0 || m.Version <= ma.Version {
			t.Fatalf("after expiry: %+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll was not woken by the expiry")
	}

	// The expired node can no longer authenticate, and is gone from the API.
	_, err := b.NetMap(ctx, -1, 0)
	wantCode(t, err, "unauthorized")
	nodes := must[[]cc.Node](t)(e.admin.ListNodes(ctx, net.ID))
	if len(nodes) != 1 || nodes[0].Name != "alpha" {
		t.Fatalf("nodes after expiry: %+v", nodes)
	}
}

func TestEphemeralNodeRemovedWhenInactive(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, Ephemeral: true}))
	ra := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "a"}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "b"}))

	a := e.client(ra.NodeKey)
	// a keeps polling (heartbeat) every 3 minutes, b says nothing.
	e.clock.Advance(3 * time.Minute)
	must[*cc.NetMap](t)(a.NetMap(ctx, -1, 0))
	e.clock.Advance(3 * time.Minute)
	// Reads already hide b before the sweeper runs...
	if m := must[*cc.NetMap](t)(a.NetMap(ctx, -1, 0)); len(m.Peers) != 0 {
		t.Fatalf("inactive ephemeral peer visible before sweep: %v", peerNames(m))
	}
	// ...and the sweeper deletes it.
	e.sweep()
	if nodes := must[[]cc.Node](t)(e.admin.ListNodes(ctx, "lab")); len(nodes) != 1 || nodes[0].Name != "a" {
		t.Fatalf("nodes after sweep: %+v", nodes)
	}
}

func TestAccessMintsJoinKeyAndExpiresItsNode(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "prod"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "prod", cc.AuthKeyCreate{Tags: []string{"db"}}))
	pg := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "postgres-prod"}))
	if !slices.Equal(pg.Node.Tags, []string{"db"}) {
		t.Fatalf("tags not inherited: %v", pg.Node.Tags)
	}

	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "prod", cc.AccessCreate{
		Subject: "agent:deploy-bot", Target: "node:postgres-prod", Ports: []int{5432}, TTL: "1h",
	}))
	if acc.JoinKey == "" || acc.Address == nil || *acc.Address != "postgres-prod.mesh:5432" || acc.Status != "active" {
		t.Fatalf("access: %+v", acc)
	}

	bot := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	if bot.Node.Name != "deploy-bot" || bot.Node.Subject == nil || *bot.Node.Subject != "agent:deploy-bot" ||
		!bot.Node.Ephemeral || bot.Node.ExpiresAt == nil || !bot.Node.ExpiresAt.Equal(acc.ExpiresAt) {
		t.Fatalf("joined node: %+v", bot.Node)
	}
	// Join keys are single use.
	_, err := e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)})
	wantCode(t, err, "auth_key_invalid")

	// A node subject or tag subject mints no join key; unknown nodes are rejected.
	a2 := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "prod", cc.AccessCreate{Subject: "tag:ci", Target: "tag:db", Ports: []int{22}}))
	// M5 (Q11): a tag: target's address is its tag name.
	if a2.JoinKey != "" || a2.Address == nil || *a2.Address != "db.tag.mesh:22" {
		t.Fatalf("tag access: %+v", a2)
	}
	_, err = e.admin.CreateAccess(ctx, "prod", cc.AccessCreate{Subject: "node:ghost", Target: "node:postgres-prod", Ports: []int{1}})
	wantCode(t, err, "validation_failed")

	// The grant expires: the bot's node goes with it.
	pgc := e.client(pg.NodeKey)
	if m := must[*cc.NetMap](t)(pgc.NetMap(ctx, -1, 0)); !slices.Equal(peerNames(m), []string{"deploy-bot"}) {
		t.Fatalf("pg peers: %v", peerNames(m))
	}
	e.clock.Advance(61 * time.Minute)
	e.sweep()
	if m := must[*cc.NetMap](t)(pgc.NetMap(ctx, -1, 0)); len(m.Peers) != 0 {
		t.Fatalf("bot still visible after access expired: %v", peerNames(m))
	}
	var got cc.Access
	must[int](t)(e.admin.Do(ctx, "GET", "/v1/networks/prod/access/"+acc.ID, nil, &got, nil))
	if got.Status != "expired" {
		t.Fatalf("status %s", got.Status)
	}
}

func TestRevokeAccessRemovesJoinedNode(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "prod"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "prod", cc.AuthKeyCreate{}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "prod", cc.AccessCreate{Subject: "agent:ana@example.com", Target: "node:db", Ports: []int{5432, 22}}))
	if *acc.Address != "db.mesh" {
		t.Fatalf("address %v", *acc.Address)
	}
	bot := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	if bot.Node.Name != "ana-example-com" {
		t.Fatalf("name %s", bot.Node.Name)
	}
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/prod/access/"+acc.ID, nil, nil, nil))
	_, err := e.client(bot.NodeKey).NetMap(ctx, -1, 0)
	wantCode(t, err, "unauthorized")
}

func TestIdempotency(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	h := http.Header{"Idempotency-Key": {"k1"}}
	body := cc.AuthKeyCreate{Description: "ci"}

	var k1, k2 cc.AuthKey
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/auth-keys", body, &k1, h))
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/auth-keys", body, &k2, h))
	if k1.ID != k2.ID || k1.Key == "" || k1.Key != k2.Key {
		t.Fatalf("replay differs: %s/%s", k1.ID, k2.ID)
	}
	_, err := e.admin.Do(ctx, "POST", "/v1/networks/lab/auth-keys", cc.AuthKeyCreate{Description: "other"}, nil, h)
	wantCode(t, err, "idempotency_key_reused")

	// A retried registration with a single-use key replays instead of failing.
	node := e.client(k1.Key)
	req := cc.RegisterRequest{PublicKey: wgKey(t), Name: "n"}
	var r1, r2 cc.RegisterResponse
	must[int](t)(node.Do(ctx, "POST", "/v1/register", req, &r1, http.Header{"Idempotency-Key": {"reg"}}))
	must[int](t)(node.Do(ctx, "POST", "/v1/register", req, &r2, http.Header{"Idempotency-Key": {"reg"}}))
	if r1.Node.ID != r2.Node.ID || r1.NodeKey != r2.NodeKey {
		t.Fatal("registration not replayed")
	}
	if nodes := must[[]cc.Node](t)(e.admin.ListNodes(ctx, "lab")); len(nodes) != 1 {
		t.Fatalf("%d nodes", len(nodes))
	}
	// The key says when it was last used; an unused one, never.
	unused := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	for _, k := range must[[]cc.AuthKey](t)(e.admin.ListAuthKeys(ctx, "lab")) {
		switch k.ID {
		case k1.ID:
			if k.Uses != 1 || k.LastUsedAt == nil || !k.LastUsedAt.Equal(r1.Node.CreatedAt) {
				t.Fatalf("used key: %+v", k)
			}
		case unused.ID:
			if k.LastUsedAt != nil {
				t.Fatalf("unused key: %+v", k)
			}
		}
	}
}

func TestNetworkScopedTokenAndErrors(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "a"))
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "b"))
	var tok struct{ Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "a"}, &tok, nil))
	scoped := e.client(tok.Token)

	if nets := must[[]cc.Network](t)(scoped.ListNetworks(ctx)); len(nets) != 1 || nets[0].Name != "a" {
		t.Fatalf("scoped sees %+v", nets)
	}
	_, err := scoped.CreateAuthKey(ctx, "b", cc.AuthKeyCreate{})
	wantCode(t, err, "not_found")
	_, err = scoped.CreateNetwork(ctx, "c")
	wantCode(t, err, "forbidden")
	_, err = e.client("rlt_nope").ListNetworks(ctx)
	wantCode(t, err, "unauthorized")
	_, err = e.admin.CreateAuthKey(ctx, "a", cc.AuthKeyCreate{TTL: "forever", Tags: []string{"Bad Tag"}})
	var ae *cc.Error
	if !errors.As(err, &ae) || ae.Code != "validation_failed" || len(ae.Errors) != 2 {
		t.Fatalf("want 2 field errors, got %v", err)
	}
	_, err = e.admin.Do(ctx, "POST", "/v1/networks", map[string]any{"name": "x", "extra": 1}, nil, nil)
	wantCode(t, err, "invalid_request")
}

func TestPagination(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	for range 5 {
		must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	}
	var seen []string
	cursor := ""
	for pages := 0; ; pages++ {
		var p cc.List[cc.AuthKey]
		must[int](t)(e.admin.Do(ctx, "GET", "/v1/networks/lab/auth-keys?limit=2&cursor="+cursor, nil, &p, nil))
		for _, k := range p.Data {
			seen = append(seen, k.ID)
		}
		if p.NextCursor == nil {
			if pages != 2 {
				t.Fatalf("pages %d", pages+1)
			}
			break
		}
		cursor = *p.NextCursor
	}
	if len(seen) != 5 {
		t.Fatalf("saw %d keys", len(seen))
	}
}

// Every route the server registers must be documented in api/openapi.yaml.
func TestRoutesAreInOpenAPI(t *testing.T) {
	spec, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	var path string
	sc := bufio.NewScanner(strings.NewReader(string(spec)))
	pathRe := regexp.MustCompile(`^  (/v1/\S*):$`)
	methodRe := regexp.MustCompile(`^    (get|post|delete|put|patch):$`)
	for sc.Scan() {
		if m := pathRe.FindStringSubmatch(sc.Text()); m != nil {
			path = m[1]
		} else if m := methodRe.FindStringSubmatch(sc.Text()); m != nil && path != "" {
			documented[strings.ToUpper(m[1])+" "+path] = true
		}
	}
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := regexp.MustCompile(`"((?:GET|POST|DELETE|PUT|PATCH) /v1/[^"]*)"`).FindAllStringSubmatch(string(src), -1)
	if len(routes) < 20 {
		t.Fatalf("found only %d routes", len(routes))
	}
	for _, r := range routes {
		if !documented[r[1]] {
			t.Errorf("route %q not in openapi.yaml", r[1])
		}
		delete(documented, r[1])
	}
	for r := range documented {
		t.Errorf("openapi.yaml documents %q but the server has no such route", r)
	}
}

// ---- M2 F0: contract freeze ----

// Every M2 route is wired to its handler: not the mux fallback, and no
// route answers 501 any more (the F0 stubs are gone). Bodies are empty, so
// most answer 400/404; the point is who answers, not what.
func TestM2RoutesAreWired(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	for _, r := range []struct{ method, path string }{
		{"PATCH", "/v1/networks/lab"},
		{"PATCH", "/v1/networks/lab/nodes/node_x"},
		{"POST", "/v1/networks/lab/access/check"},
		{"GET", "/v1/events"},
		{"GET", "/v1/networks/lab/webhooks"},
		{"POST", "/v1/networks/lab/webhooks"},
		{"GET", "/v1/networks/lab/webhooks/wh_x"},
		{"PATCH", "/v1/networks/lab/webhooks/wh_x"},
		{"DELETE", "/v1/networks/lab/webhooks/wh_x"},
		{"GET", "/v1/networks/lab/webhooks/wh_x/deliveries"},
		{"POST", "/v1/networks/lab/webhooks/wh_x/test"},
	} {
		status, err := e.admin.Do(ctx, r.method, r.path, map[string]any{}, nil, nil)
		var ae *cc.Error
		errors.As(err, &ae)
		switch {
		case status == http.StatusMethodNotAllowed,
			ae != nil && ae.Code == "not_found" && strings.HasPrefix(ae.Detail, "route "):
			t.Errorf("%s %s is not routed: %v", r.method, r.path, err)
		case status == http.StatusNotImplemented:
			t.Errorf("%s %s: still 501: %v", r.method, r.path, err)
		}
		t.Logf("%s %s -> %d", r.method, r.path, status)
	}
	// Unauthenticated requests are rejected before reaching a handler.
	_, err := e.client("").Do(ctx, "GET", "/v1/events", nil, nil, nil)
	wantCode(t, err, "unauthorized")
}

func TestRegisterWithEndpointsAndPatchSelf(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	reg := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{
		PublicKey: wgKey(t), Name: "db", ListenPort: 51820, Endpoints: []string{"203.0.113.7:51820"},
	}))
	if reg.Node.Endpoints == nil {
		t.Fatalf("endpoints must be an array, got %+v", reg.Node)
	}
	port := 51821
	n := must[*cc.Node](t)(e.client(reg.NodeKey).PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port, Endpoints: []string{"203.0.113.7:51821"}}))
	if n.ID != reg.Node.ID {
		t.Fatalf("PATCH /v1/self returned %+v", n)
	}
	// Strict decoding: unknown fields are still rejected.
	_, err := e.client(reg.NodeKey).Do(ctx, "PATCH", "/v1/self", map[string]any{"bogus": 1}, nil, nil)
	wantCode(t, err, "invalid_request")
}

// Responses decode into the controlclient mirrors with unknown fields
// disallowed: server structs and client types stay in step.
func TestClientTypesMatchServer(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, Tags: []string{"db"}}))
	a := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "a"}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "b"}))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:x", Target: "node:a", Ports: []int{22}}))

	do := func(token, method, path string, in, out any) {
		t.Helper()
		var reqBody io.Reader
		if in != nil {
			b, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			reqBody = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, e.url+path, reqBody)
		req.Header.Set("Authorization", "Bearer "+token)
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if resp.StatusCode >= 300 {
			t.Fatalf("%s %s: %d\n%s", method, path, resp.StatusCode, body)
		}
		if err := dec.Decode(out); err != nil {
			t.Fatalf("%s %s: %v\n%s", method, path, err, body)
		}
	}
	strict := func(token, path string, out any) { t.Helper(); do(token, "GET", path, nil, out) }
	var (
		m   cc.NetMap
		n   cc.Node
		nw  cc.Network
		ak  cc.AuthKey
		ac  cc.Access
		nds cc.List[cc.Node]
	)
	strict(a.NodeKey, "/v1/self/netmap", &m)
	strict(a.NodeKey, "/v1/self", &n)
	strict(e.admin.Token, "/v1/networks/lab", &nw)
	strict(e.admin.Token, "/v1/networks/lab/auth-keys/"+key.ID, &ak)
	strict(e.admin.Token, "/v1/networks/lab/access/"+acc.ID, &ac)
	strict(e.admin.Token, "/v1/networks/lab/nodes", &nds)
	if nw.Policy != "open" || m.Policy != "open" || len(m.Peers) != 1 {
		t.Fatalf("policy/peers: %+v %+v", nw, m)
	}
	p := m.Peers[0]
	if p.Name != "b" || !slices.Equal(p.AllowedIPs, []string{p.IP + "/32"}) || p.Endpoints == nil ||
		len(p.AllowedIn) != 1 || !p.AllowedIn[0].All || len(p.AllowedOut) != 1 {
		t.Fatalf("netmap peer: %+v", p)
	}
	if ac.TargetIPs == nil || ac.Warnings == nil {
		t.Fatalf("access arrays must not be null: %+v", ac)
	}

	// M2 routes, each response decoded strictly.
	var (
		acs  cc.List[cc.Access]
		chk  cc.AccessCheckResult
		self cc.Node
		upd  cc.Node
		evs  cc.EventList
		whc  cc.Webhook
		wh   cc.Webhook
		whs  cc.List[cc.Webhook]
		dls  cc.List[cc.WebhookDelivery]
		tev  cc.Event
	)
	port := 51820
	do(a.NodeKey, "PATCH", "/v1/self", cc.SelfUpdate{ListenPort: &port, Endpoints: []string{"203.0.113.7:51820"}}, &self)
	do(e.admin.Token, "PATCH", "/v1/networks/lab", cc.NetworkUpdate{Policy: "grants"}, &nw)
	tags := []string{"web"}
	do(e.admin.Token, "PATCH", "/v1/networks/lab/nodes/"+a.Node.ID, cc.NodeUpdate{Tags: &tags}, &upd)
	strict(e.admin.Token, "/v1/networks/lab/access", &acs)
	do(e.admin.Token, "POST", "/v1/networks/lab/access/check", cc.AccessCheck{From: "agent:x", To: "node:b", Port: 22}, &chk)
	strict(e.admin.Token, "/v1/events?network=lab&limit=100", &evs)
	off := false
	do(e.admin.Token, "POST", "/v1/networks/lab/webhooks", cc.WebhookCreate{URL: "http://127.0.0.1:9/hook", Enabled: &off}, &whc)
	strict(e.admin.Token, "/v1/networks/lab/webhooks", &whs)
	strict(e.admin.Token, "/v1/networks/lab/webhooks/"+whc.ID, &wh)
	desc := "x"
	do(e.admin.Token, "PATCH", "/v1/networks/lab/webhooks/"+whc.ID, cc.WebhookUpdate{Description: &desc}, &wh)
	do(e.admin.Token, "POST", "/v1/networks/lab/webhooks/"+whc.ID+"/test", nil, &tev)
	strict(e.admin.Token, "/v1/networks/lab/webhooks/"+whc.ID+"/deliveries", &dls)
	switch {
	case self.ListenPort == nil || *self.ListenPort != port || len(self.Endpoints) != 1:
		t.Fatalf("PATCH self: %+v", self)
	case nw.Policy != "grants":
		t.Fatalf("PATCH network: %+v", nw)
	case !slices.Equal(upd.Tags, tags):
		t.Fatalf("PATCH node: %+v", upd)
	case len(acs.Data) != 1 || chk.AccessIDs == nil:
		t.Fatalf("access list/check: %+v %+v", acs, chk)
	case len(evs.Data) == 0 || evs.NextCursor == "":
		t.Fatalf("events: %+v", evs)
	case whc.Secret == "" || wh.Secret != "" || len(whs.Data) != 1 || wh.Description != "x" || dls.Data == nil:
		t.Fatalf("webhooks: %+v %+v %+v %+v", whc, wh, whs, dls)
	case tev.Type != "webhook.test":
		t.Fatalf("webhook test: %+v", tev)
	}
}

// m1Schema is the schema M1 shipped (3390196), before user_version existed.
const m1Schema = `CREATE TABLE IF NOT EXISTS networks (
	pk         INTEGER PRIMARY KEY,
	id         TEXT NOT NULL UNIQUE,
	name       TEXT NOT NULL UNIQUE,
	version    INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
	pk           INTEGER PRIMARY KEY,
	id           TEXT NOT NULL UNIQUE,
	network_pk   INTEGER REFERENCES networks(pk) ON DELETE CASCADE,
	description  TEXT NOT NULL DEFAULT '',
	hash         BLOB NOT NULL UNIQUE,
	created_at   INTEGER NOT NULL,
	expires_at   INTEGER,
	last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS access (
	pk          INTEGER PRIMARY KEY,
	id          TEXT NOT NULL UNIQUE,
	network_pk  INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	subject     TEXT NOT NULL,
	target      TEXT NOT NULL,
	ports       TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	created_at  INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	revoked_at  INTEGER
);
CREATE INDEX IF NOT EXISTS access_network ON access(network_pk, pk);

CREATE TABLE IF NOT EXISTS auth_keys (
	pk          INTEGER PRIMARY KEY,
	id          TEXT NOT NULL UNIQUE,
	network_pk  INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	access_pk   INTEGER REFERENCES access(pk) ON DELETE CASCADE,
	description TEXT NOT NULL DEFAULT '',
	hash        BLOB NOT NULL UNIQUE,
	reusable    INTEGER NOT NULL,
	ephemeral   INTEGER NOT NULL,
	tags        TEXT NOT NULL DEFAULT '[]',
	node_ttl_ms INTEGER,
	uses        INTEGER NOT NULL DEFAULT 0,
	created_at  INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	revoked_at  INTEGER
);
CREATE INDEX IF NOT EXISTS auth_keys_network ON auth_keys(network_pk, pk);

CREATE TABLE IF NOT EXISTS nodes (
	pk           INTEGER PRIMARY KEY,
	id           TEXT NOT NULL UNIQUE,
	network_pk   INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	name         TEXT NOT NULL,
	ip           TEXT NOT NULL,
	public_key   TEXT NOT NULL,
	key_hash     BLOB NOT NULL UNIQUE,
	tags         TEXT NOT NULL DEFAULT '[]',
	subject      TEXT,
	ephemeral    INTEGER NOT NULL,
	auth_key_pk  INTEGER REFERENCES auth_keys(pk) ON DELETE SET NULL,
	access_pk    INTEGER REFERENCES access(pk) ON DELETE CASCADE,
	created_at   INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL,
	expires_at   INTEGER,
	UNIQUE (network_pk, name),
	UNIQUE (network_pk, ip),
	UNIQUE (network_pk, public_key)
);
CREATE INDEX IF NOT EXISTS nodes_expiry ON nodes(expires_at);

CREATE TABLE IF NOT EXISTS idempotency (
	scope      TEXT NOT NULL,
	key        TEXT NOT NULL,
	req_hash   BLOB NOT NULL,
	status     INTEGER NOT NULL DEFAULT 0, -- 0 = in progress
	body       BLOB,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (scope, key)
);`

func TestMigrationFromM1KeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m1.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		m1Schema,
		`INSERT INTO networks (pk, id, name, version, created_at) VALUES (1, 'net_a', 'lab', 7, 1)`,
		`INSERT INTO api_tokens (id, hash, created_at) VALUES ('tok_a', x'01', 1)`,
		`INSERT INTO access (pk, id, network_pk, subject, target, ports, created_at, expires_at) VALUES (1, 'acc_a', 1, 'agent:x', 'node:db', '[5432]', 1, 99999999999999)`,
		`INSERT INTO auth_keys (pk, id, network_pk, hash, reusable, ephemeral, created_at, expires_at) VALUES (1, 'ak_a', 1, x'02', 1, 0, 1, 99999999999999)`,
		`INSERT INTO nodes (id, network_pk, name, ip, public_key, key_hash, tags, ephemeral, auth_key_pk, created_at, last_seen_at)
		 VALUES ('node_a', 1, 'db', '100.64.0.9', 'pk', x'03', '["db"]', 0, 1, 1, 1)`,
	} {
		if _, err := old.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	old.Close()

	for range 2 { // migrating twice is a no-op
		db, err := control.OpenDB(path)
		if err != nil {
			t.Fatal(err)
		}
		var (
			ver, version                    int
			policy, endpoints, tags, discov string
			listenPort, observedIP, probe   sql.NullString
			endedAt                         sql.NullInt64
			nEvents, nHooks, nDeliver       int
		)
		q := func(query string, dst ...any) {
			t.Helper()
			if err := db.QueryRow(query).Scan(dst...); err != nil {
				t.Fatalf("%s: %v", query, err)
			}
		}
		q(`PRAGMA user_version`, &ver)
		q(`SELECT policy, version FROM networks WHERE id = 'net_a'`, &policy, &version)
		q(`SELECT endpoints, listen_port, observed_ip, tags, probe_key, discovered_endpoints FROM nodes WHERE id = 'node_a'`,
			&endpoints, &listenPort, &observedIP, &tags, &probe, &discov)
		q(`SELECT ended_at FROM access WHERE id = 'acc_a'`, &endedAt)
		q(`SELECT count(*) FROM events`, &nEvents)
		q(`SELECT count(*) FROM webhooks`, &nHooks)
		q(`SELECT count(*) FROM webhook_deliveries`, &nDeliver)
		var aclVersion int
		var owner, keyExp, prevHash sql.NullInt64
		q(`SELECT acl_version FROM networks WHERE id = 'net_a'`, &aclVersion)
		q(`SELECT owner_user_pk, key_expires_at, prev_key_until FROM nodes WHERE id = 'node_a'`, &owner, &keyExp, &prevHash)
		if aclVersion != 0 || owner.Valid || keyExp.Valid || prevHash.Valid {
			t.Fatalf("after migration: acl_version=%d owner=%v key_expires_at=%v prev_key_until=%v", aclVersion, owner, keyExp, prevHash)
		}
		if ver != control.SchemaVersion || ver != 18 || policy != "open" || version != 7 || endpoints != "[]" ||
			listenPort.Valid || observedIP.Valid || tags != `["db"]` || endedAt.Valid || nEvents+nHooks+nDeliver != 0 ||
			probe.Valid || discov != "[]" {
			t.Fatalf("after migration: v%d policy=%s version=%d endpoints=%s tags=%s", ver, policy, version, endpoints, tags)
		}
		db.Close()
	}
}

// Every M1 mutation writes its event, in order, with the right reason and
// no secret in any payload.
func TestEveryM1MutationEmitsAnEvent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	net := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	eph := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, Ephemeral: true}))
	db := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{5432}}))
	must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab/access/"+acc.ID, nil, nil, nil))
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab/access/"+acc.ID, nil, nil, nil)) // no-op: no event
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab/auth-keys/"+eph.ID, nil, nil, nil))
	eph2 := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Ephemeral: true}))
	must[*cc.RegisterResponse](t)(e.client(eph2.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "idle"}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "short", TTL: "1m"}))
	leaver := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "leaver"}))
	if err := e.client(leaver.NodeKey).Leave(ctx); err != nil {
		t.Fatal(err)
	}
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab/nodes/"+db.Node.ID, nil, nil, nil))
	e.clock.Advance(6 * time.Minute) // short's TTL and idle's inactivity
	e.sweep()
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab", nil, nil, nil))

	type ev struct{ typ, detail string }
	var got []ev
	for _, x := range e.events(0) {
		d := ""
		switch x.Type {
		case control.EventNodeRemoved:
			d = x.Data["name"].(string) + ":" + x.Data["reason"].(string)
		case control.EventNodeRegistered:
			d = x.Data["name"].(string)
		}
		if x.NetworkID == nil || *x.NetworkID != net.ID {
			t.Errorf("%s: network_id %v", x.Type, x.NetworkID)
		}
		if regexp.MustCompile(`rl[tanw]_|whsec_`).MatchString(x.Raw) {
			t.Errorf("%s leaks a secret: %s", x.Type, x.Raw)
		}
		if !strings.HasPrefix(x.ID, "evt_") {
			t.Errorf("event id %s", x.ID)
		}
		got = append(got, ev{x.Type, d})
	}
	// The sweeper removes short and idle in pk order.
	want := []ev{
		{"network.created", ""},
		{"auth_key.created", ""},
		{"auth_key.created", ""},
		{"node.registered", "db"},
		{"access.created", ""},
		{"node.registered", "bot"},
		{"node.removed", "bot:access_revoked"},
		{"access.revoked", ""},
		{"auth_key.revoked", ""},
		{"auth_key.created", ""},
		{"node.registered", "idle"},
		{"node.registered", "short"},
		{"node.registered", "leaver"},
		{"node.removed", "leaver:left"},
		{"node.removed", "db:deleted"},
		{"node.removed", "idle:inactive"},
		{"node.removed", "short:expired"},
		{"network.deleted", ""},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("events:\n got %v\nwant %v", got, want)
	}
}

// ---- M3 F0: contract freeze ----

// A v2 (M2) database migrates to v3 without losing anything; the new node
// columns start empty.
func TestMigrationV2ToV3KeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m2.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		control.Migrations[0], control.Migrations[1], `PRAGMA user_version = 2`,
		`INSERT INTO networks (pk, id, name, version, created_at, policy) VALUES (1, 'net_a', 'lab', 9, 1, 'grants')`,
		`INSERT INTO nodes (id, network_pk, name, ip, public_key, key_hash, tags, ephemeral, created_at, last_seen_at,
			endpoints, listen_port, observed_ip)
		 VALUES ('node_a', 1, 'db', '100.64.0.9', 'pk', x'03', '["db"]', 0, 1, 1, '["203.0.113.7:51820"]', 51820, '198.51.100.4')`,
		`INSERT INTO events (id, network_id, type, data, created_at) VALUES ('evt_a', 'net_a', 'network.created', '{}', 1)`,
	} {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	old.Close()

	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var (
		ver, version, port, nEvents int
		policy, eps, obs, discov    string
		probe                       sql.NullString
	)
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT n.endpoints, n.listen_port, n.observed_ip, n.probe_key, n.discovered_endpoints, net.policy, net.version
		FROM nodes n JOIN networks net ON net.pk = n.network_pk WHERE n.id = 'node_a'`).
		Scan(&eps, &port, &obs, &probe, &discov, &policy, &version); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM events`).Scan(&nEvents); err != nil {
		t.Fatal(err)
	}
	if ver != control.SchemaVersion || eps != `["203.0.113.7:51820"]` || port != 51820 || obs != "198.51.100.4" || probe.Valid ||
		discov != "[]" || policy != "grants" || version != 9 || nEvents != 1 {
		t.Fatalf("after v2→v3: v%d eps=%s port=%d obs=%s probe=%v discov=%s policy=%s version=%d events=%d",
			ver, eps, port, obs, probe, discov, policy, version, nEvents)
	}
}

// Register and PATCH /v1/self accept the M3 fields (stored from C1 on);
// every Node and NetMap carries them, and the netmap has relays.
func TestM3FieldsAccepted(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	reg := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{
		PublicKey: wgKey(t), Name: "a", ProbeKey: wgKey(t), DiscoveredEndpoints: []string{"192.168.1.10:51820"},
	}))
	if reg.Node.DiscoveredEndpoints == nil {
		t.Fatalf("discovered_endpoints must be an array: %+v", reg.Node)
	}
	pk := wgKey(t)
	n := must[*cc.Node](t)(e.client(reg.NodeKey).PatchSelf(ctx, cc.SelfUpdate{ProbeKey: &pk, DiscoveredEndpoints: []string{"198.51.100.7:40000"}}))
	if n.ID != reg.Node.ID {
		t.Fatalf("PATCH /v1/self: %+v", n)
	}
	m := must[*cc.NetMap](t)(e.client(reg.NodeKey).NetMap(ctx, -1, 0))
	if m.Relays == nil {
		t.Fatalf("netmap relays must be an array: %+v", m)
	}
}

// GET /v1/relay is routed; with the relay off it is 503 relay_disabled.
func TestRelayRouteDisabled(t *testing.T) {
	e := newEnv(t)
	status, err := e.admin.Do(context.Background(), "GET", "/v1/relay", nil, nil, nil)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("status %d: %v", status, err)
	}
	wantCode(t, err, "relay_disabled")
}

// visibleTo (the relay's authorization) is exactly the netmaps: for each
// node, its set equals the keys of the peers in its network map, over the
// M2 policy cases (open mesh, node and tag grants, identity join keys,
// expiry, revoke, removal).
func TestVisibleToEqualsNetmap(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "mesh"}))
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	nodes := map[string][]*cc.RegisterResponse{}
	reg := func(network, name string, tags ...string) *cc.RegisterResponse {
		k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, network, cc.AuthKeyCreate{Tags: tags}))
		r := must[*cc.RegisterResponse](t)(e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: name}))
		nodes[network] = append(nodes[network], r)
		return r
	}
	for i := range 3 {
		reg("mesh", "m"+strconv.Itoa(i))
	}
	reg("lab", "db", "db")
	reg("lab", "web")
	reg("lab", "ci")
	reg("lab", "lonely")
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "mesh", cc.AccessCreate{Subject: "agent:bot", Target: "node:m0", Ports: []int{22}}))
	bot := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	nodes["mesh"] = append(nodes["mesh"], bot)
	must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:web", Target: "tag:db", Ports: []int{5432}}))
	short := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:ci", Target: "node:web", Ports: []int{22}, TTL: "1m"}))
	_ = short

	check := func(step string) {
		t.Helper()
		for network, rs := range nodes {
			vis, err := e.srv.VisibleTo(ctx, network)
			if err != nil {
				t.Fatalf("%s: VisibleTo(%s): %v", step, network, err)
			}
			live := 0
			for _, r := range rs {
				m, err := e.client(r.NodeKey).NetMap(ctx, -1, 0)
				if err != nil {
					continue // removed or expired: must not be in vis either
				}
				live++
				self := mustKey(t, r.Node.PublicKey)
				want := map[[32]byte]bool{}
				for _, p := range m.Peers {
					want[mustKey(t, p.PublicKey)] = true
				}
				got, ok := vis[self]
				if !ok {
					t.Fatalf("%s: %s/%s missing from visibleTo", step, network, r.Node.Name)
				}
				if len(got) != len(want) {
					t.Fatalf("%s: %s/%s: visibleTo %d peers, netmap %d", step, network, r.Node.Name, len(got), len(want))
				}
				for k := range want {
					if !got[k] {
						t.Fatalf("%s: %s/%s: netmap peer not in visibleTo", step, network, r.Node.Name)
					}
				}
			}
			if live != len(vis) {
				t.Fatalf("%s: %s: %d live nodes, visibleTo has %d", step, network, live, len(vis))
			}
		}
	}
	check("initial")
	e.clock.Advance(2 * time.Minute) // ci→web expires (not swept yet: read-time expiry)
	check("after expiry")
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/mesh/access/"+acc.ID, nil, nil, nil)) // bot removed
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "mesh", cc.NetworkUpdate{Policy: "grants"}))
	check("after revoke and policy change")
	if _, err := e.srv.VisibleTo(ctx, "net_missing"); err == nil {
		t.Fatal("VisibleTo of a missing network succeeded")
	}
	if e.srv.VisibleToCalls() == 0 {
		t.Fatal("VisibleToCalls not counted")
	}
}

// ---- M4 F0 ----

// v3 → v4 keeps every row and gives the new columns their defaults.
func TestMigrationV3ToV4KeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m3.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		control.Migrations[0], control.Migrations[1], control.Migrations[2], `PRAGMA user_version = 3`,
		`INSERT INTO networks (pk, id, name, version, created_at, policy) VALUES (1, 'net_a', 'lab', 9, 1, 'grants')`,
		`INSERT INTO nodes (id, network_pk, name, ip, public_key, key_hash, tags, ephemeral, created_at, last_seen_at,
			endpoints, listen_port, observed_ip, probe_key, discovered_endpoints)
		 VALUES ('node_a', 1, 'db', '100.64.0.9', 'pk', x'03', '["db"]', 0, 1, 1, '[]', 51820, '198.51.100.4', 'probe', '["192.0.2.1:1"]')`,
		`INSERT INTO api_tokens (id, network_pk, hash, description, created_at) VALUES ('tok_a', 1, x'04', 'ci', 1)`,
		`INSERT INTO events (id, network_id, type, data, created_at) VALUES ('evt_a', 'net_a', 'network.created', '{}', 1)`,
	} {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	old.Close()

	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var (
		ver, version, aclVersion, nEvents, nTokens                 int
		policy, aliases, probe, discov                             string
		keyRot, keyExp, humanExp                                   sql.NullInt64
		owner, rotatedAt, expiresAt, rotateReq, prevUntil, tokUser sql.NullInt64
		prevHash, tokPrev                                          []byte
	)
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT net.policy, net.version, net.acl_version, net.dns_aliases, net.key_rotation_ms,
			net.key_expiry_ms, net.human_key_expiry_ms, n.probe_key, n.discovered_endpoints, n.owner_user_pk,
			n.key_rotated_at, n.key_expires_at, n.rotate_requested_at, n.prev_key_hash, n.prev_key_until
		FROM nodes n JOIN networks net ON net.pk = n.network_pk WHERE n.id = 'node_a'`).
		Scan(&policy, &version, &aclVersion, &aliases, &keyRot, &keyExp, &humanExp, &probe, &discov, &owner,
			&rotatedAt, &expiresAt, &rotateReq, &prevHash, &prevUntil); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM events`).Scan(&nEvents); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*), max(user_pk), max(prev_hash) FROM api_tokens WHERE id = 'tok_a'`).Scan(&nTokens, &tokUser, &tokPrev); err != nil {
		t.Fatal(err)
	}
	if ver != control.SchemaVersion || ver != 18 || policy != "grants" || version != 9 || aclVersion != 0 || aliases != "[]" ||
		keyRot.Valid || keyExp.Valid || humanExp.Valid || probe != "probe" || discov != `["192.0.2.1:1"]` ||
		owner.Valid || rotatedAt.Valid || expiresAt.Valid || rotateReq.Valid || prevHash != nil || prevUntil.Valid ||
		nEvents != 1 || nTokens != 1 || tokUser.Valid || tokPrev != nil {
		t.Fatalf("after v3→v4: v%d policy=%s version=%d acl=%d aliases=%s rot=%v exp=%v human=%v probe=%s discov=%s owner=%v events=%d tokens=%d",
			ver, policy, version, aclVersion, aliases, keyRot, keyExp, humanExp, probe, discov, owner, nEvents, nTokens)
	}
	for _, table := range []string{"users", "acls", "logins", "retired_keys"} {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d rows, %v", table, n, err)
		}
	}
	// Existing networks keep rotation off (null); new ones get the defaults.
}

// New networks get the M4 key defaults (Q6, Q9): rotation 90d, machine
// expiry off, people 180d; PATCH can change and clear them.
func TestNetworkKeyDefaults(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	if n.KeyRotation == nil || *n.KeyRotation != "90d" || n.KeyExpiry != nil || n.HumanKeyExpiry == nil || *n.HumanKeyExpiry != "180d" {
		t.Fatalf("defaults: rotation %v expiry %v human %v", n.KeyRotation, n.KeyExpiry, n.HumanKeyExpiry)
	}
	var got cc.Network
	if _, err := e.admin.Do(ctx, "PATCH", "/v1/networks/lab", cc.NetworkUpdate{
		KeyRotation: cc.Null[string](), KeyExpiry: cc.Some("30d"),
	}, &got, nil); err != nil {
		t.Fatal(err)
	}
	if got.KeyRotation != nil || got.KeyExpiry == nil || *got.KeyExpiry != "30d" || got.HumanKeyExpiry == nil {
		t.Fatalf("after PATCH: rotation %v expiry %v human %v", got.KeyRotation, got.KeyExpiry, got.HumanKeyExpiry)
	}
	_, err := e.admin.Do(ctx, "PATCH", "/v1/networks/lab", map[string]any{"key_expiry": "30m"}, nil, nil)
	wantCode(t, err, "validation_failed")
}

// rulesJSON (netmap allowed_in/allowed_out) always sets source, and an ACL
// rule has no access_id and names its rule.
func TestRulesJSONContract(t *testing.T) {
	acc, rule := "acc_1", "v3:ci-db"
	b, err := control.RulesJSON([]policy.Rule{
		{All: true, Source: policy.SourceMesh},
		{AccessID: &acc, Ports: []int{5432}},
		{AccessID: &acc, Ports: []int{22}, Source: policy.SourceAccess},
		{Ports: []int{5432}, Source: policy.SourceACL, ACLRule: &rule},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := []struct {
		source   string
		accessID any
		aclRule  any
	}{{"mesh", nil, nil}, {"access", "acc_1", nil}, {"access", "acc_1", nil}, {"acl", nil, "v3:ci-db"}}
	for i, w := range want {
		r := got[i]
		for _, k := range []string{"access_id", "all", "ports", "expires_at", "source", "acl_rule"} {
			if _, ok := r[k]; !ok {
				t.Fatalf("rule %d: no %q: %s", i, k, b)
			}
		}
		if r["source"] != w.source || r["access_id"] != w.accessID || r["acl_rule"] != w.aclRule {
			t.Fatalf("rule %d: %v, want %+v", i, r, w)
		}
	}
	// A real netmap: an open network's rules are mesh rules.
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	a := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "a"}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "b"}))
	m := must[*cc.NetMap](t)(e.client(a.NodeKey).NetMap(ctx, -1, 0))
	if len(m.Peers) != 1 || len(m.Peers[0].AllowedIn) == 0 {
		t.Fatalf("netmap %+v", m)
	}
	for _, r := range append(m.Peers[0].AllowedIn, m.Peers[0].AllowedOut...) {
		if r.Source != "mesh" || r.AccessID != nil || r.ACLRule != nil {
			t.Fatalf("open mesh rule %+v", r)
		}
	}
	// A fresh node carries its zone and is not asked to rotate.
	if m.DNS == nil || len(m.DNS.Domains) == 0 || m.Key.Rotate {
		t.Fatalf("netmap dns %+v key %+v", m.DNS, m.Key)
	}
}

// SSO routes are 404 oidc_disabled without -oidc-issuer.
func TestSSORoutesWithoutOIDC(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	reg := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "a"}))
	node := e.client(reg.NodeKey)
	anon := e.client("")
	for _, tc := range []struct {
		c            *cc.Client
		method, path string
		body         any
	}{
		{anon, "POST", "/v1/auth/login", cc.LoginStart{RedirectURI: "http://127.0.0.1:1/cb", CodeChallenge: strings.Repeat("a", 43)}},
		{anon, "POST", "/v1/auth/login/lgn_x/token", cc.LoginToken{Code: "c", PKCEVerifier: "v"}},
		{anon, "POST", "/v1/register/interactive", cc.InteractiveRegister{Network: "lab", PublicKey: wgKey(t)}},
		{anon, "GET", "/v1/register/interactive/lgn_x", nil},
		{anon, "GET", "/v1/auth/oidc/start?login=lgn_x", nil},
		{anon, "GET", "/v1/auth/oidc/callback?state=x&code=y", nil},
		{anon, "POST", "/v1/auth/login/lgn_x/approve", nil},
		{anon, "POST", "/v1/auth/login/lgn_x/deny", nil},
		{node, "POST", "/v1/self/reauth", nil},
	} {
		status, err := tc.c.Do(ctx, tc.method, tc.path, tc.body, nil, nil)
		if status != http.StatusNotFound {
			t.Errorf("%s %s: %d %v, want 404 oidc_disabled", tc.method, tc.path, status, err)
			continue
		}
		wantCode(t, err, "oidc_disabled")
	}
}

// Q3: a user: grant is for a person; it mints no join key (agent: does).
func TestUserGrantMintsNoJoinKey(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Tags: []string{"db"}}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	user := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "user:alice@example.com", Target: "tag:db", Ports: []int{5432}, TTL: "1h"}))
	if user.JoinKey != "" {
		t.Fatalf("user: grant minted a join key: %+v", user)
	}
	agent := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:alice", Target: "tag:db", Ports: []int{5432}, TTL: "1h"}))
	if agent.JoinKey == "" {
		t.Fatalf("agent: grant without join key: %+v", agent)
	}
	_, err := e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "user:Alice@Example.com", Target: "tag:db", Ports: []int{5432}, TTL: "1h"})
	wantCode(t, err, "validation_failed")
	// A plus address is an email like any other.
	plus := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "user:ana+dev@example.com", Target: "tag:db", Ports: []int{5432}, TTL: "1h"}))
	if plus.JoinKey != "" {
		t.Fatalf("user: grant minted a join key: %+v", plus)
	}
	// group: lives only in the ACL: no grant, no join key.
	_, err = e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "group:dbas", Target: "tag:db", Ports: []int{5432}, TTL: "1h"})
	wantCode(t, err, "validation_failed")
	_, err = e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "group:dbas", To: "node:db", Port: 5432})
	wantCode(t, err, "validation_failed")
}

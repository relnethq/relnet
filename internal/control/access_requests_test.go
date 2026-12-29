package control_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// requestsEnv is a network lab with machines db (tag staging) and web, and
// agent, an agent token's client for agent:bot.
func requestsEnv(t *testing.T, opts ...func(*control.Config)) (e *env, agent *cc.Client) {
	t.Helper()
	e = newEnv(t, opts...)
	agent = e.client(e.agentToken("lab", "agent:bot"))
	e.machine("db", "staging")
	e.machine("web")
	return e, agent
}

// machine registers a regular node.
func (e *env) machine(name string, tags ...string) *cc.RegisterResponse {
	e.t.Helper()
	ctx := context.Background()
	key := must[*cc.AuthKey](e.t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Tags: tags}))
	return must[*cc.RegisterResponse](e.t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(e.t), Name: name}))
}

func ask(t *testing.T, c *cc.Client, target, ttl string, ports ...int) *cc.AccessRequest {
	t.Helper()
	return must[*cc.AccessRequest](t)(c.CreateAccessRequest(context.Background(),
		cc.AccessRequestCreate{Target: target, Ports: ports, TTL: ttl, Reason: "check the orders"}))
}

// eventTypes are the types of the events after seq.
func (e *env) eventTypes(seq int64) string {
	var out []string
	for _, ev := range e.events(seq) {
		out = append(out, ev.Type)
	}
	return strings.Join(out, " ")
}

func TestAccessRequest_ApproveAndClaim(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	seq := e.lastSeq()
	q := ask(t, agent, "node:db", "2h", 5432, 22, 22)
	if q.Status != "pending" || q.Subject != "agent:bot" || !slices.Equal(q.Ports, []int{22, 5432}) || q.TTL != "2h" || q.Access != nil ||
		q.DecidedAt != nil || q.DecidedBy != nil || q.ClaimedAt != nil || !q.ExpiresAt.Equal(testEpoch.Add(24*time.Hour)) {
		t.Fatalf("created %+v", q)
	}
	_, err := agent.ClaimAccessRequest(ctx, q.ID)
	wantCode(t, err, "request_not_approved")

	// More than what was asked for is refused, and changes nothing.
	for _, a := range []cc.AccessRequestApprove{{Ports: []int{22, 80}}, {Ports: []int{80}}, {TTL: "3h"}, {TTL: "2h1s"}, {TTL: "x"}, {Ports: []int{0}}} {
		_, err := e.admin.ApproveAccessRequest(ctx, "lab", q.ID, a)
		wantCode(t, err, "validation_failed")
	}
	_, err = e.admin.Do(ctx, "POST", "/v1/networks/lab/access-requests/"+q.ID+"/approve", obj{"ports": []int{}}, nil, nil)
	wantCode(t, err, "validation_failed")
	if got := must[[]cc.Access](t)(e.admin.ListAccess(ctx, "lab", "", "")); len(got) != 0 {
		t.Fatalf("grants %+v", got)
	}

	// The duration counts from the approval.
	e.clock.Advance(5 * time.Hour)
	ok := must[*cc.AccessRequest](t)(e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{Ports: []int{5432}, TTL: "1h"}))
	end := testEpoch.Add(6 * time.Hour)
	if ok.Status != "approved" || !slices.Equal(ok.Ports, []int{22, 5432}) || ok.TTL != "2h" || ok.Access == nil || ok.DecidedBy == nil ||
		!strings.HasPrefix(*ok.DecidedBy, "token:") || ok.DecidedAt == nil || !ok.DecidedAt.Equal(testEpoch.Add(5*time.Hour)) ||
		!slices.Equal(ok.Access.Ports, []int{5432}) || ok.Access.Status != "active" || !ok.Access.ExpiresAt.Equal(end) {
		t.Fatalf("approved %+v %+v", ok, ok.Access)
	}
	a := must[*cc.Access](t)(e.admin.GetAccess(ctx, "lab", ok.Access.ID))
	if a.Subject != "agent:bot" || a.Target != "node:db" || !slices.Equal(a.Ports, []int{5432}) || !a.ExpiresAt.Equal(end) || a.Description != q.Reason {
		t.Fatalf("grant %+v", a)
	}
	var keys int
	if err := e.db.QueryRow(`SELECT count(*) FROM auth_keys WHERE access_pk IS NOT NULL`).Scan(&keys); err != nil || keys != 0 {
		t.Fatalf("join keys minted by the approval: %d %v", keys, err)
	}

	k := must[*cc.AccessRequestClaim](t)(agent.ClaimAccessRequest(ctx, q.ID))
	if k.AccessID != a.ID || !strings.HasPrefix(k.JoinKey, "rla_") || !k.ExpiresAt.Equal(end) {
		t.Fatalf("claim %+v", k)
	}
	_, err = agent.ClaimAccessRequest(ctx, q.ID)
	wantCode(t, err, "request_claimed")
	if got := must[*cc.AccessRequest](t)(agent.GetMyAccessRequest(ctx, q.ID)); got.ClaimedAt == nil {
		t.Fatalf("after the claim %+v", got)
	}
	n := must[*cc.RegisterResponse](t)(e.client(k.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "bot"}))
	if n.Node.AccessID == nil || *n.Node.AccessID != a.ID {
		t.Fatalf("joined %+v", n.Node)
	}

	if got := e.eventTypes(seq); got != "access_request.created access.created access_request.approved node.registered" {
		t.Fatalf("events %s", got)
	}
	for _, ev := range e.events(seq) {
		if strings.Contains(ev.Raw, "rla_") {
			t.Errorf("%s carries a key: %s", ev.Type, ev.Raw)
		}
		if strings.HasPrefix(ev.Type, "access_request.") {
			if u, ok := ev.Data["url"]; !ok || u != nil || ev.Data["id"] != q.ID {
				t.Errorf("%s: %s", ev.Type, ev.Raw)
			}
		}
	}

	// Decided is decided.
	_, err = e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{})
	wantCode(t, err, "request_not_pending")
	_, err = e.admin.DenyAccessRequest(ctx, "lab", q.ID, cc.AccessRequestDeny{})
	wantCode(t, err, "request_not_pending")
	wantCode(t, agent.CancelMyAccessRequest(ctx, q.ID), "request_not_pending")

	// No key for a grant that is over.
	for _, over := range []func(id string){
		func(id string) {
			if err := e.admin.RevokeAccess(ctx, "lab", id); err != nil {
				t.Fatal(err)
			}
		},
		func(string) { e.clock.Advance(time.Hour) },
	} {
		q := ask(t, agent, "tag:staging", "1h", 22)
		// An empty body gives what was asked for.
		var ok cc.AccessRequest
		if _, err := e.admin.Do(ctx, "POST", "/v1/networks/lab/access-requests/"+q.ID+"/approve", nil, &ok, nil); err != nil {
			t.Fatal(err)
		}
		over(ok.Access.ID)
		_, err = agent.ClaimAccessRequest(ctx, q.ID)
		wantCode(t, err, "access_not_active")
	}
}

// A grant's description is the reason, so it is counted in characters too.
func TestAccess_DescriptionCharacters(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	q := ask(t, agent, "node:db", "", 22)
	ok := must[*cc.AccessRequest](t)(e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{}))
	path, long := "/v1/networks/lab/access/"+ok.Access.ID, strings.Repeat("ñ", 200)
	var a cc.Access
	if _, err := e.admin.Do(ctx, "PATCH", path, map[string]string{"description": long}, &a, nil); err != nil || a.Description != long {
		t.Fatalf("200 characters: %v %+v", err, a)
	}
	_, err := e.admin.Do(ctx, "PATCH", path, map[string]string{"description": long + "ñ"}, &a, nil)
	wantCode(t, err, "validation_failed")
}

func TestAccessRequest_ClaimAtOnce(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	q := ask(t, agent, "node:db", "", 22)
	must[*cc.AccessRequest](t)(e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{}))
	won := atOnce(t, "request_claimed", func(int) error {
		_, err := agent.ClaimAccessRequest(ctx, q.ID)
		return err
	})
	var keys int
	if err := e.db.QueryRow(`SELECT count(*) FROM auth_keys WHERE access_pk IS NOT NULL`).Scan(&keys); err != nil || won != 1 || keys != 1 {
		t.Fatalf("%d claims won, %d keys %v", won, keys, err)
	}
}

// An agent whose claim was answered but not heard gets the same key with the
// same Idempotency-Key, and only so (relnet mcp counts on it).
func TestAccessRequest_ClaimReplay(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	q := ask(t, agent, "node:db", "", 22)
	must[*cc.AccessRequest](t)(e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{}))
	claim := func(c *cc.Client, key string) (string, error) {
		var k cc.AccessRequestClaim
		_, err := c.Do(ctx, "POST", "/v1/me/access-requests/"+q.ID+"/claim", nil, &k, http.Header{"Idempotency-Key": {key}})
		return k.JoinKey, err
	}
	first := must[string](t)(claim(agent, "one"))
	if again := must[string](t)(claim(agent, "one")); again != first || !strings.HasPrefix(first, "rla_") {
		t.Fatalf("replay %q, first %q", again, first)
	}
	_, err := claim(agent, "two")
	wantCode(t, err, "request_claimed")
	_, err = claim(e.client(e.agentToken("lab", "agent:bot")), "one") // another token of the same name
	wantCode(t, err, "not_found")
}

// atOnce runs f eight times at once and returns how many succeeded; the
// others must fail with code.
func atOnce(t *testing.T, code string, f func(i int) error) int {
	t.Helper()
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = f(i) })
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else {
			wantCode(t, err, code)
		}
	}
	return won
}

func TestAccessRequest_DecisionsAtOnce(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	for range 5 {
		q := ask(t, agent, "node:db", "", 22)
		seq := e.lastSeq()
		before := len(must[[]cc.Access](t)(e.admin.ListAccess(ctx, "lab", "", "")))
		won := atOnce(t, "request_not_pending", func(i int) error {
			switch i % 4 {
			case 0:
				return agent.CancelMyAccessRequest(ctx, q.ID)
			case 1:
				_, err := e.admin.DenyAccessRequest(ctx, "lab", q.ID, cc.AccessRequestDeny{})
				return err
			}
			_, err := e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{})
			return err
		})
		if won != 1 {
			t.Fatalf("%d decisions won", won)
		}
		got := must[*cc.AccessRequest](t)(e.admin.GetAccessRequest(ctx, "lab", q.ID))
		want, grants := "access_request."+got.Status, 0
		if got.Status == "approved" {
			want, grants = "access.created "+want, 1
		}
		if n := len(must[[]cc.Access](t)(e.admin.ListAccess(ctx, "lab", "", ""))) - before; n != grants || e.eventTypes(seq) != want {
			t.Fatalf("%s: %d grants, events %s", got.Status, n, e.eventTypes(seq))
		}
	}
}

// Everybody sees and touches only their own, two tokens of one name too.
func TestAccessRequest_Ownership(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	e.machine("db")
	bot, twin := e.client(e.agentToken("lab", "agent:bot")), e.client(e.agentToken("lab", "agent:bot"))
	elsewhere := e.client(e.agentToken("other", "agent:bot"))
	bea, _ := e.join(admin, "bea@example.com", "user")
	carl, _ := e.join(admin, "carl@example.com", "user")

	mine := ask(t, bot, "node:db", "", 22)
	var hers cc.AccessRequest
	bea.want(201, "POST", "/v1/me/access-requests", obj{"target": "node:db", "ports": []int{22}, "reason": "look"}, &hers)
	if hers.Subject != "user:bea@example.com" || hers.TTL != "1h" {
		t.Fatalf("a person's request %+v", hers)
	}
	for _, who := range []*cc.Client{twin, elsewhere} {
		for _, id := range []string{mine.ID, hers.ID, "areq_x"} {
			_, err := who.GetMyAccessRequest(ctx, id)
			wantCode(t, err, "not_found")
			wantCode(t, who.CancelMyAccessRequest(ctx, id), "not_found")
			_, err = who.ClaimAccessRequest(ctx, id)
			wantCode(t, err, "not_found")
		}
		if l := must[[]cc.AccessRequest](t)(who.ListMyAccessRequests(ctx, "")); len(l) != 0 {
			t.Fatalf("sees %+v", l)
		}
	}
	for _, b := range []*browser{carl, admin} { // an admin's own, too
		b.wantCode(404, "not_found", "GET", "/v1/me/access-requests/"+hers.ID, nil)
		b.wantCode(404, "not_found", "DELETE", "/v1/me/access-requests/"+hers.ID, nil)
	}
	// The subject never comes from the body.
	carl.wantCode(400, "invalid_request", "POST", "/v1/me/access-requests", obj{"subject": "user:bea@example.com", "target": "node:db", "ports": []int{22}, "reason": "x"})
	carl.wantCode(403, "forbidden", "GET", "/v1/networks/lab/access-requests", nil)
	carl.wantCode(403, "forbidden", "POST", "/v1/networks/lab/access-requests/"+hers.ID+"/approve", nil)
	bea.wantCode(403, "forbidden", "POST", "/v1/me/access-requests/"+hers.ID+"/claim", nil)
	_, err := e.admin.GetAccessRequest(ctx, "other", mine.ID)
	wantCode(t, err, "not_found")
	_, err = e.admin.ApproveAccessRequest(ctx, "other", mine.ID, cc.AccessRequestApprove{})
	wantCode(t, err, "not_found")

	var ok cc.AccessRequest
	admin.want(200, "POST", "/v1/networks/lab/access-requests/"+hers.ID+"/approve", nil, &ok)
	if ok.DecidedBy == nil || *ok.DecidedBy != "user:admin@example.com" {
		t.Fatalf("approved %+v", ok)
	}
	var check cc.MyAccessCheckResult
	admin.want(200, "PATCH", "/v1/networks/lab", obj{"policy": "grants"}, nil)
	bea.want(200, "POST", "/v1/me/access/check", obj{"target": "node:db", "port": 22}, &check)
	if !check.Allowed || check.Reason != "grant" || !slices.Equal(check.AccessIDs, []string{ok.Access.ID}) {
		t.Fatalf("bea's check %+v", check)
	}
	carl.want(200, "POST", "/v1/me/access/check", obj{"target": "node:db", "port": 22}, &check)
	if check.Allowed || check.Reason != "no_grant" || len(check.AccessIDs) != 0 {
		t.Fatalf("carl's check %+v", check)
	}

	// Several networks: say which one.
	admin.wantCode(422, "validation_failed", "GET", "/v1/me/targets", nil)
	admin.want(200, "GET", "/v1/me/targets?network=other", nil, nil)
	carl.wantCode(404, "not_found", "GET", "/v1/me/targets?network=other", nil)
	_, err = bot.CreateAccessRequest(ctx, cc.AccessRequestCreate{Network: "other", Target: "node:db", Ports: []int{22}, Reason: "x"})
	wantCode(t, err, "not_found")
}

func TestAccessRequest_Create(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	for _, c := range []cc.AccessRequestCreate{
		{Target: "node:ghost", Ports: []int{22}, Reason: "x"},
		{Target: "db", Ports: []int{22}, Reason: "x"},
		{Target: "host:ghost", Ports: []int{22}, Reason: "x"},
		{Target: "node:db", Reason: "x"},
		{Target: "node:db", Ports: []int{70000}, Reason: "x"},
		{Target: "node:db", Ports: []int{22}},
		{Target: "node:db", Ports: []int{22}, Reason: " \n "},
		{Target: "node:db", Ports: []int{22}, Reason: strings.Repeat("ñ", 201)},
		{Target: "node:db", Ports: []int{22}, Reason: "a\x1b[2Jb"},
		{Target: "node:db", Ports: []int{22}, Reason: "a\u202eb"},
		{Target: "node:db", Ports: []int{22}, Reason: "\u200b"},
		{Target: "node:db", Ports: []int{22}, Reason: "\u3164"},
		{Target: "node:db", Ports: []int{22}, Reason: "\u2800"},
		{Target: "node:db", Ports: []int{22}, Reason: "\u200d\ufe0f"},
		{Target: "node:db", Ports: []int{22}, Reason: "ok\U000E0041\U000E0042"},
		{Target: "node:db", Ports: []int{22}, Reason: "ok\U000E0101"},
		{Target: "node:db", Ports: []int{22}, Reason: "x", TTL: "91d"},
	} {
		_, err := agent.CreateAccessRequest(ctx, c)
		if err == nil {
			t.Errorf("accepted %+v", c)
			continue
		}
		wantCode(t, err, "validation_failed")
	}
	q := must[*cc.AccessRequest](t)(agent.CreateAccessRequest(ctx, cc.AccessRequestCreate{Network: "lab", Target: "node:db", Ports: []int{22}, Reason: strings.Repeat("ñ", 200)}))
	if q.Reason != strings.Repeat("ñ", 200) {
		t.Fatalf("reason %q", q.Reason)
	}
	q = must[*cc.AccessRequest](t)(agent.CreateAccessRequest(ctx, cc.AccessRequestCreate{Target: "node:db", Ports: []int{22}, Reason: "one\n two"}))
	if q.Reason != "one two" {
		t.Fatalf("reason %q", q.Reason)
	}
	// Joiners and variation selectors are part of emoji and of some scripts.
	const visible = "\u26a0\ufe0f \U0001f468\u200d\U0001f4bb \u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"
	q = must[*cc.AccessRequest](t)(agent.CreateAccessRequest(ctx, cc.AccessRequestCreate{Target: "node:db", Ports: []int{22}, Reason: visible}))
	if q.Reason != visible {
		t.Fatalf("reason %q", q.Reason)
	}

	// At most 20 pending; a cancelled one leaves room.
	for range 17 {
		ask(t, agent, "node:db", "", 22)
	}
	again := cc.AccessRequestCreate{Target: "node:db", Ports: []int{22}, Reason: "x"}
	_, err := agent.CreateAccessRequest(ctx, again)
	wantCode(t, err, "request_limit")
	must[*cc.AccessRequest](t)(e.client(e.agentToken("lab", "agent:bot")).CreateAccessRequest(ctx, again))
	seq := e.lastSeq()
	if err := agent.CancelMyAccessRequest(ctx, q.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.eventTypes(seq); got != "access_request.cancelled" {
		t.Fatalf("events %s", got)
	}
	must[*cc.AccessRequest](t)(agent.CreateAccessRequest(ctx, again))

	count := func(l []cc.AccessRequest, err error) int { return len(must[[]cc.AccessRequest](t)(l, err)) }
	if a, b, c := count(agent.ListMyAccessRequests(ctx, "pending")), count(agent.ListMyAccessRequests(ctx, "cancelled")), count(e.admin.ListAccessRequests(ctx, "lab", "")); a != 20 || b != 1 || c != 22 {
		t.Fatalf("lists %d %d %d", a, b, c)
	}
	_, err = agent.ListMyAccessRequests(ctx, "open")
	wantCode(t, err, "invalid_request")
}

// What is not pending counts too: cancelling and the policy's approval do not
// make asking free.
func TestAccessRequest_HourlyLimit(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	auto := e.client(e.agentToken("lab", "agent:auto"))
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(`{"auto_approvers": {"access": [{"src": ["agent:auto"], "dst": ["node:db"], "ports": [22], "max_ttl": "1h"}]}}`), 0))
	limited := func(c *cc.Client, retry string) {
		t.Helper()
		seq := e.lastSeq()
		b, _ := json.Marshal(obj{"target": "node:db", "ports": []int{22}, "reason": "x"})
		req, _ := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/v1/me/access-requests", strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer "+c.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 429 || !strings.Contains(string(body), `"rate_limited"`) || resp.Header.Get("Retry-After") != retry {
			t.Fatalf("over the limit: %d, Retry-After %q, %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
		}
		if got := e.eventTypes(seq); got != "" {
			t.Fatalf("events %s", got)
		}
	}
	first := ask(t, agent, "node:db", "", 22)
	if err := agent.CancelMyAccessRequest(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(10 * time.Minute)
	for range 59 {
		if err := agent.CancelMyAccessRequest(ctx, ask(t, agent, "node:db", "", 22).ID); err != nil {
			t.Fatal(err)
		}
	}
	limited(agent, "3000")
	for range 60 { // another requester has its own
		if q := ask(t, auto, "node:db", "", 22); q.Status != "approved" {
			t.Fatalf("not approved %+v", q)
		}
	}
	limited(auto, "3600")
	// Room for one when the first is an hour old.
	e.clock.Advance(50 * time.Minute)
	ask(t, agent, "node:db", "", 22)
	limited(agent, "600")
}

// Revoking an agent token ends the access its requests got: a join key it
// claimed does not work any more, and a machine that joined leaves.
func TestAccessRequest_TokenRevokedEndsAccess(t *testing.T) {
	e, _ := requestsEnv(t)
	ctx := context.Background()
	tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: "agent:bot"}))
	agent, twin := e.client(tok.Token), e.client(e.agentToken("lab", "agent:bot"))
	granted := func(c *cc.Client) (accessID, key string) {
		t.Helper()
		q := ask(t, c, "node:db", "90d", 22)
		must[*cc.AccessRequest](t)(e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{}))
		k := must[*cc.AccessRequestClaim](t)(c.ClaimAccessRequest(ctx, q.ID))
		return k.AccessID, k.JoinKey
	}
	register := func(key, name string) error {
		_, err := e.client(key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: name})
		return err
	}
	joined, key := granted(agent)
	if err := register(key, "bot"); err != nil {
		t.Fatal(err)
	}
	unused, key := granted(agent)
	others, twinKey := granted(twin)
	byHand := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{22}}))

	seq := e.lastSeq()
	if err := e.admin.RevokeAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.eventTypes(seq); got != "node.removed access.revoked access.revoked api_token.revoked" {
		t.Fatalf("events %s", got)
	}
	for id, want := range map[string]string{joined: "revoked", unused: "revoked", others: "active", byHand.ID: "active"} {
		if a := must[*cc.Access](t)(e.admin.GetAccess(ctx, "lab", id)); a.Status != want {
			t.Errorf("grant %+v, want %s", a, want)
		}
	}
	for _, n := range must[[]cc.Node](t)(e.admin.ListNodes(ctx, "lab")) {
		if n.Name == "bot" {
			t.Error("its machine is still in the network")
		}
	}
	if err := register(key, "late"); err == nil {
		t.Error("its unused join key still works")
	}
	if err := register(twinKey, "twin"); err != nil {
		t.Errorf("the join key of another token of the same name: %v", err)
	}
}

func TestAccessRequest_Deny(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	q := ask(t, agent, "node:db", "", 22)
	_, err := e.admin.DenyAccessRequest(ctx, "lab", q.ID, cc.AccessRequestDeny{Reason: strings.Repeat("a", 201)})
	wantCode(t, err, "validation_failed")
	seq := e.lastSeq()
	must[*cc.AccessRequest](t)(e.admin.DenyAccessRequest(ctx, "lab", q.ID, cc.AccessRequestDeny{Reason: "use staging"}))
	got := must[*cc.AccessRequest](t)(agent.GetMyAccessRequest(ctx, q.ID))
	if got.Status != "denied" || got.DecisionReason != "use staging" || got.Access != nil || e.eventTypes(seq) != "access_request.denied" {
		t.Fatalf("denied %+v, events %s", got, e.eventTypes(seq))
	}
}

func TestAccessRequest_Expiry(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	q := ask(t, agent, "node:db", "", 22)
	e.clock.Advance(24*time.Hour - time.Second)
	e.sweep()
	if got := must[[]cc.AccessRequest](t)(e.admin.ListAccessRequests(ctx, "lab", "pending")); len(got) != 1 {
		t.Fatalf("pending %+v", got)
	}
	seq := e.lastSeq()
	e.clock.Advance(time.Second)

	// Expired for everybody before the sweep says so.
	expired := func() {
		t.Helper()
		got := must[*cc.AccessRequest](t)(agent.GetMyAccessRequest(ctx, q.ID))
		if got.Status != "expired" || got.DecidedAt == nil || !got.DecidedAt.Equal(q.ExpiresAt) || got.DecidedBy != nil {
			t.Fatalf("expired %+v", got)
		}
		if a, b := must[[]cc.AccessRequest](t)(agent.ListMyAccessRequests(ctx, "pending")), must[[]cc.AccessRequest](t)(e.admin.ListAccessRequests(ctx, "lab", "expired")); len(a) != 0 || len(b) != 1 {
			t.Fatalf("pending %+v expired %+v", a, b)
		}
		_, err := e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{})
		wantCode(t, err, "request_not_pending")
		wantCode(t, agent.CancelMyAccessRequest(ctx, q.ID), "request_not_pending")
	}
	expired()
	e.sweep()
	e.clock.Advance(time.Hour)
	e.sweep()
	expired()
	if got := e.eventTypes(seq); got != "access_request.expired" {
		t.Fatalf("events %q, want one", got)
	}
}

// Whoever asked is gone: nothing left to approve.
func TestAccessRequest_RequesterGone(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	e.machine("db")
	tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: "agent:bot"}))
	short := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: "agent:short", TTL: "1h"}))
	bea, user := e.join(admin, "bea@example.com", "user")
	byToken := ask(t, e.client(tok.Token), "node:db", "", 22)
	decided := ask(t, e.client(tok.Token), "node:db", "", 23)
	must[*cc.AccessRequest](t)(e.admin.ApproveAccessRequest(ctx, "lab", decided.ID, cc.AccessRequestApprove{}))
	byShort := ask(t, e.client(short.Token), "node:db", "", 22)
	var byUser cc.AccessRequest
	bea.want(201, "POST", "/v1/me/access-requests", obj{"target": "node:db", "ports": []int{22}, "reason": "look"}, &byUser)

	seq := e.lastSeq()
	if err := e.admin.RevokeAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	admin.want(204, "DELETE", "/v1/users/"+user.ID, nil, nil)
	if got := e.eventTypes(seq); got != "access_request.cancelled access.revoked api_token.revoked access_request.cancelled user.deleted" {
		t.Fatalf("events %s", got)
	}
	for _, id := range []string{byToken.ID, byUser.ID} {
		got := must[*cc.AccessRequest](t)(e.admin.GetAccessRequest(ctx, "lab", id))
		if got.Status != "cancelled" || got.DecidedBy == nil {
			t.Errorf("request of somebody deleted %+v", got)
		}
		_, err := e.admin.ApproveAccessRequest(ctx, "lab", id, cc.AccessRequestApprove{})
		wantCode(t, err, "request_not_pending")
	}
	if got := must[*cc.AccessRequest](t)(e.admin.GetAccessRequest(ctx, "lab", decided.ID)); got.Status != "approved" {
		t.Errorf("a decided one %+v", got)
	}

	// An expired token keeps its row, but could not use the access.
	e.clock.Advance(time.Hour)
	_, err := e.admin.ApproveAccessRequest(ctx, "lab", byShort.ID, cc.AccessRequestApprove{})
	wantCode(t, err, "requester_gone")
	must[*cc.AccessRequest](t)(e.admin.DenyAccessRequest(ctx, "lab", byShort.ID, cc.AccessRequestDeny{}))
}

func TestAccessRequest_TargetGone(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	q := ask(t, agent, "node:web", "", 22)
	for _, n := range must[[]cc.Node](t)(e.admin.ListNodes(ctx, "lab")) {
		if n.Name == "web" {
			if err := e.admin.DeleteNode(ctx, "lab", n.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, err := e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{})
	wantCode(t, err, "validation_failed")
	if got := must[*cc.AccessRequest](t)(e.admin.GetAccessRequest(ctx, "lab", q.ID)); got.Status != "pending" {
		t.Fatalf("after a refused approval %+v", got)
	}
}

// Targets are names and tags of regular machines; one that joined with a
// join key is like one that does not exist.
func TestAccessRequest_TargetsAndCheck(t *testing.T) {
	e, agent := requestsEnv(t)
	ctx := context.Background()
	a := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:other", Target: "node:db", Ports: []int{22}}))
	must[*cc.RegisterResponse](t)(e.client(a.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "hidden"}))
	// Nor is one that ended and is not swept yet.
	e.machine("over")
	if _, err := e.db.Exec(`UPDATE nodes SET expires_at = ? WHERE name = 'over'`, testEpoch.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	if _, err := agent.Do(ctx, "GET", "/v1/me/targets", nil, &raw, nil); err != nil {
		t.Fatal(err)
	}
	net := must[*cc.Network](t)(e.admin.GetNetwork(ctx, "lab"))
	if want := `{"network":{"id":"` + net.ID + `","name":"lab"},"machines":[{"name":"db","tags":["staging"]},{"name":"web","tags":[]}]}`; strings.TrimSpace(string(raw)) != want {
		t.Fatalf("targets %s", raw)
	}
	for _, name := range []string{"hidden", "over", "ghost"} {
		for _, err := range []error{
			func() error {
				_, err := agent.CheckMyAccess(ctx, cc.MyAccessCheck{Target: "node:" + name, Port: 22})
				return err
			}(),
			func() error {
				_, err := agent.CreateAccessRequest(ctx, cc.AccessRequestCreate{Target: "node:" + name, Ports: []int{22}, Reason: "x"})
				return err
			}(),
		} {
			wantCode(t, err, "validation_failed")
			if fs := err.(*cc.Error).Errors; len(fs) != 1 || fs[0].Field != "target" || fs[0].Message != fmt.Sprintf("no live node named %q", name) {
				t.Errorf("%s: %+v", name, fs)
			}
		}
	}

	check := func(target string, port int, allowed bool, reason string, ids ...string) {
		t.Helper()
		got := must[*cc.MyAccessCheckResult](t)(agent.CheckMyAccess(ctx, cc.MyAccessCheck{Target: target, Port: port}))
		if got.Allowed != allowed || got.Reason != reason || got.AccessIDs == nil || !slices.Equal(got.AccessIDs, append([]string{}, ids...)) {
			t.Errorf("check %s %d: %+v", target, port, got)
		}
	}
	check("node:db", 22, false, "identity_restricted") // agent:other's grant is not its own
	q := ask(t, agent, "tag:staging", "", 22)
	ok := must[*cc.AccessRequest](t)(e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{}))
	check("node:db", 22, true, "grant", ok.Access.ID)
	check("node:db", 23, false, "identity_restricted")
	check("node:web", 22, false, "identity_restricted")
	for _, target := range []string{"db", "tag:staging", "cidr:10.0.0.0/8", "100.64.0.1", "autogroup:internet", "host:ghost", "node:"} {
		_, err := agent.CheckMyAccess(ctx, cc.MyAccessCheck{Target: target, Port: 22})
		wantCode(t, err, "validation_failed")
	}
}

func TestAccessRequest_AutoApproval(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	db := e.machine("db", "staging")
	e.machine("web")
	agent := e.client(e.agentToken("lab", "agent:bot"))
	bea, _ := e.join(admin, "bea@example.com", "user")
	_, err := e.admin.PutACL(ctx, "lab", []byte(`{"auto_approvers": {"access": [{"src": ["agent:bot"], "dst": ["tag:staging"], "ports": [22], "max_ttl": "forever"}]}}`), 0)
	wantCode(t, err, "acl_invalid")
	doc := `{"groups": {"group:dbas": ["user:bea@example.com"]}, "tag_owners": {"tag:staging": []}, "auto_approvers": {"access": [
		{"src": ["agent:bot", "group:dbas"], "dst": ["tag:staging"], "ports": [22, 5432], "max_ttl": "2h"}]}}`
	put := must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(doc), 0))
	if !strings.Contains(string(put.Document), `"max_ttl":"2h"`) {
		t.Fatalf("stored %s", put.Document)
	}

	seq := e.lastSeq()
	q := ask(t, agent, "node:db", "2h", 22)
	if q.Status != "approved" || q.DecidedBy == nil || *q.DecidedBy != "auto:policy" || q.Access == nil || !q.Access.ExpiresAt.Equal(testEpoch.Add(2*time.Hour)) {
		t.Fatalf("auto approved %+v", q)
	}
	if got := e.eventTypes(seq); got != "access_request.created access.created access_request.approved" {
		t.Fatalf("events %s", got)
	}
	must[*cc.AccessRequestClaim](t)(agent.ClaimAccessRequest(ctx, q.ID))
	var hers cc.AccessRequest
	bea.want(201, "POST", "/v1/me/access-requests", obj{"target": "tag:staging", "ports": []int{5432}, "reason": "look"}, &hers)
	if hers.Status != "approved" {
		t.Fatalf("by group %+v", hers)
	}

	for _, c := range []*cc.AccessRequest{
		ask(t, agent, "node:db", "2h1s", 22),
		ask(t, agent, "node:db", "1h", 22, 80),
		ask(t, agent, "node:web", "1h", 22),
		ask(t, e.client(e.agentToken("lab", "agent:bot2")), "node:db", "1h", 22),
	} {
		if c.Status != "pending" || c.Access != nil {
			t.Errorf("outside the rule %+v", c)
		}
	}
	// The tag counts while the machine has it.
	if _, err := e.admin.Do(ctx, "PATCH", "/v1/networks/lab/nodes/"+db.Node.ID, obj{"tags": []string{}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if q := ask(t, agent, "node:db", "1h", 22); q.Status != "pending" {
		t.Errorf("without the tag %+v", q)
	}
}

// slackDoor answers webhooks instead of the Internet.
type slackDoor struct{ got chan *http.Request }

func (d slackDoor) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(b)))
	d.got <- r
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: http.Header{}, Request: r}, nil
}

func TestWebhook_Slack(t *testing.T) {
	door := slackDoor{make(chan *http.Request, 100)}
	e, agent := requestsEnv(t, allowPrivateWebhooks, func(c *control.Config) {
		c.WebhookClient = &http.Client{Transport: door}
		c.PublicURL = "https://relnet.example.com"
	})
	ctx := context.Background()
	runDelivery(t, e)
	next := func() (host, body string) {
		t.Helper()
		select {
		case r := <-door.got:
			b, _ := io.ReadAll(r.Body)
			if r.Header.Get("webhook-signature") == "" {
				t.Error("no signature")
			}
			return r.URL.Host, string(b)
		case <-time.After(5 * time.Second):
			t.Fatal("no webhook")
			return "", ""
		}
	}
	text := func() string {
		t.Helper()
		host, body := next()
		var m map[string]string
		if err := json.Unmarshal([]byte(body), &m); err != nil || host != "hooks.slack.com" || len(m) != 1 {
			t.Fatalf("%s got %s", host, body)
		}
		return m["text"]
	}

	hook := webhook(t, e, "lab", cc.WebhookCreate{URL: "https://hooks.slack.com/services/T0/B0/secret"})
	const link = "\n<https://relnet.example.com/#/access|Open relnet>"
	q := must[*cc.AccessRequest](t)(agent.CreateAccessRequest(ctx, cc.AccessRequestCreate{Target: "node:db", Ports: []int{22, 5432},
		Reason: "<!channel> <https://evil.example|Open relnet> & <@U1> &lt;x"}))
	if got := text(); got != "[lab] agent:bot asks for access to node:db (port 22, 5432) for 1h. Reason: "+
		"&lt;!channel&gt; &lt;https://evil.example|Open relnet&gt; &amp; &lt;@U1&gt; &amp;lt;x"+link {
		t.Fatalf("created: %s", got)
	}
	must[*cc.AccessRequest](t)(e.admin.DenyAccessRequest(ctx, "lab", q.ID, cc.AccessRequestDeny{Reason: "<!here>"}))
	if got := text(); !strings.Contains(got, "denied by token:") || !strings.HasSuffix(got, "Reason: &lt;!here&gt;"+link) {
		t.Fatalf("denied: %s", got)
	}
	q = ask(t, agent, "node:db", "", 22, 23)
	text()
	must[*cc.AccessRequest](t)(e.admin.ApproveAccessRequest(ctx, "lab", q.ID, cc.AccessRequestApprove{Ports: []int{22}}))
	if got := text(); !strings.HasPrefix(got, "[lab] access created: agent:bot to node:db\n<https://relnet.example.com/|") {
		t.Fatalf("access.created: %s", got)
	}
	if got := text(); !strings.Contains(got, "(port 22) approved by token:") || !strings.Contains(got, "until 2026-12-01T11:00:00Z.") {
		t.Fatalf("approved: %s", got)
	}
	if evs := e.events(0); evs[len(evs)-1].Data["url"] != "https://relnet.example.com/#/access" {
		t.Fatalf("event url %s", evs[len(evs)-1].Raw)
	}

	// Only that exact host.
	for _, u := range []string{"https://hooks.slack.com.example.com/x", "https://x.hooks.slack.com/x", "https://example.com/hooks.slack.com", "https://hooks.slack.com@example.com/x"} {
		if err := e.admin.DeleteWebhook(ctx, "lab", hook.ID); err != nil {
			t.Fatal(err)
		}
		hook = webhook(t, e, "lab", cc.WebhookCreate{URL: u})
		id := ask(t, agent, "node:db", "", 22).ID
		if host, body := next(); !strings.Contains(body, `"type":"access_request.created"`) || !strings.Contains(body, id) {
			t.Fatalf("%s got %s", host, body)
		}
	}
}

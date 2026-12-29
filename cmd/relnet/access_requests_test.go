package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

const (
	fakeAgentToken = "rlg_faketoken"
	fakeJoinKey    = "rla_THEJOINKEY"
)

// fakeRequests answers the access request routes as api/openapi.yaml says.
// What targets node:auto is approved at once.
type fakeRequests struct {
	*httptest.Server
	mu        sync.Mutex
	reqs      map[string]*cc.AccessRequest
	order     []string
	claims    map[string]string // request → Idempotency-Key of its claim
	loseClaim bool              // the next claim mints the key and its answer is lost
	last      map[string]any    // the last body
}

func newFakeRequests(t *testing.T) *fakeRequests {
	t.Helper()
	f := &fakeRequests{reqs: map[string]*cc.AccessRequest{}, claims: map[string]string{}}
	problem := func(w http.ResponseWriter, status int, code string) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"status":%d,"code":%q,"detail":"the detail"}`, status, code)
	}
	ok := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	list := func(w http.ResponseWriter, r *http.Request) {
		out := cc.List[cc.AccessRequest]{Data: []cc.AccessRequest{}}
		for _, id := range f.order {
			if s := r.URL.Query().Get("status"); s == "" || s == f.reqs[id].Status {
				out.Data = append(out.Data, *f.reqs[id])
			}
		}
		ok(w, 200, out)
	}
	mux := http.NewServeMux()
	handle := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if r.Header.Get("Authorization") != "Bearer "+fakeAgentToken {
				problem(w, 401, "unauthorized")
				return
			}
			if id := r.PathValue("id"); id != "" && f.reqs[id] == nil {
				problem(w, 404, "not_found")
				return
			}
			f.last = map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&f.last)
			h(w, r)
		})
	}
	handle("GET /v1/me/targets", func(w http.ResponseWriter, r *http.Request) {
		ok(w, 200, cc.MyTargets{Network: cc.NetworkRef{ID: "net_1", Name: "lab"}, Machines: []cc.TargetMachine{{Name: "db", Tags: []string{"tag:db"}}, {Name: "web"}}})
	})
	handle("POST /v1/me/access/check", func(w http.ResponseWriter, r *http.Request) {
		ok(w, 200, cc.MyAccessCheckResult{Reason: "no_grant", AccessIDs: []string{}})
	})
	handle("POST /v1/me/access-requests", func(w http.ResponseWriter, r *http.Request) {
		if f.last["reason"] == "" {
			problem(w, 422, "validation_failed")
			return
		}
		b, _ := json.Marshal(f.last)
		var in cc.AccessRequestCreate
		_ = json.Unmarshal(b, &in)
		if in.TTL == "" {
			in.TTL = "1h"
		}
		now := time.Now().UTC().Truncate(time.Second)
		a := &cc.AccessRequest{ID: fmt.Sprintf("areq_%d", len(f.order)+1), NetworkID: "net_1", Subject: "agent:bot", Target: in.Target,
			Ports: in.Ports, TTL: in.TTL, Reason: in.Reason, Status: cc.RequestPending, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
		f.reqs[a.ID], f.order = a, append(f.order, a.ID)
		if in.Target == "node:auto" {
			f.settle(a.ID, cc.RequestApproved, "auto:policy", nil)
		}
		ok(w, 201, a)
	})
	handle("GET /v1/me/access-requests", list)
	handle("GET /v1/networks/lab/access-requests", list)
	handle("GET /v1/me/access-requests/{id}", func(w http.ResponseWriter, r *http.Request) { ok(w, 200, f.reqs[r.PathValue("id")]) })
	pending := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if f.reqs[r.PathValue("id")].Status != cc.RequestPending {
				problem(w, 409, "request_not_pending")
				return
			}
			h(w, r)
		}
	}
	handle("DELETE /v1/me/access-requests/{id}", pending(func(w http.ResponseWriter, r *http.Request) {
		f.settle(r.PathValue("id"), cc.RequestCancelled, "token:tok_1", nil)
		w.WriteHeader(204)
	}))
	handle("POST /v1/networks/lab/access-requests/{id}/approve", pending(func(w http.ResponseWriter, r *http.Request) {
		var ports []int
		if p, narrowed := f.last["ports"].([]any); narrowed {
			for _, n := range p {
				ports = append(ports, int(n.(float64)))
			}
		}
		f.settle(r.PathValue("id"), cc.RequestApproved, "user:a@example.com", ports)
		ok(w, 200, f.reqs[r.PathValue("id")])
	}))
	handle("POST /v1/networks/lab/access-requests/{id}/deny", pending(func(w http.ResponseWriter, r *http.Request) {
		f.settle(r.PathValue("id"), cc.RequestDenied, "user:a@example.com", nil)
		f.reqs[r.PathValue("id")].DecisionReason, _ = f.last["reason"].(string)
		ok(w, 200, f.reqs[r.PathValue("id")])
	}))
	handle("POST /v1/me/access-requests/{id}/claim", func(w http.ResponseWriter, r *http.Request) {
		a, idem := f.reqs[r.PathValue("id")], r.Header.Get("Idempotency-Key")
		switch {
		case a.Status != cc.RequestApproved:
			problem(w, 409, "request_not_approved")
			return
		case a.Access.Status != "active":
			problem(w, 409, "access_not_active")
			return
		case f.claims[a.ID] != "" && f.claims[a.ID] != idem:
			problem(w, 409, "request_claimed")
			return
		}
		f.claims[a.ID] = idem
		if f.loseClaim { // a proxy in between; even a body with the key must not be shown
			f.loseClaim = false
			http.Error(w, "bad gateway "+fakeJoinKey, 502)
			return
		}
		now := time.Now().UTC()
		a.ClaimedAt = &now
		ok(w, 201, cc.AccessRequestClaim{AccessID: a.Access.ID, JoinKey: fakeJoinKey, ExpiresAt: a.Access.ExpiresAt})
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

// settle decides a request (f.mu is held); ports nil: the ones asked for.
func (f *fakeRequests) settle(id, status, by string, ports []int) {
	a, now := f.reqs[id], time.Now().UTC().Truncate(time.Second)
	a.Status, a.DecidedAt, a.DecidedBy = status, &now, &by
	if status == cc.RequestApproved {
		if ports == nil {
			ports = a.Ports
		}
		a.Access = &cc.AccessRequestAccess{ID: "acc_1", Ports: ports, Status: "active", ExpiresAt: now.Add(time.Hour)}
	}
}

func (f *fakeRequests) with(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func TestCLI_AccessRequests(t *testing.T) {
	f := newFakeRequests(t)
	c := &cc.Client{BaseURL: f.URL, Token: fakeAgentToken}
	run := func(o accessReqOpts) (string, string, error) {
		t.Helper()
		if o.sub != "request" && !o.mine {
			o.network = "lab"
		}
		var out, errb bytes.Buffer
		err := accessReqCmd(context.Background(), c, o, &out, &errb)
		return out.String(), errb.String(), err
	}

	// request: the ID alone on stdout.
	out, info, err := run(accessReqOpts{sub: "request", target: "node:db", ports: "22,5432", ttl: "2h", reason: "look\x1b[2J at it"})
	if err != nil || out != "areq_1\n" || !strings.Contains(info, "pending areq_1: agent:bot -> node:db ports 22,5432, for 2h") {
		t.Fatalf("request: %v %q %q", err, out, info)
	}
	if _, sent := f.last["network"]; sent {
		t.Error("request sent a network nobody gave")
	}
	out, _, err = run(accessReqOpts{sub: "request", target: "node:auto", ports: "80", reason: "x", json: true})
	var r cc.AccessRequest
	if err != nil || json.Unmarshal([]byte(out), &r) != nil || r.Status != cc.RequestApproved {
		t.Fatalf("request -json: %v\n%s", err, out)
	}

	// requests: the reason cannot reach the terminal as it is.
	for _, mine := range []bool{false, true} {
		out, _, err = run(accessReqOpts{sub: "requests", mine: mine})
		if err != nil || strings.Contains(out, "\x1b") || !strings.Contains(out, `"look\x1b[2J at it"`) || !strings.Contains(out, "auto:policy") {
			t.Fatalf("requests (mine %v): %v\n%s", mine, err, out)
		}
	}
	if out, _, err = run(accessReqOpts{sub: "requests", status: "pending"}); err != nil || !strings.Contains(out, "areq_1") || strings.Contains(out, "areq_2") {
		t.Fatalf("requests -status: %v\n%s", err, out)
	}

	// approve: what was given, not what was asked for.
	_, info, err = run(accessReqOpts{sub: "approve", pos: []string{"areq_1"}, ports: "5432", ttl: "30m"})
	if err != nil || !strings.Contains(info, "approved areq_1") || !strings.Contains(info, "ports 5432, until ") || f.last["ttl"] != "30m" {
		t.Fatalf("approve: %v %q %v", err, info, f.last)
	}
	if _, _, err = run(accessReqOpts{sub: "deny", pos: []string{"areq_1"}}); err == nil || !strings.Contains(err.Error(), "request_not_pending") {
		t.Fatalf("deny a decided one: %v", err)
	}
	_, _, _ = run(accessReqOpts{sub: "request", target: "node:db", ports: "22", reason: "x"})
	_, info, err = run(accessReqOpts{sub: "deny", pos: []string{"areq_3"}, reason: "not today"})
	if err != nil || !strings.Contains(info, "denied areq_3") || f.reqs["areq_3"].DecisionReason != "not today" {
		t.Fatalf("deny: %v %q", err, info)
	}

	for _, o := range []accessReqOpts{
		{sub: "request", ports: "22", reason: "x"},
		{sub: "request", target: "node:db", reason: "x"},
		{sub: "request", target: "node:db", ports: "22"},
		{sub: "request", target: "node:db", ports: "0", reason: "x"},
		{sub: "requests", pos: []string{"x"}},
		{sub: "approve"},
		{sub: "approve", pos: []string{"areq_1"}, portsSet: true}, // -ports "" does not give them all
		{sub: "deny"},
	} {
		n := len(f.order)
		if _, _, err := run(o); err == nil || strings.Contains(err.Error(), "(4") || len(f.order) != n {
			t.Errorf("%+v: %v", o, err)
		}
	}
	for _, s := range []string{"request", "requests", "approve", "deny"} {
		if !slices.ContainsFunc(groups["access"], func(c subcmd) bool { return c.name == s }) || accessReqUsage[s] == "" {
			t.Errorf("access %s has no help", s)
		}
	}
}

// Against the real server: only an agent token asks here, and any other
// credential of the CLI is told what to do instead.
func TestCLI_AccessRequestCredential(t *testing.T) {
	admin := kControl(t)
	ctx := context.Background()
	mustK[*cc.Network](t)(admin.CreateNetwork(ctx, "lab"))
	client := func(req cc.APITokenCreate) *cc.Client {
		return &cc.Client{BaseURL: admin.BaseURL, Token: mustK[*cc.APIToken](t)(admin.CreateAPIToken(ctx, req)).Token}
	}
	cmds := []accessReqOpts{
		{sub: "request", target: "tag:db", ports: "22", reason: "x"},
		{sub: "requests", mine: true},
	}
	for _, o := range cmds {
		for _, c := range []*cc.Client{admin, client(cc.APITokenCreate{Network: "lab"})} {
			err := accessReqCmd(ctx, c, o, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "agent token") || !strings.Contains(err.Error(), "My access") {
				t.Errorf("%s without an agent token: %v", o.sub, err)
			}
		}
	}
	agent := client(cc.APITokenCreate{Network: "lab", Subject: "agent:bot"})
	for _, o := range cmds {
		if err := accessReqCmd(ctx, agent, o, io.Discard, io.Discard); err != nil {
			t.Errorf("%s with an agent token: %v", o.sub, err)
		}
	}
}

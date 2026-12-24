package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// M4c scenarios (§0 goal 4): single sign-on
// (stream S) with oidc/oidctest as the identity provider and a fake
// browser. Enrolment needs the ACL too (members, group:).

// abs resolves a URL the control server gave (it may be relative to its
// public URL).
func (m *m4env) abs(raw string) string {
	m.t.Helper()
	base, err := url.Parse(m.url)
	if err != nil {
		m.t.Fatal(err)
	}
	ref, err := url.Parse(raw)
	if err != nil {
		m.t.Fatalf("bad URL %q from the control server: %v", raw, err)
	}
	return base.ResolveReference(ref).String()
}

// dbasACL lets the people of group:dbas enroll machines (members) and
// reach tag:db on 5432.
func dbasACL() aclDoc {
	return aclDoc{
		Groups:  map[string][]string{"group:dbas": {"user:alice@example.com"}},
		Members: []string{"group:dbas"},
		Rules:   []aclRule{{ID: "dbas", Src: []string{"group:dbas"}, Dst: []string{"tag:db"}, Ports: []int{5432}}},
	}
}

// enroll starts `relnet up -login -network lab -name <name>` and has the
// person signed in at the provider approve it in the browser.
func (m *m4env) enroll(name string, b *browser, o m4Opts) *m4node {
	m.t.Helper()
	o.login, o.network = true, "lab"
	lap := m.up4(name, "", o)
	pr := lap.waitPrompt()
	pr.url = m.abs(pr.url)
	b.approve(pr)
	lap.waitRunning()
	return lap
}

// TestM4cEnrollByURL: a person enrolls a laptop with relnet up -login: the
// agent shows a URL and a code, the person signs in (OIDC), checks the code
// and confirms; the node belongs to user:alice@example.com and reaches
// tag:db:5432 through the group:dbas rule only. Someone outside members
// cannot enroll.
func TestM4cEnrollByURL(t *testing.T) {
	t.Parallel()
	m := newM4(t, m4SSO)
	m.network("lab", "grants")
	m.requireM4(append(m4cSSO, m4aACL...)...)
	pg := m.up4("postgres-prod", m.authKey("lab", "db"), m4Opts{})
	pg.listen(5432)
	pg.listen(22)
	m.putACL("lab", dbasACL())

	lap := m.enroll("laptop", newBrowser(t), m4Opts{})
	n := m.apiNode("lab", "laptop")
	if n.Owner == nil || *n.Owner != "user:alice@example.com" {
		t.Fatalf("laptop owner %v, want user:alice@example.com", n.Owner)
	}
	if st := lap.state(); st.Owner != "user:alice@example.com" {
		t.Errorf("laptop state owner %q, want user:alice@example.com", st.Owner)
	}
	lap.connect(pg.node, 5432)
	lap.blocked(pg.node, 22)

	// bob is not in members: no node for him.
	m.idp.SetUser("bob@example.com", "bob", true)
	bob := m.up4("bob-laptop", "", m4Opts{login: true, network: "lab"})
	pr := bob.waitPrompt()
	br := newBrowser(t)
	p := br.get(m.abs(pr.url))
	if p.status == http.StatusOK {
		if _, _, ok := p.form("/approve"); ok {
			p = br.submit(p, "/approve")
		}
	}
	if p.status != http.StatusForbidden {
		t.Errorf("bob (not a member): page status %d, want 403:\n%s", p.status, p.body)
	}
	if err := bob.waitExit(); err == nil {
		t.Error("bob's agent.Run returned nil, want the refusal (login_denied)")
	}
	nodes, err := m.admin.ListNodes(context.Background(), "lab")
	if err != nil || len(nodes) != 2 {
		t.Errorf("nodes after bob's attempt: %d %v, want 2", len(nodes), err)
	}
}

// TestM4cReauth: a person's machine whose key expired (human_key_expiry)
// signs in again by URL and comes back as the same node, IP, name, key
// and node key.
func TestM4cReauth(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t, m4SSO)
	m.network("lab", "grants")
	m.requireM4(append(append(m4cSSO, m4aACL...), "K3")...)
	if _, err := m.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{HumanKeyExpiry: cc.Some("1h")}); err != nil {
		t.Fatalf("network update -human-key-expiry 1h: %v", err)
	}
	pg := m.up4("postgres-prod", m.authKey("lab", "db"), m4Opts{})
	pg.listen(5432)
	m.putACL("lab", dbasACL())
	br := newBrowser(t)
	lap := m.enroll("laptop", br, m4Opts{})
	lap.connect(pg.node, 5432)
	before, st := m.apiNode("lab", "laptop"), lap.state()
	if before.KeyExpiresAt == nil {
		t.Fatal("a person's node has no key_expires_at with human_key_expiry set")
	}

	m.clk.Advance(61 * time.Minute)
	m.sweep()
	pr := lap.waitPrompt() // 403 key_expired → reauth
	pr.url = m.abs(pr.url)
	br.approve(pr)
	deadline := time.Now().Add(convergeTimeout)
	for m.apiNode("lab", "laptop").KeyStatus != "active" {
		if time.Now().After(deadline) {
			t.Fatalf("laptop still %q %s after reauth", m.apiNode("lab", "laptop").KeyStatus, convergeTimeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
	after, st2 := m.apiNode("lab", "laptop"), lap.state()
	if after.ID != before.ID || after.IP != before.IP || after.Name != before.Name || after.PublicKey != before.PublicKey {
		t.Fatalf("after reauth: %s %s %s, want %s %s %s with the same key", after.ID, after.IP, after.Name, before.ID, before.IP, before.Name)
	}
	if st2.NodeKey != st.NodeKey {
		t.Error("reauth changed the node key (it must keep it)")
	}
	lap.connect(pg.node, 5432)
}

// TestM4cAdminLogin: relnet login (RFC 8252 loopback redirect + PKCE): an
// admin listed in -oidc-admin gets a server token bound to their user,
// once; anyone else is refused.
func TestM4cAdminLogin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t, m4SSO)
	m.requireM4("S1", "S2")
	m.idp.SetUser("admin@example.com", "admin", true)

	codes := make(chan url.Values, 4)
	cli := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		codes <- r.URL.Query()
		_, _ = w.Write([]byte("signed in; you can close this window"))
	}))
	defer cli.Close()
	login := func() (*cc.LoginStarted, string, *page) {
		verifier := b64(32)
		sum := sha256.Sum256([]byte(verifier))
		anon := &cc.Client{BaseURL: m.url}
		ls, err := anon.StartLogin(ctx, cc.LoginStart{RedirectURI: cli.URL + "/callback",
			CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), State: "cli-state"})
		if err != nil {
			t.Fatalf("POST /v1/auth/login: %v", err)
		}
		return ls, verifier, newBrowser(t).get(m.abs(ls.URL))
	}

	ls, verifier, _ := login()
	var q url.Values
	select {
	case q = <-codes:
	case <-time.After(5 * time.Second):
		t.Fatal("the browser never came back to the CLI's loopback redirect")
	}
	if q.Get("state") != "cli-state" || q.Get("code") == "" {
		t.Fatalf("loopback redirect %v, want code and state cli-state", q)
	}
	anon := &cc.Client{BaseURL: m.url}
	tok, err := anon.FinishLogin(ctx, ls.ID, cc.LoginToken{Code: q.Get("code"), PKCEVerifier: verifier})
	if err != nil {
		t.Fatalf("POST /v1/auth/login/{id}/token: %v", err)
	}
	if !strings.HasPrefix(tok.Token, "rlt_") || tok.User.Email != "admin@example.com" {
		t.Fatalf("login token %q for %q, want rlt_ for admin@example.com", tok.Token[:min(4, len(tok.Token))], tok.User.Email)
	}
	w, err := m.client(tok.Token).Whoami(ctx)
	if err != nil || w.User == nil || w.User.Email != "admin@example.com" || w.NetworkID != nil {
		t.Fatalf("whoami with the login token: %+v %v, want server-wide admin@example.com", w, err)
	}
	if _, err := anon.FinishLogin(ctx, ls.ID, cc.LoginToken{Code: q.Get("code"), PKCEVerifier: verifier}); err == nil {
		t.Error("the login token was handed out twice")
	}

	// A wrong PKCE verifier is refused and burns that sign-in (the code is
	// single use, RFC 6749 4.1.2): the right one no longer works either.
	ls2, verifier2, _ := login()
	select {
	case q = <-codes:
	case <-time.After(5 * time.Second):
		t.Fatal("the browser never came back to the CLI's loopback redirect")
	}
	if _, err := anon.FinishLogin(ctx, ls2.ID, cc.LoginToken{Code: q.Get("code"), PKCEVerifier: b64(32)}); err == nil {
		t.Error("token with a wrong PKCE verifier was accepted")
	}
	if _, err := anon.FinishLogin(ctx, ls2.ID, cc.LoginToken{Code: q.Get("code"), PKCEVerifier: verifier2}); err == nil {
		t.Error("a sign-in survived a wrong PKCE verifier")
	}

	m.idp.SetUser("alice@example.com", "alice", true) // not in -oidc-admin
	_, _, p := login()
	if p.status != http.StatusForbidden {
		t.Errorf("non-admin sign-in: page status %d, want 403 not_admin:\n%s", p.status, p.body)
	}
	select {
	case q := <-codes:
		t.Errorf("a non-admin came back to the CLI with %v", q)
	default:
	}
}

func b64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

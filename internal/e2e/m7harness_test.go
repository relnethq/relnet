package e2e

// M7 harness. On top of the M6 one
// it adds:
//
//   - a fake GitHub (fakeGitHub): GET /repos/x/relnet/releases/latest in
//     GitHub's shape, with ETag/If-None-Match, a status to fail with and a
//     request counter; and a transport that fails the test if the control
//     ever uses it (-update-check=false or no URL: 0 requests, §0.1);
//   - newM7: the control of M6 plus Config.UpdateCheck* and Version;
//   - two offices behind two routers (m7site_test.go): LAN A 10.1.0.0/24
//     behind r1 and LAN B 10.2.0.0/24 behind r2, hosts with MTU 1500 on
//     their LAN and a tunnel of 1280, a hub that drops ICMP "fragmentation
//     needed" (the LAN that filters it, SP3) and does what F's nft does on
//     a Linux router (LAN → mesh and site-to-site gate with @lan_keep,
//     mesh → LAN site rules with a real LAN source, MSS clamp, split
//     masquerade of fwd.Config.SNATRoutes);
//   - up7 (m7agent_test.go): M6's agent plus Options.SNATSubnetRoutes,
//     Deps.SysInfo and Deps.Site, the routes the agent installs (site and
//     return routes, through netcfg) copied into the router's stack, and a
//     proxy that rewrites what an agent says it runs (agent_version) or
//     takes everything of M7 out of its requests (an M6 agent, compat).
//
// Gates as in M6: a block of another stream that is still the F0 stub
// skips the scenario, naming it, while m7GatesHard is false (the streams
// I, A and F are written at the same time as this one); the integrator
// sets it to true once every M7 stream is in, and then a missing block
// fails.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	execfake "relnet/internal/execx/fake"
	"relnet/internal/filter"
	"relnet/internal/oidc/oidctest"
)

// m7GatesHard: a missing M7 block fails the scenario instead of skipping
// it. The integrator sets it to true once I, A and F are in.
const m7GatesHard = true

// ---- gates ----

// Milestones and the blocks each scenario needs.
var (
	m7aInventory = []string{"I1"}
	m7aRelease   = []string{"I2"}
	m7aManagedBy = []string{"I3"}
	m7bSite      = []string{"A1", "A2", "F3"}
	m7bRealIP    = []string{"A2", "A3", "F1", "F2", "F4"}
)

// m7Blocks says, for each block with a static probe, whether it is still
// the F0 stub. Blocks without one (I1, I3, A1-A3, F1, F2, F4: their stubs
// answer "nothing", not "not implemented") are gated while the scenario
// runs (need7).
var m7Blocks = map[string]struct {
	what    string
	missing func(m *m7env) bool
}{
	"I1": {"inventory (agent_version/os on register)", nil},
	"I2": {"GET /v1/server/release", func(m *m7env) bool {
		return m.routeStub("GET", "/v1/server/release", m.admin.Token, nil)
	}},
	"I3": {"auth_keys.created_by / Node.managed_by", nil},
	"A1": {"ACL site-to-site (src LAN, dst another router's LAN)", nil},
	"A2": {"policy.Compute site-to-site and keep_src", nil},
	"A3": {"snat_routes in register/self, NodeRoutes.snat, access/check via_routers", nil},
	"F1": {"fwd SNATRoutes/Routes", nil},
	"F2": {"filter DstPrefix/KeepSrc/SrcPrefix", nil},
	"F3": {"filter.NewSite and siteOnMap", func(*m7env) bool {
		// A fake runner: F's NewSite runs nft through it (nothing real).
		_, _, err := filter.NewSite(context.Background(), &execfake.Runner{}, "relnet-gate", time.Now)
		return err != nil && strings.Contains(err.Error(), "not implemented")
	}},
	"F4": {"return routes (returnRoutesOnMap) and routes check-return", nil},
}

// requireM7 checks the static gates of blocks. Call it right after newM7.
func (m *m7env) requireM7(blocks ...string) {
	m.t.Helper()
	var missing []string
	for _, id := range blocks {
		b, ok := m7Blocks[id]
		if !ok {
			m.t.Fatalf("requireM7: unknown block %q", id)
		}
		if b.missing != nil && b.missing(m) {
			missing = append(missing, fmt.Sprintf("%s (%s)", id, b.what))
		}
	}
	if len(missing) > 0 {
		gate7(m.t, "M7 blocks not in yet: "+strings.Join(missing, ", "))
	}
}

// need7 is the runtime gate of block: ok false means the block has not
// landed (its stub answered); the scenario stops there.
func (m *m7env) need7(block string, ok bool, format string, args ...any) {
	m.t.Helper()
	if ok {
		return
	}
	what := block
	if b, found := m7Blocks[block]; found {
		what = fmt.Sprintf("%s (%s)", block, b.what)
	}
	gate7(m.t, fmt.Sprintf("M7 block %s: %s", what, fmt.Sprintf(format, args...)))
}

func gate7(t *testing.T, msg string) {
	t.Helper()
	if m7GatesHard {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

// ---- fake GitHub ----

// ghPath is the path of the latest release in the fake GitHub (the demo's
// "x/relnet").
const ghPath = "/repos/x/relnet/releases/latest"

// fakeGitHub answers ghPath like api.github.com (PROTOCOL-M7 §2.3, SP5):
// 403 without User-Agent, 200 {tag_name, html_url, draft, prerelease} with
// a weak ETag, 304 for If-None-Match of the current ETag, 404 "Not Found"
// with no release published, or the status set with fail.
type fakeGitHub struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	tag        string // "" = no release published (404)
	prerelease bool
	draft      bool
	failWith   int // 0 = answer normally
	agents     []string
	inm        []string

	reqs atomic.Int32
}

func newFakeGitHub(t *testing.T, tag string) *fakeGitHub {
	t.Helper()
	g := &fakeGitHub{t: t, tag: tag}
	g.srv = httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.srv.Close)
	return g
}

// URL is the -update-check-url of this fake.
func (g *fakeGitHub) URL() string { return g.srv.URL + ghPath }

func (g *fakeGitHub) etagLocked() string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s|%v|%v", g.tag, g.prerelease, g.draft))
	return `W/"` + base64.RawURLEncoding.EncodeToString(sum[:12]) + `"`
}

func (g *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	g.reqs.Add(1)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.agents = append(g.agents, r.Header.Get("User-Agent"))
	g.inm = append(g.inm, r.Header.Get("If-None-Match"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	switch {
	case r.Method != http.MethodGet || r.URL.Path != ghPath:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		return
	case r.Header.Get("User-Agent") == "":
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"Request forbidden by administrative rules. Please make sure your request has a User-Agent header"}`)
		return
	case g.failWith != 0:
		w.WriteHeader(g.failWith)
		_, _ = io.WriteString(w, `{"message":"fake GitHub failure"}`)
		return
	case g.tag == "":
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		return
	}
	etag := g.etagLocked()
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"tag_name":   g.tag,
		"html_url":   g.srv.URL + "/x/relnet/releases/tag/" + g.tag,
		"draft":      g.draft,
		"prerelease": g.prerelease,
		"name":       "relnet " + g.tag,
	})
}

// setTag publishes tag as the latest release ("" = none).
func (g *fakeGitHub) setTag(tag string, prerelease bool) {
	g.mu.Lock()
	g.tag, g.prerelease = tag, prerelease
	g.mu.Unlock()
}

// fail makes every request answer status (0 = back to normal).
func (g *fakeGitHub) fail(status int) {
	g.mu.Lock()
	g.failWith = status
	g.mu.Unlock()
}

// requests is how many requests reached the fake so far.
func (g *fakeGitHub) requests() int { return int(g.reqs.Load()) }

// seen are the User-Agent and If-None-Match headers of every request.
func (g *fakeGitHub) seen() (agents, inm []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.agents), slices.Clone(g.inm)
}

// noNetwork is an http.Client whose every request fails the test: what the
// control gets with -update-check=false or without a URL (§0.1: "0
// conexiones, medido").
func noNetwork(t *testing.T, calls *atomic.Int32) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		t.Errorf("the control made a request to %s with the update check off", r.URL)
		return nil, errors.New("e2e: no network for the update check")
	})}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// ---- the control side ----

type m7env struct {
	*m6env
	gh       *fakeGitHub  // nil = none
	netCalls atomic.Int32 // requests through noNetwork
}

// m7Config is what newM7 sets on the control.
type m7Config struct {
	sso   bool        // oidctest with groups and refresh tokens (m6SSO's)
	relay bool        // the relay on
	gh    *fakeGitHub // -update-check-url = gh.URL() (nil = no URL)
	// checkOff is -update-check=false (with or without a URL).
	checkOff bool
	// version is the control's own version (Config.Version; "" = dev).
	version string
}

// newM7 starts the control side of an M7 scenario (one instance; the
// release check with two instances on PostgreSQL is I's test). Every request of the update check goes to c.gh's server; with
// no URL or checkOff, to noNetwork.
func newM7(t *testing.T, c m7Config) *m7env {
	t.Helper()
	m := &m7env{m6env: &m6env{m5env: &m5env{m4env: &m4env{}, tt: t}}, gh: c.gh}
	var idp *oidctest.IdP
	if c.sso {
		idp = oidctest.New()
		t.Cleanup(idp.Close)
		m.idp = idp
		m.front = newFrontProxy(t)
	}
	m.env = newControlWith(t, func(e *env, cfg *control.Config) {
		if c.relay {
			cfg.Relay = control.RelayConfig{Enabled: true}
		}
		if idp != nil {
			m.ssoConfig6(t, e.clk, cfg, m.front.URL())
		}
		cfg.Version = c.version
		cfg.UpdateCheck = !c.checkOff
		if c.gh != nil {
			cfg.UpdateCheckURL = c.gh.URL()
		}
		if c.gh == nil || c.checkOff {
			cfg.UpdateCheckClient = noNetwork(t, &m.netCalls)
		} else {
			cfg.UpdateCheckClient = c.gh.srv.Client()
		}
	})
	m.url = m.hs.URL
	if m.front != nil {
		m.front.setTarget(m.hs.URL, m.log.logf("front: "))
		m.url = m.front.URL()
	}
	return m
}

// release is GET /v1/server/release with the admin token; a 501 is the
// gate of I2.
func (m *m7env) release() *cc.Release {
	m.t.Helper()
	r, err := m.admin.Release(context.Background())
	if ce := apiErr(err); ce != nil && ce.Status == http.StatusNotImplemented {
		m.need7("I2", false, "GET /v1/server/release: %v", err)
	}
	if err != nil {
		m.t.Fatalf("GET /v1/server/release: %v", err)
	}
	return r
}

// waitRelease waits until GET /v1/server/release satisfies cond (the
// leader's first check runs when it wins the lease; the scenario's fake
// clock does not move by itself, so this nudges it a second at a time
// after a while, like waitRunning).
func (m *m7env) waitRelease(what string, cond func(*cc.Release) bool) *cc.Release {
	m.t.Helper()
	start := time.Now()
	deadline := start.Add(convergeTimeout)
	for {
		r := m.release()
		if cond(r) {
			return r
		}
		if time.Now().After(deadline) {
			m.need7("I2", false, "GET /v1/server/release never showed %s: %+v (fake GitHub: %d requests)", what, r, m.ghRequests())
		}
		if time.Since(start) > 2*time.Second {
			m.clk.Advance(time.Second)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// nextReleaseCheck moves the domain clock an hour and more at a time (the
// check runs every hour ± 5 min) until the fake GitHub gets one more
// request.
func (m *m7env) nextReleaseCheck() {
	m.t.Helper()
	n := m.ghRequests()
	deadline := time.Now().Add(convergeTimeout)
	for m.ghRequests() == n {
		if time.Now().After(deadline) {
			m.t.Fatalf("no release check after moving the clock (fake GitHub: %d requests)", n)
		}
		m.clk.Advance(66 * time.Minute)
		time.Sleep(100 * time.Millisecond)
	}
}

func (m *m7env) ghRequests() int {
	if m.gh == nil {
		return 0
	}
	return m.gh.requests()
}

// nodeJSON is GET /v1/networks/{n}/nodes/{id} as raw JSON (what the panel
// and `relnet nodes get -json` see).
func (m *m7env) nodeJSON(network, name string) map[string]any {
	m.t.Helper()
	var out map[string]any
	if _, err := m.admin.Do(context.Background(), "GET", "/v1/networks/"+network+"/nodes/"+m.nodeID(network, name), nil, &out, nil); err != nil {
		m.t.Fatalf("GET node %s: %v", name, err)
	}
	return out
}

// waitNode waits until GET of node name satisfies cond.
func (m *m7env) waitNode(network, name, block, what string, cond func(cc.Node) bool) cc.Node {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		n := m.apiNode(network, name)
		if cond(n) {
			return n
		}
		if time.Now().After(deadline) {
			m.need7(block, false, "node %s never showed %s: %+v", name, what, n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// adminLogin is `relnet login` for email (who must be in -oidc-admin of
// the SSO config: admin@example.com): a token bound to that person, as the
// panel or the CLI of a person gets (aclAuthor = user:<email>).
func (m *m7env) adminLogin(email string) string {
	m.t.Helper()
	ctx := context.Background()
	m.idp.SetUser(email, strings.Split(email, "@")[0], true)
	codes := make(chan url.Values, 1)
	cli := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case codes <- r.URL.Query():
		default:
		}
		_, _ = w.Write([]byte("signed in"))
	}))
	defer cli.Close()
	verifier := b64(32)
	sum := sha256.Sum256([]byte(verifier))
	anon := &cc.Client{BaseURL: m.url}
	ls, err := anon.StartLogin(ctx, cc.LoginStart{RedirectURI: cli.URL + "/callback",
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), State: "e2e-m7"})
	if err != nil {
		m.t.Fatalf("POST /v1/auth/login: %v", err)
	}
	if p := newBrowser(m.t).get(m.abs(ls.URL)); p.status >= 400 {
		m.t.Fatalf("sign-in of %s: page %d", email, p.status)
	}
	var q url.Values
	select {
	case q = <-codes:
	case <-time.After(convergeTimeout):
		m.t.Fatalf("the browser of %s never came back to the loopback redirect", email)
	}
	tok, err := anon.FinishLogin(ctx, ls.ID, cc.LoginToken{Code: q.Get("code"), PKCEVerifier: verifier})
	if err != nil {
		m.t.Fatalf("POST /v1/auth/login/{id}/token: %v", err)
	}
	return tok.Token
}

// authKeyAs creates a reusable auth key of network with tags using token
// (a person's: created_by user:<email>; an API token's: token:<id>).
func (m *m7env) authKeyAs(token, network string, tags ...string) cc.AuthKey {
	m.t.Helper()
	k, err := m.client(token).CreateAuthKey(context.Background(), network, cc.AuthKeyCreate{Reusable: true, Tags: tags})
	if err != nil {
		m.t.Fatalf("create auth key as %s…: %v", token[:min(len(token), 8)], err)
	}
	return *k
}

// ---- agents that say something else (proxies in front of the control) ----

// rewriteProxy is a reverse proxy to target that passes the body of
// POST /v1/register and PATCH /v1/self through edit (a JSON object).
func rewriteProxy(t *testing.T, target string, edit func(doc map[string]json.RawMessage)) string {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
		},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == "POST" && r.URL.Path == "/v1/register") || (r.Method == "PATCH" && r.URL.Path == "/v1/self") {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var doc map[string]json.RawMessage
			if json.Unmarshal(body, &doc) == nil {
				edit(doc)
				if b, err := json.Marshal(doc); err == nil {
					body = b
				}
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			r.ContentLength = int64(len(body))
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// versionProxy makes the agent behind it say it runs version (and os, if
// not empty): db1 "on v0.6.0" of the demo, in a test binary that is dev.
func versionProxy(t *testing.T, target, version, os string) string {
	return rewriteProxy(t, target, func(doc map[string]json.RawMessage) {
		if _, ok := doc["agent_version"]; ok {
			doc["agent_version"], _ = json.Marshal(version)
		}
		if _, ok := doc["os"]; ok && os != "" {
			doc["os"], _ = json.Marshal(os)
		}
	})
}

// m6AgentProxy makes the agent behind it an M6 agent: capabilities without
// lan_src and nothing of M7 in register/PATCH (PROTOCOL-M7 §1: an M6
// agent sends no inventory and its router no snat_routes).
func m6AgentProxy(t *testing.T, target string) string {
	return rewriteProxy(t, target, func(doc map[string]json.RawMessage) {
		if raw, ok := doc["capabilities"]; ok {
			var caps []string
			if json.Unmarshal(raw, &caps) == nil {
				caps = slices.DeleteFunc(caps, func(c string) bool { return c == "lan_src" })
				doc["capabilities"], _ = json.Marshal(caps)
			}
		}
		delete(doc, "agent_version")
		delete(doc, "os")
		delete(doc, "snat_routes")
	})
}

// m7MapKeys are the M7 keys of a network map (PROTOCOL-M7 §1).
var m7MapKeys = []string{"keep_src", "return_routes", "site_routes"}

// mapKeys is GET /v1/self/netmap of the node with nodeKey as the set of
// its JSON object keys, plus whether some src_lan rule also has dst
// (site-to-site, M7 only).
func (m *m7env) mapKeys(nodeKey string) (map[string]bool, bool) {
	m.t.Helper()
	var raw any
	if _, err := m.client(nodeKey).Do(context.Background(), "GET", "/v1/self/netmap", nil, &raw, nil); err != nil {
		m.t.Fatal(err)
	}
	keys := map[string]bool{}
	jsonKeys(raw, keys)
	var nm cc.NetMap
	b, _ := json.Marshal(raw)
	_ = json.Unmarshal(b, &nm)
	site := false
	for _, p := range nm.Peers {
		for _, r := range p.AllowedOut {
			site = site || (len(r.SrcLAN) > 0 && len(r.Dst) > 0)
		}
		for _, r := range p.AllowedIn {
			site = site || (len(r.SrcLAN) > 0 && len(r.Dst) > 0)
		}
	}
	return keys, site
}

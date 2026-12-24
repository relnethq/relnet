package e2e

// Checks of the M4 harness itself (E1): they need no M4 stream, so they
// run (and must pass) while the scenarios still skip.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
	"relnet/internal/netsim"
	"relnet/internal/oidc/oidctest"
	"relnet/internal/wg/wgnetstack"
)

// TestM4HarnessStream: the stream measures a stall of the echo server as
// its longest gap, and reports a reset as a broken connection.
func TestM4HarnessStream(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const stall = 400 * time.Millisecond
	var stalled, reset atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 8)
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					if reset.Load() {
						_ = c.(*net.TCPConn).SetLinger(0) // close → RST
						return
					}
					if !stalled.Load() && buf[7] == 10 { // the 10th message
						stalled.Store(true)
						time.Sleep(stall)
					}
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	s := startStream(t, "stall", dial())
	s.waitFlowing(t, 20, 5*time.Second)
	gap := s.finish(t)
	if gap < stall || gap > stall+raceSlowdown*300*time.Millisecond {
		t.Errorf("longest gap %s, want about the %s stall", gap, stall)
	}

	r := startStream(t, "reset", dial())
	r.waitFlowing(t, 2, 5*time.Second)
	reset.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		err := r.err
		r.mu.Unlock()
		if err != nil {
			t.Logf("reset seen as: %v", err)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a reset connection was not reported as broken")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.halt()
}

// TestM4HarnessResolver: the netstack resolver plumbing (gonet sockets on
// the node's mesh IP, Go's resolver dialing through the netstack, raw
// queries) against a minimal DNS server, the way the agent's resolver will
// be reached; the query's source is the node's own mesh IP.
func TestM4HarnessResolver(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("100.64.0.1")
	tdev, tn, err := wgnetstack.New(ip, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer tdev.Close()
	srv := netip.AddrPortFrom(ip, 53)
	pc, err := tn.ListenUDPAddrPort(srv)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var src atomic.Value
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			src.Store(from.String())
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			ans := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true},
				Questions: q.Questions}
			switch qq := q.Questions[0]; {
			case !strings.EqualFold(qq.Name.String(), "db.mesh."):
				ans.RCode = dnsmessage.RCodeNameError
			case qq.Type == dnsmessage.TypeA:
				ans.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: qq.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 5},
					Body:   &dnsmessage.AResource{A: [4]byte{100, 64, 0, 9}},
				}}
			}
			b, _ := ans.Pack()
			_, _ = pc.WriteTo(b, from)
		}
	}()

	r := &nsResolver{tn: tn, server: srv}
	got, err := r.lookup("db.mesh")
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("100.64.0.9") {
		t.Fatalf("lookup db.mesh = %v, %v; want [100.64.0.9]", got, err)
	}
	if s, _ := src.Load().(string); !strings.HasPrefix(s, ip.String()+":") {
		t.Errorf("query came from %q, want the node's own mesh IP %s", s, ip)
	}
	msg, err := r.query("nope.mesh", dnsmessage.TypeA)
	if err != nil || msg.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("query nope.mesh = %v, %v; want NXDOMAIN", msg, err)
	}
	var de *net.DNSError
	if _, err := r.lookup("nope.mesh"); !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("lookup nope.mesh: %v, want a not-found DNS error", err)
	}
}

// TestM4HarnessBrowser: the fake browser follows the sign-in through
// oidctest (cookies across redirects), finds the confirmation form with its
// hidden CSRF field and posts it with the cookie. The "control server" here
// is a minimal stand-in with the shape PROTOCOL-M4 §7.2 describes.
func TestM4HarnessBrowser(t *testing.T) {
	t.Parallel()
	idp := oidctest.New()
	defer idp.Close()
	var approved atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/oidc/start":
			http.SetCookie(w, &http.Cookie{Name: "relnet_login", Value: "st", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
			q := url.Values{"client_id": {idp.ClientID}, "response_type": {"code"}, "scope": {"openid email"},
				"redirect_uri": {srv.URL + "/v1/auth/oidc/callback"}, "state": {"st"}, "nonce": {"n"},
				"code_challenge": {"c"}, "code_challenge_method": {"S256"}}
			http.Redirect(w, r, idp.URL()+"/authorize?"+q.Encode(), http.StatusFound)
		case "/v1/auth/oidc/callback":
			if c, err := r.Cookie("relnet_login"); err != nil || c.Value != r.URL.Query().Get("state") || r.URL.Query().Get("code") == "" {
				http.Error(w, "bad state", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<!doctype html><html><body><p>Code: <b>K7Q2ZP</b></p>
<form method="post" action="/v1/auth/login/lg_1/deny"><input type="hidden" name="csrf" value="nope"><button>Deny</button></form>
<form method="post" action="/v1/auth/login/lg_1/approve"><input type="hidden" name="csrf" value="tok&amp;1"><button>Approve</button></form>
</body></html>`)
		case "/v1/auth/login/lg_1/approve":
			c, err := r.Cookie("relnet_login")
			if r.Method != http.MethodPost || err != nil || c.Value != "st" || r.PostFormValue("csrf") != "tok&1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			approved.Store(true)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<p>done</p>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	newBrowser(t).approve(prompt{url: srv.URL + "/v1/auth/oidc/start?login=lg_1", code: "K7Q2ZP"})
	if !approved.Load() {
		t.Fatal("the approve form was not accepted")
	}
	if reqs := idp.AuthRequests(); len(reqs) != 1 {
		t.Fatalf("%d /authorize requests, want 1", len(reqs))
	}
}

// TestM4HarnessFront: the front proxy forwards to the control server, and
// a hook can lose a response after the server handled the request.
func TestM4HarnessFront(t *testing.T) {
	t.Parallel()
	m := newM4(t, m4Front)
	ctx := context.Background()
	c := &cc.Client{BaseURL: m.url, Token: m.admin.Token}
	if _, err := c.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	var lost atomic.Int32
	m.front.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/networks") {
			return false
		}
		body, _ := io.ReadAll(r.Body)
		if status, _, err := m.front.upstream(r, body); err != nil || status != http.StatusCreated {
			t.Errorf("upstream: %d %v", status, err)
		}
		lost.Add(1)
		panic(http.ErrAbortHandler)
	})
	if _, err := c.CreateNetwork(ctx, "lost"); err == nil {
		t.Fatal("create through a lost response succeeded")
	}
	m.front.setHook(nil)
	nets, err := c.ListNetworks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range nets {
		names = append(names, n.Name)
	}
	sort.Strings(names)
	if lost.Load() != 1 || strings.Join(names, ",") != "lab,lost" {
		t.Fatalf("networks %v after one lost response (%d lost), want lab,lost", names, lost.Load())
	}
}

// TestM4HarnessGates runs every gate probe: since the integration every M4
// block is in.
func TestM4HarnessGates(t *testing.T) {
	t.Parallel()
	for _, opt := range []m4Option{m4Front, m4SSO} {
		m := newM4(t, opt)
		m.network("lab", "grants")
		var have, missing []string
		for id, b := range m4Blocks {
			if strings.HasPrefix(id, "S") && m.idp == nil {
				continue // SSO blocks need the provider (m4SSO)
			}
			if b.missing(m) {
				missing = append(missing, id)
			} else {
				have = append(have, id)
			}
		}
		sort.Strings(have)
		sort.Strings(missing)
		t.Logf("option %d: landed %v", opt, have)
		if len(missing) > 0 {
			t.Errorf("option %d: still stubs %v", opt, missing)
		}
	}
}

// TestM4HarnessUp4: M4 agents built by up4 (its own copy of the netstack
// dataplane) come up and talk, on loopback through the front proxy and on
// netsim behind symmetric NATs (relay), with the M4 Deps in place.
func TestM4HarnessUp4(t *testing.T) {
	t.Parallel()
	t.Run("front", func(t *testing.T) {
		t.Parallel()
		m := newM4(t, m4Front)
		m.network("lab", "open")
		key := m.authKey("lab")
		a := m.up4("a", key, m4Opts{})
		b := m.up4("b", key, m4Opts{dns: true})
		b.listen(8080)
		a.connect(b.node, 8080)
		if st := a.state(); st.NodeKey == "" || st.ControlURL != m.url {
			t.Fatalf("a's state: %v (control %s), want a node key for %s", st, st.ControlURL, m.url)
		}
	})
	t.Run("relay", func(t *testing.T) {
		t.Parallel()
		m := newM4(t, m4Relay)
		m.m3.requireM3(m3a...)
		m.network("lab", "open")
		key := m.authKey("lab")
		a := m.up4Behind("a", key, netsim.Symmetric, m4Opts{})
		b := m.up4Behind("b", key, netsim.Symmetric, m4Opts{})
		b.listen(8080)
		a.connect(b.node, 8080)
	})
}

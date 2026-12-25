package relay_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"relnet/internal/clock"
	"relnet/internal/clock/fake"
	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
)

// ---- harness ----

type tenv struct {
	t    *testing.T
	auth *relaytest.Auth
	srv  relay.Server
	hs   *httptest.Server
	url  string
}

// newTenv serves relay.NewServer over httptest with a programmable
// Authorizer. clk nil = real clock.
func newTenv(t *testing.T, l relay.Limits, clk clock.Clock) *tenv {
	t.Helper()
	if clk == nil {
		clk = clock.Real()
	}
	auth := relaytest.NewAuth()
	srv := relay.NewServer(auth, l, clk, t.Logf)
	hs := httptest.NewServer(srv)
	t.Cleanup(func() {
		srv.Close()
		hs.Close()
	})
	return &tenv{t: t, auth: auth, srv: srv, hs: hs, url: hs.URL + "/v1/relay"}
}

// node registers a node (token "tok-<name>") in network netPK; its key is
// derived from the name.
func (e *tenv) node(name string, netPK int64) (token string, key [32]byte) {
	copy(key[:], fmt.Sprintf("%-32s", name))
	token = "tok-" + name
	e.auth.AddNode(token, relay.Identity{NodeID: "node_" + name, NetPK: netPK, WGKey: key})
	return token, key
}

func (e *tenv) dial(token string) relay.Conn {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := relay.Dial(ctx, nil, e.url, token)
	if err != nil {
		e.t.Fatalf("dial %s: %v", token, err)
	}
	e.t.Cleanup(func() { c.Close() })
	return c
}

type recvRes struct {
	src [32]byte
	pkt []byte
	err error
}

// pumps holds one reader goroutine per connection, so a recv that timed
// out never steals a later packet.
var pumps sync.Map // relay.Conn → chan recvRes

// recv waits up to d for a packet; ok false on timeout, err if closed.
func recv(c relay.Conn, d time.Duration) (src [32]byte, pkt []byte, ok bool, err error) {
	ch := make(chan recvRes, 16)
	if v, loaded := pumps.LoadOrStore(c, ch); loaded {
		ch = v.(chan recvRes)
	} else {
		go func() {
			for {
				s, p, err := c.Recv()
				ch <- recvRes{s, p, err}
				if err != nil {
					return
				}
			}
		}()
	}
	select {
	case r := <-ch:
		if r.err != nil {
			ch <- r // closed stays closed
		}
		return r.src, r.pkt, r.err == nil, r.err
	case <-time.After(d):
		return src, nil, false, nil
	}
}

func mustRecv(t *testing.T, c relay.Conn, wantSrc [32]byte, want string) {
	t.Helper()
	src, pkt, ok, err := recv(c, 3*time.Second)
	if !ok {
		t.Fatalf("no packet %q: %v", want, err)
	}
	if src != wantSrc || string(pkt) != want {
		t.Fatalf("got %q from %x, want %q from %x", pkt, src[:4], want, wantSrc[:4])
	}
}

func mustNotRecv(t *testing.T, c relay.Conn, d time.Duration) {
	t.Helper()
	if _, pkt, ok, _ := recv(c, d); ok {
		t.Fatalf("unexpected packet %q", pkt)
	}
}

// wantClosed waits for c to fail with close{reason}.
func wantClosed(t *testing.T, c relay.Conn, reason int, within time.Duration) {
	t.Helper()
	_, _, ok, err := recv(c, within)
	var ce *relay.CloseError
	if ok || !errors.As(err, &ce) || ce.Reason != reason {
		t.Fatalf("want close reason %d within %v, got ok=%v err=%v", reason, within, ok, err)
	}
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		if f() {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("timed out after %v: %s", d, what)
		}
	}
}

// raw is a hand-driven WebSocket client: it can send what relay.Dial never
// would and see every frame the server sends.
type raw struct {
	t  *testing.T
	nc net.Conn
	br *bufio.Reader
}

func (e *tenv) raw(token string) *raw {
	e.t.Helper()
	r, resp := e.rawUpgrade(token, nil)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		e.t.Fatalf("raw upgrade: %s", resp.Status)
	}
	return r
}

// rawUpgrade sends an upgrade request with the given headers changed (a
// "" value deletes it) and returns the response.
func (e *tenv) rawUpgrade(token string, change map[string]string) (*raw, *http.Response) {
	e.t.Helper()
	nc, err := net.Dial("tcp", e.hs.Listener.Addr().String())
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { nc.Close() })
	req, _ := http.NewRequest("GET", e.url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Protocol", relay.Subprotocol)
	for k, v := range change {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	if err := req.Write(nc); err != nil {
		e.t.Fatal(err)
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		e.t.Fatal(err)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols &&
		resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		e.t.Fatalf("bad accept %q", resp.Header.Get("Sec-WebSocket-Accept"))
	}
	return &raw{t: e.t, nc: nc, br: br}, resp
}

func (r *raw) writeMsg(op byte, p []byte) {
	r.t.Helper()
	if _, err := r.nc.Write(relay.AppendWSKey(nil, op, p, &[4]byte{9, 8, 7, 6})); err != nil {
		r.t.Fatal(err)
	}
}

func (r *raw) send(dst [32]byte, pkt string) {
	r.writeMsg(relay.OpBinary, relay.AppendFrame(nil, relay.FrameSend, dst[:], []byte(pkt)))
}

// next reads the next relnet frame (skipping nothing); err on close/timeout.
func (r *raw) next(d time.Duration) (typ byte, p []byte, err error) {
	_ = r.nc.SetReadDeadline(time.Now().Add(d))
	op, m, err := relay.ReadWS(r.br, false, nil)
	if err != nil {
		return 0, nil, err
	}
	if op != relay.OpBinary {
		return 0, nil, fmt.Errorf("websocket opcode %d", op)
	}
	return relay.ParseFrame(m)
}

// closedBy reads until the connection ends; it returns the close frame's
// reason (0 if there was none).
func (r *raw) closedBy(d time.Duration) (reason byte, err error) {
	_ = r.nc.SetReadDeadline(time.Now().Add(d))
	for {
		op, m, err := relay.ReadWS(r.br, false, nil)
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.Is(err, syscall.ECONNRESET) {
			return reason, nil
		}
		if err != nil {
			return reason, err
		}
		if op == relay.OpClose {
			continue
		}
		if typ, p, err := relay.ParseFrame(m); err == nil && typ == relay.FrameClose {
			reason = p[0]
		}
	}
}

// ---- tests ----

func TestForwardSealsSource(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	e.auth.Allow(1, a, b)
	ca, cb := e.dial(ta), e.dial(tb)
	if err := ca.Send(b, []byte("hello b")); err != nil {
		t.Fatal(err)
	}
	mustRecv(t, cb, a, "hello b")
	if err := cb.Send(a, []byte("hello a")); err != nil {
		t.Fatal(err)
	}
	mustRecv(t, ca, b, "hello a")
	// Counted after the packet is queued: a can have it already.
	eventually(t, 2*time.Second, "2 connections, 2 packets, 14 bytes", func() bool {
		st := e.srv.Stats()
		return st.Conns == 2 && st.Packets == 2 && st.Bytes == 14
	})
}

// A client cannot choose the source: send carries only dst, and a forged
// recv frame from a client is a protocol error that closes it.
func TestSrcCannotBeSpoofed(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	_, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	tm, m := e.node("mallory", 1)
	e.auth.Allow(1, a, b)
	e.auth.Allow(1, m, b)
	cb := e.dial(tb)
	rm := e.raw(tm)
	rm.send(b, "from mallory")
	mustRecv(t, cb, m, "from mallory") // stamped with mallory's key, nothing else possible
	rm.writeMsg(relay.OpBinary, relay.AppendFrame(nil, relay.FrameRecv, a[:], []byte("forged")))
	if _, err := rm.closedBy(2 * time.Second); err != nil {
		t.Fatalf("forged recv did not close the connection: %v", err)
	}
	mustNotRecv(t, cb, 200*time.Millisecond)
}

func TestUpgradeRequiresAuth(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	e.node("a", 1)
	for _, tok := range []string{"", "tok-nobody", "rlt_admin"} {
		_, resp := e.rawUpgrade(tok, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token %q: status %s, want 401", tok, resp.Status)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Fatalf("content type %q", ct)
		}
	}
	// Even without upgrade headers, a bad credential is 401 (not 426).
	_, resp := e.rawUpgrade("tok-nobody", map[string]string{"Upgrade": "", "Connection": ""})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %s, want 401", resp.Status)
	}
	_, err := relay.Dial(context.Background(), nil, e.url, "tok-nobody")
	if !errors.Is(err, relay.ErrUnauthorized) {
		t.Fatalf("dial with a bad key: %v", err)
	}
	if e.srv.Stats().Conns != 0 {
		t.Fatal("unauthenticated connection registered")
	}
}

func TestUpgradeRequired(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	tok, _ := e.node("a", 1)
	for name, change := range map[string]map[string]string{
		"no upgrade":       {"Upgrade": "", "Connection": ""},
		"other protocol":   {"Upgrade": "relnet-relay/1"},
		"version 8":        {"Sec-WebSocket-Version": "8"},
		"no subprotocol":   {"Sec-WebSocket-Protocol": ""},
		"wrong subproto":   {"Sec-WebSocket-Protocol": "chat"},
		"bad key":          {"Sec-WebSocket-Key": "c2hvcnQ="},
		"connection close": {"Connection": "close"},
	} {
		_, resp := e.rawUpgrade(tok, change)
		if resp.StatusCode != http.StatusUpgradeRequired || resp.Header.Get("Upgrade") != "websocket" {
			t.Errorf("%s: %s, Upgrade %q", name, resp.Status, resp.Header.Get("Upgrade"))
		}
	}
	// Token lists are accepted.
	_, resp := e.rawUpgrade(tok, map[string]string{"Connection": "keep-alive, Upgrade", "Sec-WebSocket-Protocol": "x, " + relay.Subprotocol})
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("token lists: %s", resp.Status)
	}
}

func TestNotPeerDropped(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tc, c := e.node("c", 1)
	_, d := e.node("d", 1)
	e.auth.Allow(1, a, d)
	ra := e.raw(ta)
	cc := e.dial(tc)
	ra.send(c, "no grant")
	typ, p, err := ra.next(2 * time.Second)
	if err != nil || typ != relay.FramePeerGone || !bytes.Equal(p, append(c[:], relay.GoneDenied)) {
		t.Fatalf("want peer_gone{c, denied}, got %d %x %v", typ, p, err)
	}
	mustNotRecv(t, cc, 200*time.Millisecond)
	// At most one notice per destination every 5 s: the next frame after a
	// second denied send is the pong.
	ra.send(c, "again")
	ra.writeMsg(relay.OpBinary, relay.AppendFrame(nil, relay.FramePing, []byte("12345678")))
	typ, p, err = ra.next(2 * time.Second)
	if err != nil || typ != relay.FramePong || string(p) != "12345678" {
		t.Fatalf("want pong, got %d %q %v", typ, p, err)
	}
	if st := e.srv.Stats(); st.DropNotPeer != 2 || st.Packets != 0 {
		t.Fatalf("stats %+v", st)
	}
	// A visible peer without a connection: peer_gone{not_here}.
	ra.send(d, "nobody home")
	typ, p, err = ra.next(2 * time.Second)
	if err != nil || typ != relay.FramePeerGone || !bytes.Equal(p, append(d[:], relay.GoneNotHere)) {
		t.Fatalf("want peer_gone{d, not_here}, got %d %x %v", typ, p, err)
	}
}

func TestCrossNetworkDropped(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 2)
	e.auth.Allow(1, a, b) // a broken Authorizer: the relay still checks networks
	e.auth.Allow(2, a, b)
	ca, cb := e.dial(ta), e.dial(tb)
	_ = ca.Send(b, []byte("x"))
	_ = cb.Send(a, []byte("y"))
	mustNotRecv(t, cb, 200*time.Millisecond)
	mustNotRecv(t, ca, 50*time.Millisecond)
	if st := e.srv.Stats(); st.DropNotPeer != 2 {
		t.Fatalf("stats %+v", st)
	}
}

func TestRevokeStopsForwarding(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	e.auth.Allow(1, a, b)
	ca, cb := e.dial(ta), e.dial(tb)
	_ = ca.Send(b, []byte("before"))
	mustRecv(t, cb, a, "before")
	start := time.Now()
	e.auth.Revoke(1, a, b)
	eventually(t, time.Second, "revocation applied", func() bool {
		_ = ca.Send(b, []byte("after"))
		return e.srv.Stats().DropNotPeer > 0
	})
	t.Logf("revocation effective after %v", time.Since(start))
	// Whatever slipped through before the refresh is drained; then nothing.
	for {
		if _, pkt, ok, _ := recv(cb, 100*time.Millisecond); !ok {
			break
		} else if string(pkt) != "after" {
			t.Fatalf("unexpected %q", pkt)
		}
	}
	_ = ca.Send(b, []byte("later"))
	mustNotRecv(t, cb, 200*time.Millisecond)
}

func TestPeersErrorFailsClosed(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	tc, _ := e.node("c", 2)
	e.auth.Allow(1, a, b)
	ca, cb, cc := e.dial(ta), e.dial(tb), e.dial(tc)
	e.auth.FailPeers(1, errors.New("database is gone"))
	wantClosed(t, ca, relay.CloseDenied, time.Second)
	wantClosed(t, cb, relay.CloseDenied, time.Second)
	// A new connection while authorization fails is closed at once.
	c2, err := relay.Dial(context.Background(), nil, e.url, ta)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	wantClosed(t, c2, relay.CloseDenied, time.Second)
	// Network 2 was not affected... until its next refresh fails too.
	if _, _, _, err := recv(cc, 100*time.Millisecond); err != nil {
		t.Fatalf("network 2 connection closed: %v", err)
	}
}

func TestKick(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tb, _ := e.node("b", 1)
	ca, cb := e.dial(ta), e.dial(tb)
	start := time.Now()
	e.srv.Kick(a)
	wantClosed(t, ca, relay.CloseRemoved, time.Second)
	t.Logf("kicked in %v", time.Since(start))
	if _, _, _, err := recv(cb, 100*time.Millisecond); err != nil {
		t.Fatalf("b closed too: %v", err)
	}
	eventually(t, time.Second, "kicked conn forgotten", func() bool { return e.srv.Stats().Conns == 1 })
}

func TestSecondConnReplacesFirst(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	e.auth.Allow(1, a, b)
	first := e.dial(ta)
	cb := e.dial(tb)
	second := e.dial(ta)
	wantClosed(t, first, relay.CloseReplaced, time.Second)
	_ = cb.Send(a, []byte("to the new one"))
	mustRecv(t, second, b, "to the new one")
	if n := e.srv.Stats().Conns; n != 2 {
		t.Fatalf("conns %d", n)
	}
}

// A receiver that never reads fills its own queue (drop-tail); other pairs
// keep flowing and the sender is never blocked.
func TestSlowReceiverDoesNotStallOthers(t *testing.T) {
	e := newTenv(t, relay.Limits{QueueLen: 16}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	tc, c := e.node("c", 1)
	td, d := e.node("d", 1)
	e.auth.Allow(1, a, b)
	e.auth.Allow(1, c, d)
	ca := e.dial(ta)
	_ = e.raw(tb) // never reads
	cc, cd := e.dial(tc), e.dial(td)

	stop := make(chan struct{})
	flooded := make(chan error, 1)
	go func() {
		big := make([]byte, 60000)
		for i := 0; ; i++ {
			select {
			case <-stop:
				flooded <- nil
				return
			default:
			}
			if err := ca.Send(b, big); err != nil {
				flooded <- err
				return
			}
		}
	}()
	eventually(t, 10*time.Second, "b's queue overflows", func() bool { return e.srv.Stats().DropQueue > 0 })
	for i := range 20 {
		start := time.Now()
		msg := fmt.Sprint("ping ", i)
		_ = cc.Send(d, []byte(msg))
		mustRecv(t, cd, c, msg)
		if el := time.Since(start); el > time.Second {
			t.Fatalf("c→d took %v while b is stalled", el)
		}
	}
	close(stop)
	if err := <-flooded; err != nil {
		t.Fatalf("sender to a stalled receiver failed: %v", err)
	}
}

func TestOversizeFrame(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	tok, _ := e.node("a", 1)
	for name, msg := range map[string][]byte{
		"oversize": relay.AppendWSKey(nil, relay.OpBinary, make([]byte, relay.MaxMessage+1), &[4]byte{1, 2, 3, 4}),
		"text":     relay.AppendWSKey(nil, 0x1, []byte("hi"), &[4]byte{1, 2, 3, 4}),
		"unmasked": relay.AppendWSKey(nil, relay.OpBinary, relay.AppendFrame(nil, relay.FramePing, []byte("12345678")), nil),
		"bad len":  relay.AppendWSKey(nil, relay.OpBinary, []byte{relay.FramePing, 0, 9, 1, 2, 3, 4, 5, 6, 7, 8}, &[4]byte{1, 2, 3, 4}),
		"short send": relay.AppendWSKey(nil, relay.OpBinary, relay.AppendFrame(nil, relay.FrameSend, []byte("short")),
			&[4]byte{1, 2, 3, 4}),
		"unknown type": relay.AppendWSKey(nil, relay.OpBinary, []byte{9, 0, 0}, &[4]byte{1, 2, 3, 4}),
	} {
		r := e.raw(tok)
		if _, err := r.nc.Write(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := r.closedBy(2 * time.Second); err != nil {
			t.Fatalf("%s: connection not closed: %v", name, err)
		}
	}
	// The largest legal frame goes through.
	ta, a := e.node("big", 1)
	tb, b := e.node("bob", 1)
	e.auth.Allow(1, a, b)
	ca, cb := e.dial(ta), e.dial(tb)
	pkt := bytes.Repeat([]byte{7}, relay.MaxPayload-32)
	if err := ca.Send(b, pkt); err != nil {
		t.Fatal(err)
	}
	if _, got, ok, err := recv(cb, 3*time.Second); !ok || !bytes.Equal(got, pkt) {
		t.Fatalf("max-size packet: ok=%v err=%v", ok, err)
	}
	if err := ca.Send(b, append(pkt, 0)); err == nil {
		t.Fatal("Send accepted an oversize packet")
	}
}

func TestWebSocketControlFrames(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	tok, _ := e.node("a", 1)
	r := e.raw(tok)
	r.writeMsg(relay.OpPing, []byte("hey"))
	_ = r.nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	op, m, err := relay.ReadWS(r.br, false, nil)
	if err != nil || op != relay.OpPong || string(m) != "hey" {
		t.Fatalf("want pong \"hey\", got %d %q %v", op, m, err)
	}
	r.writeMsg(relay.OpClose, []byte{0x03, 0xe8})
	if _, err := r.closedBy(2 * time.Second); err != nil {
		t.Fatal(err)
	}
}

// The control server offers h2 over TLS; Dial must still get its upgrade
// (HTTP/1.1), with a pinned client and with the default h2-capable one.
func TestH2TLSUpgrade(t *testing.T) {
	auth := relaytest.NewAuth()
	var a, b [32]byte
	a[0], b[0] = 1, 2
	auth.AddNode("ta", relay.Identity{NodeID: "a", NetPK: 1, WGKey: a})
	auth.AddNode("tb", relay.Identity{NodeID: "b", NetPK: 1, WGKey: b})
	auth.Allow(1, a, b)
	srv := relay.NewServer(auth, relay.Limits{}, clock.Real(), t.Logf)
	hs := httptest.NewUnstartedServer(srv)
	hs.EnableHTTP2 = true
	hs.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	hs.StartTLS()
	defer hs.Close()
	defer srv.Close()
	resp, err := hs.Client().Get(hs.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("server does not offer h2: %s", resp.Proto)
	}
	ctx := context.Background()
	ca, err := relay.Dial(ctx, hs.Client(), hs.URL+"/v1/relay", "ta")
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	cb, err := relay.Dial(ctx, &http.Client{Transport: hs.Client().Transport, Timeout: time.Millisecond}, hs.URL+"/v1/relay", "tb")
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	time.Sleep(20 * time.Millisecond) // past the client Timeout, which must not apply
	_ = ca.Send(b, []byte("over tls"))
	mustRecv(t, cb, a, "over tls")
}

func TestDialErrors(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "http://example.invalid/v1/relay", http.StatusFound)
		case "/bad-accept":
			c, rw, _ := http.NewResponseController(w).Hijack()
			defer c.Close()
			fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Accept: nope\r\nSec-WebSocket-Protocol: relnet-relay.v1\r\n\r\n")
			rw.Flush()
		default:
			http.Error(w, "nope", http.StatusServiceUnavailable)
		}
	}))
	defer hs.Close()
	for _, path := range []string{"/redirect", "/bad-accept", "/v1/relay"} {
		_, err := relay.Dial(context.Background(), nil, hs.URL+path, "rln_x")
		if err == nil || errors.Is(err, relay.ErrUnauthorized) {
			t.Fatalf("%s: %v", path, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := relay.Dial(ctx, nil, hs.URL, "rln_x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dial: %v", err)
	}
}

// Dial's ctx only bounds the handshake: canceling it later leaves the
// connection up.
func TestDialContextOnlyBoundsHandshake(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	e.auth.Allow(1, a, b)
	ctx, cancel := context.WithCancel(context.Background())
	ca, err := relay.Dial(ctx, nil, e.url, ta)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	cancel()
	cb := e.dial(tb)
	time.Sleep(20 * time.Millisecond)
	_ = cb.Send(a, []byte("still here"))
	mustRecv(t, ca, b, "still here")
}

func TestShutdownClosesHijacked(t *testing.T) {
	auth := relaytest.NewAuth()
	var a [32]byte
	a[0] = 1
	auth.AddNode("ta", relay.Identity{NodeID: "a", NetPK: 1, WGKey: a})
	srv := relay.NewServer(auth, relay.Limits{}, clock.Real(), t.Logf)
	hs := httptest.NewServer(srv)
	defer hs.Close()
	ca, err := relay.Dial(context.Background(), nil, hs.URL, "ta")
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	// http.Server.Shutdown leaves hijacked connections alone...
	hs.Config.Shutdown(context.Background())
	if _, _, _, err := recv(ca, 100*time.Millisecond); err != nil {
		t.Fatalf("closed by http.Server.Shutdown: %v", err)
	}
	// ...the relay's Close does not.
	done := make(chan struct{})
	go func() {
		srv.Close()
		close(done)
	}()
	wantClosed(t, ca, relay.CloseShutdown, time.Second)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}
	if srv.Stats().Conns != 0 {
		t.Fatal("connections left after Close")
	}
}

func TestMaxConns(t *testing.T) {
	e := newTenv(t, relay.Limits{MaxConns: 2}, nil)
	ta, _ := e.node("a", 1)
	tb, _ := e.node("b", 1)
	tc, _ := e.node("c", 1)
	e.dial(ta)
	e.dial(tb)
	_, resp := e.rawUpgrade(tc, nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("third node: %s", resp.Status)
	}
	var pb struct{ Code string }
	if err := json.NewDecoder(resp.Body).Decode(&pb); err != nil || pb.Code != "relay_full" ||
		resp.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("third node: %s code=%q (%v)", resp.Header.Get("Content-Type"), pb.Code, err)
	}
	e.dial(ta) // a replacing its own connection is fine
}

func TestRateLimits(t *testing.T) {
	clk := fake.New(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	e := newTenv(t, relay.Limits{RatePerNode: 1000, Burst: 2000, MaxRate: 2500}, clk)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	tc, c := e.node("c", 1)
	e.auth.Allow(1, a, b)
	e.auth.Allow(1, c, b)
	ca, cb, cc := e.dial(ta), e.dial(tb), e.dial(tc)
	kb := strings.Repeat("x", 1000)
	for range 3 { // burst 2000: two pass, one dropped
		_ = ca.Send(b, []byte(kb))
	}
	mustRecv(t, cb, a, kb)
	mustRecv(t, cb, a, kb)
	eventually(t, time.Second, "per-node drop", func() bool { return e.srv.Stats().DropRate == 1 })
	mustNotRecv(t, cb, 100*time.Millisecond)
	// Global bucket (2500): 500 left; c's own bucket is full but the relay is not.
	_ = cc.Send(b, []byte(kb))
	eventually(t, time.Second, "global drop", func() bool { return e.srv.Stats().DropRate == 2 })
	_ = cc.Send(b, []byte(kb[:500]))
	mustRecv(t, cb, c, kb[:500])
	// Time refills.
	clk.Advance(time.Second)
	_ = ca.Send(b, []byte(kb))
	mustRecv(t, cb, a, kb)
}

func TestIdleAndPing(t *testing.T) {
	clk := fake.New(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	e := newTenv(t, relay.Limits{}, clk)
	ta, _ := e.node("a", 1)
	tb, _ := e.node("b", 1)

	// A silent raw client gets pings every 30 s and is closed after 2 min.
	r := e.raw(ta)
	if !clk.BlockUntil(1, 2*time.Second) {
		t.Fatal("no timer armed")
	}
	clk.Advance(30 * time.Second)
	typ, p, err := r.next(2 * time.Second)
	if err != nil || typ != relay.FramePing || len(p) != 8 {
		t.Fatalf("want ping, got %d %x %v", typ, p, err)
	}
	// Dial's client answers pings: it survives where the raw one dies.
	cb := e.dial(tb)
	for range 3 {
		if !clk.BlockUntil(2, 2*time.Second) {
			t.Fatal("timers not armed")
		}
		clk.Advance(30 * time.Second)
		time.Sleep(50 * time.Millisecond) // let b's pong arrive
	}
	if reason, err := r.closedBy(2 * time.Second); err != nil || reason != relay.CloseIdle {
		t.Fatalf("silent client: reason %d, %v", reason, err)
	}
	if _, _, _, err := recv(cb, 100*time.Millisecond); err != nil {
		t.Fatalf("answering client closed: %v", err)
	}
}

// 1000 idle connections, then all closed: no goroutine is left behind.
func TestManyIdleConnsNoLeak(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	e := newTenv(t, relay.Limits{}, nil)
	before := runtime.NumGoroutine()
	const n = 1000
	conns := make([]relay.Conn, n)
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		tok, _ := e.node(fmt.Sprint("n", i), 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := relay.Dial(context.Background(), nil, e.url, tok)
			conns[i] = c
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, 5*time.Second, "all registered", func() bool { return e.srv.Stats().Conns == n })
	t.Logf("%d goroutines with %d connections", runtime.NumGoroutine(), n)
	for _, c := range conns {
		c.Close()
	}
	eventually(t, 10*time.Second, "goroutines back", func() bool {
		return e.srv.Stats().Conns == 0 && runtime.NumGoroutine() <= before+10
	})
}

package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
)

// M5 F0: Deps.Bypass reaches the HTTP client (control API and relay) and
// pathbind's UDP socket (WireGuard, STUN, probes).
func TestBypassAppliedToSockets(t *testing.T) {
	var tcp, udp atomic.Int64
	bypass := func(network, address string, c syscall.RawConn) error {
		switch network {
		case "tcp", "tcp4", "tcp6":
			tcp.Add(1)
		case "udp", "udp4", "udp6":
			udp.Add(1)
		}
		return nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	orig := &http.Client{}
	hc := bypassHTTP(orig, bypass, newCtrlAddrs("http://127.0.0.1:1", bypass))
	if hc == orig || orig.Transport != nil {
		t.Fatal("bypassHTTP changed the original client")
	}
	resp, err := hc.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if tcp.Load() == 0 {
		t.Fatal("HTTP dial without bypass")
	}
	pc, err := bypassListen(bypass)(0)
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	if udp.Load() == 0 {
		t.Fatal("UDP socket without bypass")
	}
}

// Q31: an M4 control refuses the M5 fields with 400 invalid_request; the
// agent retries without them. Other errors are not mistaken for it.
func TestOlderControl(t *testing.T) {
	m4 := &cc.Error{Status: 400, Code: "invalid_request", Detail: `invalid JSON body: json: unknown field "capabilities"`}
	if !olderControl(m4) || olderControl(&cc.Error{Status: 400, Code: "invalid_request", Detail: "trailing data"}) ||
		olderControl(&cc.Error{Status: 401, Code: "auth_key_invalid"}) || olderControl(nil) {
		t.Fatal("olderControl")
	}
}

// The control's host is resolved and kept: when the resolver stops
// answering (a dead exit node with -exit-node-strict), the agent dials the
// last good addresses; TLS and Host still use the name.
func TestCtrlAddrsKeepsLastGood(t *testing.T) {
	var host atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { host.Store(r.Host) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := newCtrlAddrs("http://control.test:"+port, nil)
	var fail atomic.Bool
	c.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if fail.Load() {
			return nil, errors.New("resolver down")
		}
		return fakeDNS(ctx, "control.test", "127.0.0.1")
	}}
	hc := bypassHTTP(nil, func(string, string, syscall.RawConn) error { return nil }, c)
	for i, down := range []bool{false, true} {
		fail.Store(down)
		resp, err := hc.Get("http://control.test:" + port + "/")
		if err != nil {
			t.Fatalf("round %d (resolver down %v): %v", i, down, err)
		}
		resp.Body.Close()
		if h, _ := host.Load().(string); h != "control.test:"+port {
			t.Fatalf("Host %q", h)
		}
	}
	if got := c.addrs(); len(got) != 1 || got[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("kept %v", got)
	}
	// Never resolved and no resolver: an error, not a hang.
	c2 := newCtrlAddrs("http://other.test", nil)
	c2.resolver = c.resolver
	if _, err := c2.lookup(context.Background()); err == nil {
		t.Fatal("lookup with the resolver down and nothing kept")
	}
	// An IP in the URL is known from the start.
	if got := newCtrlAddrs("https://192.0.2.7:7070", nil).addrs(); len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.7") {
		t.Fatalf("literal %v", got)
	}
}

// fakeDNS answers one A query for name over an in-memory connection.
func fakeDNS(ctx context.Context, name, ip string) (net.Conn, error) {
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		var lenb [2]byte
		buf := make([]byte, 512)
		for {
			// The Go resolver over a "udp" net.Conn from Dial sends raw
			// messages; over net.Pipe it treats it as a stream (TCP): 2-byte
			// length prefix.
			if _, err := io.ReadFull(srv, lenb[:]); err != nil {
				return
			}
			n := int(lenb[0])<<8 | int(lenb[1])
			if _, err := io.ReadFull(srv, buf[:n]); err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				return
			}
			q, err := p.Question()
			if err != nil {
				return
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true})
			b.EnableCompression()
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if q.Type == dnsmessage.TypeA && strings.TrimSuffix(q.Name.String(), ".") == name {
				a := netip.MustParseAddr(ip).As4()
				_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a})
			}
			msg, _ := b.Finish()
			out := append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...)
			if _, err := srv.Write(out); err != nil {
				return
			}
		}
	}()
	return cli, nil
}

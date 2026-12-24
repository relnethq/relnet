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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
)

// M4 F0 (H15): the agent's credential can change while the netmap poll,
// PATCH /v1/self and relay dials run; every later request, relay dials
// included, uses the new one. Run with -race.
func TestM4TokenSwapWhileRunning(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	var relayAuth sync.Map
	s.handle("GET /v1/relay", func(w http.ResponseWriter, r *http.Request) {
		relayAuth.Store(r.Header.Get("Authorization"), true)
		w.WriteHeader(http.StatusUnauthorized) // the dial fails; only the credential matters here
	})
	s.setMap(travMap(1))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", NoLANEndpoints: true}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "dataplane built", func() bool { return n.dataplaneConfig() != nil })
	tr := n.dataplaneConfig().Traversal
	if tr == nil || tr.Relay == nil {
		t.Fatal("no NAT traversal")
	}

	ctx := context.Background()
	if _, err := tr.Relay(ctx); err == nil {
		t.Fatal("relay dial succeeded against a 401")
	}
	// Dial the relay, PATCH and swap the token concurrently.
	var wg sync.WaitGroup
	var stop atomic.Bool
	for range 4 {
		wg.Go(func() {
			for !stop.Load() {
				if c, err := tr.Relay(ctx); err == nil {
					c.Close()
				}
				_, _ = n.client.PatchSelf(ctx, cc.SelfUpdate{})
			}
		})
	}
	for i := range 50 {
		n.client.SetToken("rln_swap" + string(rune('a'+i%26)))
	}
	n.client.SetToken("rln_rotated")
	stop.Store(true)
	wg.Wait()

	if _, err := tr.Relay(ctx); err == nil {
		t.Fatal("relay dial succeeded against a 401")
	}
	if _, ok := relayAuth.Load("Bearer rln_rotated"); !ok {
		t.Fatal("relay dial did not use the current node key")
	}
	if _, ok := relayAuth.Load("Bearer rln_stubnodekey"); !ok {
		t.Fatal("relay dial never used the original node key")
	}
	if got := n.client.CurrentToken(); got != "rln_rotated" {
		t.Fatalf("CurrentToken %q", got)
	}
	eventually(t, 5*time.Second, "netmap polled with the new key", func() bool { return s.lastAuth("GET /v1/self/netmap") == "rln_rotated" })
}

// M4 F0: the resolver hook runs after the interface is up (the mesh IP
// exists only then). D3 makes dnsStart call Deps.DNSListen on the mesh IP;
// until then the hook must at least be called in that order and DNS off by
// default must never call DNSListen.
func TestM4DNSOffByDefault(t *testing.T) {
	s := newStub(t)
	s.set(1)
	var called atomic.Bool
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch),
		withDNSListen(func(netip.AddrPort) (net.PacketConn, net.Listener, error) {
			called.Store(true)
			return nil, nil, errors.New("no")
		}))
	eventually(t, 2*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	if called.Load() {
		t.Fatal("DNSListen called with DNS off")
	}
	st, _, _ := ReadStatus(n.opts.StateDir)
	if st.DNS != nil {
		t.Fatalf("status dns %+v with DNS off", st.DNS)
	}
}

// M4 F0: a 403 key_expired never deletes the node's state (the agent waits
// for an admin to renew the key).
func TestM4KeyExpiredKeepsState(t *testing.T) {
	s := newStub(t)
	s.set(1)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}

	expired := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"status":403,"code":"key_expired","detail":"expired"}`)
	}))
	t.Cleanup(expired.Close)
	st := n.state()
	st.ControlURL = expired.URL
	if err := SaveState(n.opts.StateDir, st); err != nil {
		t.Fatal(err)
	}
	n2 := newNode(t, Options{ControlURL: expired.URL, StateDir: n.opts.StateDir}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "waiting for renewal", func() bool { return strings.Contains(n2.logs.String(), "key expired") })
	if err := n2.stop(); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if st, err := LoadState(n.opts.StateDir); err != nil || st == nil {
		t.Fatalf("state deleted after key_expired: %v", err)
	}
}

// With DNS on, the resolver binds the mesh IP only after the interface has
// it (dnsStart runs after Net.Up; before, the bind would fail with
// EADDRNOTAVAIL).
func TestM4DNSStartAfterNetUp(t *testing.T) {
	s := newStub(t)
	s.set(1)
	type call struct {
		addr netip.AddrPort
		up   bool
	}
	calls := make(chan call, 4)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto})
	netc := n.net // read by the agent goroutine: never through n after start
	n.start(fake.New(epoch),
		withDNSListen(func(a netip.AddrPort) (net.PacketConn, net.Listener, error) {
			i, ok := netc.Get(ifname)
			calls <- call{a, ok && i.Up}
			return nil, nil, errors.New("test: no sockets")
		}))
	eventually(t, 2*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	select {
	case c := <-calls:
		if !c.up {
			t.Fatal("DNSListen called before the interface was up")
		}
		if c.addr.Addr() != netip.MustParseAddr(stubSelfIP) {
			t.Fatalf("DNSListen on %s, want the mesh IP %s", c.addr, stubSelfIP)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dnsStart never called Deps.DNSListen")
	}
}

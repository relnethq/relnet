package pathbind

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"relnet/internal/netsim"
	"relnet/internal/relay/relaytest"
)

// M6 stream X (X3, Q21, SP11): Bind.Rebind after a network change.

// countingListen is the agent's Listen hook (bypassListen) on loopback:
// every call is a socket on which Bypass (IP_BOUND_IF) runs again.
func countingListen(calls *atomic.Int64) ListenFunc {
	return func(port uint16) (net.PacketConn, error) {
		calls.Add(1)
		return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	}
}

// Direct path, no relay (the exit-node case of Q22): Rebind opens a new
// socket through the hook (same port), forgets the paths and finds the
// direct one again; the TCP connection over WireGuard survives.
func TestMAC_RebindDirect(t *testing.T) {
	var calls atomic.Int64
	o := nodeOpts{probes: true, cfg: func(c *Config) { c.Listen = countingListen(&calls) }}
	a := newNode(t, "a", nil, nil, o)
	b := newNode(t, "b", nil, nil, o)
	pair(nil, a, b, []netip.AddrPort{netip.AddrPortFrom(loop4, a.port())}, []netip.AddrPort{netip.AddrPortFrom(loop4, b.port())})
	b.echoServer(7)
	c, _ := a.dial(b, 7, 10*time.Second)
	e := startEcho(c)
	time.Sleep(200 * time.Millisecond)
	before, port := calls.Load(), a.port()
	if err := a.bind.Rebind(); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("Listen calls %d → %d: the socket was not reopened through the hook", before, calls.Load())
	}
	if a.port() != port {
		t.Fatalf("port %d → %d", port, a.port())
	}
	eventually(t, 2*time.Second, "loop rebound", func() bool { return a.bind.rebinds.Load() == 1 })
	took := eventually(t, raceSlowdown(5*time.Second), "direct again", func() bool { return a.path(b.pub).Kind == "direct" })
	time.Sleep(300 * time.Millisecond)
	n, gap, err := e.finish()
	if err != nil {
		t.Fatalf("echo across rebind: %v", err)
	}
	t.Logf("direct again after %s; echoes=%d maxGap=%s", took, n, gap)
	if gap > raceSlowdown(5*time.Second) {
		t.Errorf("gap %s across rebind (Q21: < 5 s)", gap)
	}
}

// With a relay: Rebind closes the relay connection, which is redialed at
// once, and traffic keeps flowing.
func TestMAC_RebindRelay(t *testing.T) {
	in, hub := newInternet(), relaytest.NewHub()
	a := newNode(t, "a", behind(in, pubA, lanA, netsim.Symmetric), hub, nodeOpts{relay: true})
	b := newNode(t, "b", behind(in, pubB, lanB, netsim.Symmetric), hub, nodeOpts{relay: true})
	b.echoServer(8080)
	pair(hub, a, b, nil, nil)
	c, _ := a.dial(b, 8080, 10*time.Second)
	e := startEcho(c)
	time.Sleep(200 * time.Millisecond)
	dials := a.dials.Load()
	if err := a.bind.Rebind(); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "relay redialed", func() bool { return a.dials.Load() > dials })
	time.Sleep(500 * time.Millisecond)
	n, gap, err := e.finish()
	if err != nil {
		t.Fatalf("echo across rebind: %v", err)
	}
	t.Logf("echoes=%d maxGap=%s", n, gap)
	if gap > raceSlowdown(5*time.Second) {
		t.Errorf("gap %s across rebind (Q21: < 5 s)", gap)
	}
}

// The default StdNetBind (no Listen hook: not bound to an interface) is
// kept; Rebind before Open and after Shutdown is harmless.
func TestMAC_RebindAnyTime(t *testing.T) {
	b, err := newBind(Config{}, deps{})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Rebind(); err != nil {
		t.Fatalf("before Open: %v", err)
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := b.Rebind(); err != nil {
		t.Fatalf("StdNetBind: %v", err)
	}
	_ = b.Shutdown()
	if err := b.Rebind(); err != nil {
		t.Fatalf("after Shutdown: %v", err)
	}
}

// pcTransport: a rebind that cannot open a socket leaves the receive
// function waiting (not failing: wireguard-go would stop reading for
// good); the next rebind resumes it; Close ends it.
func TestMAC_TransportRebindFailure(t *testing.T) {
	var fail atomic.Bool
	var calls atomic.Int64
	ok := countingListen(&calls)
	tr := &pcTransport{listen: func(port uint16) (net.PacketConn, error) {
		if fail.Load() {
			return nil, errors.New("no network")
		}
		return ok(port)
	}}
	fns, port, err := tr.open(0)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 4)
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, 100)}, []int{0}, []conn.Endpoint{nil}
		for {
			_, err := fns[0](bufs, sizes, eps)
			got <- err
			if err != nil {
				return
			}
		}
	}()
	fail.Store(true)
	if _, err := tr.rebind(port); err == nil {
		t.Fatal("rebind without network succeeded")
	}
	select {
	case err := <-got:
		t.Fatalf("receive returned %v while waiting for a socket", err)
	case <-time.After(100 * time.Millisecond):
	}
	fail.Store(false)
	p2, err := tr.rebind(port)
	if err != nil {
		t.Fatal(err)
	}
	snd, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(p2)))
	if err != nil {
		t.Fatal(err)
	}
	defer snd.Close()
	if _, err := snd.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("receive on the new socket: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nothing received on the new socket")
	}
	if err := tr.close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("after close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("receive still blocked after close")
	}
	if _, err := tr.rebind(p2); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("rebind after close: %v", err)
	}
}

func itoa(p uint16) string {
	return netip.AddrPortFrom(netip.IPv4Unspecified(), p).String()[len("0.0.0.0:"):]
}

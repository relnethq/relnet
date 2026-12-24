package agent

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/relay"
)

// Stream K (M8 K2, spike SP2 §7.5): how long a pair stays without a
// session when one of its agents restarts (an update, for instance).

// krLoseInit loses the first n WireGuard handshake initiations the node
// sends through the relay.
type krLoseInit struct {
	relay.Conn
	n *atomic.Int32
}

func (c krLoseInit) Send(dst [32]byte, pkt []byte) error {
	if len(pkt) == 148 && pkt[0] == 1 && c.n.Add(-1) >= 0 {
		return nil
	}
	return c.Conn.Send(dst, pkt)
}

// krPinger sends a UDP packet from → to every 50 ms; krServe answers.
func krPinger(t *testing.T, from *krAgent, to netip.Addr) (last *atomic.Int64) {
	t.Helper()
	tnet, _ := from.net()
	pc, err := tnet.DialUDP(nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(to, 7)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	last = &atomic.Int64{}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				_, _ = pc.Write([]byte("ping"))
			}
		}
	}()
	go func() {
		var b [64]byte
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := pc.Read(b[:]); err != nil {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			last.Store(time.Now().UnixNano())
		}
	}()
	return last
}

// krEcho answers UDP port 7 on a.
func krEcho(t *testing.T, a *krAgent) {
	t.Helper()
	tnet, _ := a.net()
	pc, err := tnet.ListenUDP(&net.UDPAddr{Port: 7})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		var b [64]byte
		for {
			n, from, err := pc.ReadFrom(b[:])
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(b[:n], from)
		}
	}()
}

// krAgentPubKey is a's public key as comparable bytes.
func krAgentPubKey(t *testing.T, a *krAgent) string {
	t.Helper()
	k, err := parseKey(krAgentPub(t, a))
	if err != nil {
		t.Fatal(err)
	}
	return string(k[:])
}

// krRestart restarts a while b pings it and returns how long after a's
// dataplane was back the ping answered. lose = a's initiations the relay
// loses after the restart.
func krRestart(t *testing.T, force string, low bool, lose int32) time.Duration {
	l := krNewLab(t)
	l.c.network("lab")
	key := l.c.authKey("lab", cc.AuthKeyCreate{Reusable: true})
	dir := filepath.Join(t.TempDir(), "state")
	a := l.upWith("a", key, force, dir, nil)
	b := l.up("b", key, force)
	// The order of the keys decides who starts handshakes (wg.deferKeepalives):
	// the end with the key asked for is the one that restarts.
	if (krAgentPubKey(t, a) < krAgentPubKey(t, b)) != low {
		a, b, dir = b, a, b.dir
	}
	krEcho(t, a)
	_, aIP := a.net()
	last := krPinger(t, b, aIP)
	eventually(t, 20*time.Second, "ping before the restart", func() bool { return last.Load() != 0 })
	time.Sleep(500 * time.Millisecond)
	a.stop()
	var n atomic.Int32
	n.Store(lose)
	a = l.upWith(a.name, key, force, dir, func(c relay.Conn) relay.Conn { return krLoseInit{c, &n} })
	start := time.Now()
	krEcho(t, a)
	for last.Load() < start.UnixNano() {
		if time.Since(start) > 20*time.Second {
			t.Fatal("no ping in 20s")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if lose > 0 && n.Load() > 0 {
		t.Fatalf("the agent only sent %d initiations through the relay", lose-n.Load())
	}
	return time.Since(start)
}

func TestRKY_RestartHandshake(t *testing.T) {
	krSkipTimings(t)
	for _, tc := range []struct {
		force string
		low   bool
		lose  int32
	}{{"", true, 0}, {"", false, 0}, {"relay", true, 0}, {"relay", false, 0}, {"relay", true, 1}, {"relay", false, 1}, {"relay", true, 2}} {
		t.Run(fmt.Sprintf("force=%s low=%v lose=%d", tc.force, tc.low, tc.lose), func(t *testing.T) {
			t.Parallel()
			d := krRestart(t, tc.force, tc.low, tc.lose)
			t.Logf("back after %s", d.Round(time.Millisecond))
			if d > 3500*time.Millisecond {
				t.Errorf("the pair was back %s after the restart, want < 3.5s (before WireGuard's 5s retry)", d)
			}
		})
	}
}

// Both ends start at once (a power cut, a fresh lab): both restart their
// handshakes, and must not keep throwing away each other's session.
func TestRKY_BothStartAtOnce(t *testing.T) {
	krSkipTimings(t)
	for _, force := range []string{"", "relay"} {
		for i := range 4 {
			t.Run(fmt.Sprintf("force=%s/%d", force, i), func(t *testing.T) {
				t.Parallel()
				l := krNewLab(t)
				l.c.network("lab")
				key := l.c.authKey("lab", cc.AuthKeyCreate{Reusable: true})
				// Registered before, so both have the other in their first map.
				dirs := [2]string{}
				for i, n := range []string{"a", "b"} {
					x := l.up(n, key, force)
					dirs[i] = x.dir
					x.stop()
				}
				a, b := l.upWith("a", key, force, dirs[0], nil), l.upWith("b", key, force, dirs[1], nil)
				start := time.Now()
				krEcho(t, a)
				_, aIP := a.net()
				last := krPinger(t, b, aIP)
				eventually(t, 20*time.Second, "ping", func() bool { return last.Load() != 0 })
				d := time.Since(start)
				// And it stays: no bounce of a pair that has its session.
				time.Sleep(3 * time.Second)
				if quiet := time.Since(time.Unix(0, last.Load())); quiet > time.Second {
					t.Errorf("the pair went silent %s after it came up", quiet)
				}
				t.Logf("back after %s", d.Round(time.Millisecond))
				if d > 3500*time.Millisecond {
					t.Errorf("the pair came up %s after both started, want < 3.5s", d)
				}
			})
		}
	}
}

func krSkipTimings(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("real WireGuard over netsim; slow")
	}
	if krRace() { // as TestKR_RotationHiccup
		t.Skip("timings under -race are meaningless; netstack's Close races with in-flight traffic")
	}
}

// krSlowConn delays what the node sends through the relay, in order.
type krSlowConn struct {
	relay.Conn
	q chan krSlowPkt
}

type krSlowPkt struct {
	dst [32]byte
	pkt []byte
	at  time.Time
}

func krSlow(c relay.Conn, d time.Duration) relay.Conn {
	s := krSlowConn{c, make(chan krSlowPkt, 4096)}
	go func() {
		for p := range s.q { // the channel is never closed: ends with the test process
			time.Sleep(time.Until(p.at.Add(d)))
			_ = c.Send(p.dst, p.pkt)
		}
	}()
	return s
}

func (c krSlowConn) Send(dst [32]byte, pkt []byte) error {
	select {
	case c.q <- krSlowPkt{dst, append([]byte(nil), pkt...), time.Now()}:
	default:
	}
	return nil
}

// A slow path (1.4 s round trip): restarting the handshake again and again
// must not throw away the one whose answer is on its way.
func TestRKY_StartSlowPath(t *testing.T) {
	krSkipTimings(t)
	const oneWay = 700 * time.Millisecond
	slow := func(c relay.Conn) relay.Conn { return krSlow(c, oneWay) }
	for i := range 4 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			l := krNewLab(t)
			l.c.network("lab")
			key := l.c.authKey("lab", cc.AuthKeyCreate{Reusable: true})
			dirs := [2]string{}
			for i, n := range []string{"a", "b"} {
				x := l.up(n, key, "relay")
				dirs[i] = x.dir
				x.stop()
			}
			a, b := l.upWith("a", key, "relay", dirs[0], slow), l.upWith("b", key, "relay", dirs[1], slow)
			start := time.Now()
			krEcho(t, a)
			_, aIP := a.net()
			last := krPinger(t, b, aIP)
			eventually(t, 30*time.Second, "ping", func() bool { return last.Load() != 0 })
			d := time.Since(start)
			t.Logf("back after %s", d.Round(time.Millisecond))
			if d > 8*time.Second {
				t.Errorf("the pair came up after %s, want < 8s on a 1.4s path", d)
			}
		})
	}
}

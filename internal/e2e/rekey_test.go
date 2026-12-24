package e2e

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"relnet/internal/netsim"
)

// M8 SP5 (spike): the same rotation over the relay
// as TestM4bRotateRelay, measured with UDP echoes next to the TCP ones.
// UDP has no retransmission timer, so its gap is what relnet itself is
// down for; the TCP gap adds the RTO of the test nodes' gVisor stack. It
// only measures (log lines "SP5 ..."); opt-in with RELNET_SPIKE_SP5=1.

// udpEcho sends a sequence number from → to every 20 ms and records when
// each echo arrives.
type udpEcho struct {
	mu   sync.Mutex
	at   []time.Time
	stop func()
}

func startUDPEcho(t *testing.T, from, to *m4node, port uint16) *udpEcho {
	t.Helper()
	pc, err := from.tnet.DialUDP(nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(to.IP(), port)))
	if err != nil {
		t.Fatalf("udp %s → %s: %v", from.name, to.name, err)
	}
	u := &udpEcho{}
	done := make(chan struct{})
	u.stop = sync.OnceFunc(func() { close(done); pc.Close() })
	t.Cleanup(u.stop)
	go func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for seq := uint64(1); ; seq++ {
			select {
			case <-done:
				return
			case <-tick.C:
				_, _ = pc.Write(binary.BigEndian.AppendUint64(nil, seq))
			}
		}
	}()
	go func() {
		var b [64]byte
		for {
			if _, err := pc.Read(b[:]); err != nil {
				select {
				case <-done:
					return
				case <-time.After(time.Millisecond):
					continue
				}
			}
			u.mu.Lock()
			u.at = append(u.at, time.Now())
			u.mu.Unlock()
		}
	}()
	return u
}

// gap is the longest silence since start, up to now included.
func (u *udpEcho) gap(start time.Time) (longest time.Duration, end time.Time) {
	u.mu.Lock()
	at := append(slices.Clone(u.at), time.Now())
	u.mu.Unlock()
	last := start
	for _, x := range at {
		if x.Before(start) {
			continue
		}
		if g := x.Sub(last); g > longest {
			longest, end = g, x
		}
		last = x
	}
	return longest, end
}

func TestSpikeSP5RotateGap(t *testing.T) {
	if os.Getenv("RELNET_SPIKE_SP5") == "" {
		t.Skip("measurement: set RELNET_SPIKE_SP5=1")
	}
	m := newM4(t, m4Relay)
	m.network("lab", "open")
	key := m.authKey("lab")
	a := m.up4Behind("a", key, netsim.Symmetric, m4Opts{})
	b := m.up4Behind("b", key, netsim.Symmetric, m4Opts{})
	c := m.up4Behind("c", key, netsim.Symmetric, m4Opts{})

	a.listen(5432)
	tcp := []*tcpStream{startStream(t, "b → a", b.connect(a.node, 5432)), startStream(t, "c → a", c.connect(a.node, 5432))}
	srv, err := a.tnet.ListenUDP(&net.UDPAddr{Port: 5433})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		var buf [64]byte
		for {
			n, from, err := srv.ReadFrom(buf[:])
			if err != nil {
				return
			}
			_, _ = srv.WriteTo(buf[:n], from)
		}
	}()
	udp := []*udpEcho{startUDPEcho(t, b, a, 5433), startUDPEcho(t, c, a, 5433)}
	for _, s := range tcp {
		s.waitFlowing(t, 10, convergeTimeout)
	}
	time.Sleep(2 * time.Second) // settled
	for _, s := range tcp {
		s.resetGap()
	}
	start := time.Now()
	before := m.apiNode("lab", "a")
	if _, err := m.admin.RotateNode(context.Background(), "lab", before.ID); err != nil {
		t.Fatal(err)
	}
	m.waitRotated("lab", "a", before.PublicKey, convergeTimeout)
	rotated := time.Now()
	time.Sleep(30 * time.Second)
	for i, name := range []string{"b", "c"} {
		g, end := udp[i].gap(start)
		tg := tcp[i]
		tg.mu.Lock()
		silent := max(tg.maxGap, time.Since(tg.last))
		tg.mu.Unlock()
		t.Logf("SP5 %s udp_gap_ms=%d tcp_gap_ms=%d udp_back_after_commit_ms=%d", name,
			g.Milliseconds(), silent.Milliseconds(), end.Sub(rotated).Milliseconds())
	}
}

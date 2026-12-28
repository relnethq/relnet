package pathbind

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"relnet/internal/netsim"
	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
)

// slowConn delays every relay send by d (one-way relay latency).
type slowConn struct {
	relay.Conn
	d time.Duration
}

func (c slowConn) Send(dst [32]byte, pkt []byte) error {
	pkt = append([]byte(nil), pkt...)
	time.AfterFunc(c.d, func() { _ = c.Conn.Send(dst, pkt) })
	return nil
}

// TestCrossedHandshake pairs fresh nodes and dials TCP at once, so both
// ends initiate (keepalive on one end, the first data packet on the
// other), over a relay with 20 ms one-way latency; with and without the
// Bind's arbitration of crossed initiations (handshake.go). Without it a
// share of the pairs waits for WireGuard's 5 s retransmit.
func TestCrossedHandshake(t *testing.T) {
	skipTimingOnMacRace(t)
	const runs = 6
	modes := []bool{true}
	if !testing.Short() && !raceEnabled {
		modes = []bool{false, true} // the baseline is slow: informative only
	}
	for _, arbitrate := range modes {
		slow, worst := 0, time.Duration(0)
		for range runs {
			in, hub := newInternet(), relaytest.NewHub()
			mk := func(name string, h *netsim.Host) *node {
				o := nodeOpts{relay: true}
				if !arbitrate {
					o.deps.self = &[32]byte{} // unknown own probe key: no arbitration
				}
				o.cfg = func(c *Config) {
					dial := c.Relay
					c.Relay = func(ctx context.Context) (relay.Conn, error) {
						rc, err := dial(ctx)
						if err != nil {
							return nil, err
						}
						return slowConn{rc, 20 * time.Millisecond}, nil
					}
				}
				return newNode(t, name, h, hub, o)
			}
			a := mk("a", behind(in, pubA, lanA, netsim.Symmetric))
			b := mk("b", behind(in, pubB, lanB, netsim.Symmetric))
			b.echoServer(8080)
			eventually(t, time.Second, "relay up", func() bool { return hub.Stats().Conns == 2 })
			pair(hub, a, b, nil, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			start := time.Now()
			c, err := a.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(b.mesh, 8080))
			took := time.Since(start)
			cancel()
			if err != nil {
				if arbitrate {
					t.Fatalf("dial: %v", err)
				}
			} else {
				c.Close()
			}
			worst = max(worst, took)
			if took > 2*time.Second {
				slow++
			}
		}
		t.Logf("arbitration=%v: %d/%d first connections waited for the 5 s retransmit (slowest %s)", arbitrate, slow, runs, worst.Round(time.Millisecond))
		if arbitrate && worst > raceSlowdown(2*time.Second) {
			t.Errorf("with arbitration the slowest first connection took %s", worst)
		}
	}
}

package pathbind

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// Informative: UDP throughput of the real socket (conn.StdNetBind, GSO/GRO
// on Linux) wrapped by the Bind (demux + attribution of a legacy peer)
// against wireguard-go's default bind, over loopback.
func BenchmarkUDP(b *testing.B) {
	b.Run("default", func(b *testing.B) {
		benchBind(b, conn.NewDefaultBind(), conn.NewDefaultBind(), nil)
	})
	b.Run("pathbind", func(b *testing.B) {
		tx, err := newBind(Config{}, deps{})
		if err != nil {
			b.Fatal(err)
		}
		rx, _ := newBind(Config{}, deps{})
		defer tx.Shutdown()
		defer rx.Shutdown()
		benchBind(b, tx, rx, func(txPort uint16) {
			rx.SetPeers([]PeerInfo{{Key: [32]byte{1}, Candidates: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), txPort)}}})
			for len(rx.attr.Load().legacy) == 0 {
				time.Sleep(time.Millisecond)
			}
		})
	})
}

func benchBind(b *testing.B, tx, rx conn.Bind, setup func(txPort uint16)) {
	_, txPort, err := tx.Open(0)
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Close()
	fns, rxPort, err := rx.Open(0)
	if err != nil {
		b.Fatal(err)
	}
	defer rx.Close()
	if setup != nil {
		setup(txPort)
	}
	var got atomic.Int64
	for _, fn := range fns {
		go func() {
			n := rx.BatchSize()
			bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			for {
				c, err := fn(bufs, sizes, eps)
				if err != nil {
					return
				}
				for _, s := range sizes[:c] {
					if s > 0 {
						got.Add(1)
					}
				}
			}
		}()
	}
	ep, _ := tx.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), rxPort).String())
	batch := tx.BatchSize()
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, 1400)
		bufs[i][0] = 4 // WireGuard data
	}
	b.SetBytes(int64(1400 * batch))
	b.ResetTimer()
	start := time.Now()
	for range b.N {
		if err := tx.Send(bufs, ep); err != nil {
			b.Fatal(err)
		}
	}
	for last, idle := got.Load(), 0; idle < 20 && got.Load() < int64(b.N*batch); idle++ {
		time.Sleep(5 * time.Millisecond)
		if n := got.Load(); n != last {
			last, idle = n, 0
		}
	}
	b.ReportMetric(float64(got.Load())/time.Since(start).Seconds(), "rxpkt/s")
}

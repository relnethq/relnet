package pathbind

import (
	"bytes"
	"time"
)

// initWindow is how long a handshake initiation counts as in flight: one
// sent to a peer, or one accepted from it.
const initWindow = time.Second

// WireGuard handshake initiation (message type 1).
func isInitiation(b []byte) bool { return isWG(b) && b[0] == 1 }

// Crossed handshakes. When both ends of a pair initiate at once (WireGuard
// does on the first packet to send, and relay round trips widen the
// window), each consumes the other's initiation, both discard the
// responses and the pair stays without a session until the 5 s retransmit
// (spike SP1; wg.deferKeepalives only covers the keepalive-started case).
// The end with the lower probe key ("winner") keeps only one handshake in
// flight per peer: it drops an initiation from the peer while its own is
// in flight (the peer answers ours), and does not send its own while the
// peer's is in flight (it answers the peer's). The other end behaves as
// plain WireGuard. Only for probe-capable peers, and only when the Bind
// knows its own probe key.

// winner reports whether this end arbitrates crossed handshakes with p.
func (b *bind) winner(p *peer) bool {
	if !b.tieBreak {
		return false
	}
	pi := p.info.Load()
	return pi.Probe != nil && bytes.Compare(b.self[:], pi.Probe[:]) < 0
}

func recent(t int64) bool {
	return t != 0 && time.Now().UnixNano()-t < int64(initWindow)
}

// outgoing filters bufs to p: it records our initiations and, on the
// winning end, drops them while the peer's initiation is in flight.
func (b *bind) outgoing(p *peer, bufs [][]byte) [][]byte {
	for i, buf := range bufs {
		if !isInitiation(buf) {
			continue
		}
		if b.winner(p) && recent(p.initIn.Load()) {
			b.stats.dropCrossed.Add(1)
			out := append(bufs[:i:i], bufs[i+1:]...)
			return b.outgoing(p, out)
		}
		p.initOut.Store(time.Now().UnixNano())
	}
	return bufs
}

// dropCrossed reports whether pkt from p must be dropped: an initiation
// arriving at the winning end while its own is in flight. Accepted
// initiations are recorded.
func (b *bind) dropCrossed(p *peer, pkt []byte) bool {
	if !isInitiation(pkt) {
		return false
	}
	if b.winner(p) && recent(p.initOut.Load()) {
		b.stats.dropCrossed.Add(1)
		return true
	}
	p.initIn.Store(time.Now().UnixNano())
	return false
}

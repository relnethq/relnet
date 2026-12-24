package pathbind

import "testing"

func TestArbitration(t *testing.T) {
	lo, hi := [32]byte{1}, [32]byte{2}
	mk := func(self, peerProbe [32]byte) (*bind, *peer) {
		b := &bind{self: self, tieBreak: true}
		p := &peer{}
		p.info.Store(&PeerInfo{Probe: &peerProbe})
		return b, p
	}
	data := []byte{4, 0, 0, 0, 9}

	// Winner, own initiation in flight: the peer's is dropped.
	w, p := mk(lo, hi)
	if out := w.outgoing(p, [][]byte{wgInit(), data}); len(out) != 2 {
		t.Fatalf("winner's first initiation filtered: %d", len(out))
	}
	if !w.dropCrossed(p, wgInit()) || w.dropCrossed(p, data) {
		t.Fatal("winner must drop the crossing initiation and only it")
	}
	// Winner, the peer's initiation accepted first: its own is not sent.
	w, p = mk(lo, hi)
	if w.dropCrossed(p, wgInit()) {
		t.Fatal("dropped an initiation with none of ours in flight")
	}
	out := w.outgoing(p, [][]byte{wgInit(), data, wgInit()})
	if len(out) != 1 || out[0][0] != 4 {
		t.Fatalf("winner sent its own initiation over the peer's: %v", out)
	}
	// Loser: plain WireGuard both ways.
	l, p := mk(hi, lo)
	l.outgoing(p, [][]byte{wgInit()})
	if l.dropCrossed(p, wgInit()) || len(l.outgoing(p, [][]byte{wgInit()})) != 1 {
		t.Fatal("loser filtered")
	}
	// Legacy peer and unknown own key: never.
	w, p = mk(lo, hi)
	p.info.Store(&PeerInfo{})
	w.outgoing(p, [][]byte{wgInit()})
	if w.dropCrossed(p, wgInit()) {
		t.Fatal("legacy peer filtered")
	}
	w, p = mk(lo, hi)
	w.tieBreak = false
	w.outgoing(p, [][]byte{wgInit()})
	if w.dropCrossed(p, wgInit()) {
		t.Fatal("filtered without own probe key")
	}
}

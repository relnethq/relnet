package filter

import (
	"net/netip"
	"testing"
	"time"
)

// A peer allowed to one port cannot fill the flow table: self keeps opening
// connections and getting their replies, and so do the other peers.
func TestAuditA6_OnePeerCannotFillTheTable(t *testing.T) {
	e, clk := newTestEngine(t, Rule{Src: peerA, Ports: []uint16{22}}, Rule{Src: peerB, Ports: []uint16{22}})
	e.maxFlows = 800
	in := 0
	for p := uint16(1); p <= 2000; p++ {
		if e.inbound(tcp(peerA, self, p, 22, tcpSYN)) {
			in++
		}
	}
	if in != 100 {
		t.Fatalf("peerA opened %d flows, want an eighth of the table", in)
	}
	if !e.inbound(tcp(peerA, self, 1, 22, tcpACK)) {
		t.Fatal("a flow within the quota was cut")
	}
	if !e.inbound(tcp(peerB, self, 1, 22, tcpSYN)) {
		t.Fatal("peerB has no room")
	}
	e.outbound(tcp(self, peerB, 5000, 443, tcpSYN))
	if !e.inbound(tcp(peerB, self, 443, 5000, tcpSYN|tcpACK)) {
		t.Fatal("the reply to a connection of self was dropped")
	}
	clk.add(2 * time.Hour) // they expire and give their places back
	if !e.inbound(tcp(peerA, self, 3000, 22, tcpSYN)) {
		t.Fatal("peerA still over quota after its flows expired")
	}
	if e.nOthers != 1 || len(e.byPeer) != 1 {
		t.Fatalf("%d flows counted, by %d peers", e.nOthers, len(e.byPeer))
	}
}

// All the peers together leave a quarter of the table to self.
func TestAuditA6_ReserveForSelf(t *testing.T) {
	var rules []Rule
	var peers []netip.Addr
	for i := byte(1); i <= 10; i++ {
		peers = append(peers, netip.AddrFrom4([4]byte{100, 64, 9, i}))
		rules = append(rules, Rule{Src: peers[i-1], Ports: []uint16{22}})
	}
	e, _ := newTestEngine(t, rules...)
	e.maxFlows = 80
	for _, a := range peers {
		for p := uint16(1); p <= 20; p++ {
			e.inbound(tcp(a, self, p, 22, tcpSYN))
		}
	}
	if e.nOthers != 60 {
		t.Fatalf("peers hold %d of 80", e.nOthers)
	}
	for p := uint16(1); p <= 20; p++ {
		e.outbound(udp(self, peerA, p, 53))
		if !e.inbound(udp(peerA, self, 53, p)) {
			t.Fatalf("self's flow %d was not tracked", p)
		}
	}
}

// Over quota the packet is dropped, not let in untracked: self's UDP reply
// would become a flow of self's own, which revoking the rule does not cut.
func TestAuditA6_OverQuotaIsNotAnOwnFlow(t *testing.T) {
	e, _ := newTestEngine(t, Rule{Src: peerA, Ports: []uint16{53}})
	e.maxFlows = 8 // one per peer
	if !e.inbound(udp(peerA, self, 1, 53)) || e.inbound(udp(peerA, self, 2, 53)) {
		t.Fatal("quota not applied")
	}
	if err := e.Set(self, nil); err != nil {
		t.Fatal(err)
	}
	if e.inbound(udp(peerA, self, 1, 53)) {
		t.Fatal("flow survived its rule")
	}
}

// The counts follow every way a flow goes: a new identity, a lost IPv6, the
// end of forwarding.
func TestAuditA6_CountsFollowTheTable(t *testing.T) {
	dst := netip.MustParsePrefix("10.20.0.0/24")
	rules := []Rule{{Src: peerA, Ports: []uint16{22}}, {Src: peerA, Ports: []uint16{22}, Dst: dst}}
	e, _ := newTestEngine(t, rules...)
	if err := e.SetForward(ForwardConfig{On: true, Routes: []netip.Prefix{dst}}); err != nil {
		t.Fatal(err)
	}
	e.inbound(tcp(peerA, self, 1, 22, tcpSYN))
	if !e.inbound(tcp(peerA, netip.MustParseAddr("10.20.0.5"), 1, 22, tcpSYN)) || e.nOthers != 2 {
		t.Fatalf("%d flows counted, want 2", e.nOthers)
	}
	if err := e.SetForward(ForwardConfig{}); err != nil {
		t.Fatal(err)
	}
	if e.nOthers != 1 {
		t.Fatalf("%d flows counted without forwarding, want 1", e.nOthers)
	}
	if err := e.Set(netip.MustParseAddr("100.64.0.50"), nil); err != nil {
		t.Fatal(err)
	}
	if e.nOthers != 0 || len(e.byPeer) != 0 {
		t.Fatalf("%d flows counted after a new identity", e.nOthers)
	}
}

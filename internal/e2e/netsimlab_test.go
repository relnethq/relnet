package e2e

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"relnet/internal/netsim"
	"relnet/internal/stun"
)

// TestNetsimMatchesLinux documents that the netsim presets behave like the
// iptables rules of the root NAT lab (scripts/nat-lab.sh), by replaying on
// netsim the measurements of spike SP2 (scripts/spike-nat.sh, results in
// docs/PROTOCOL-M3.md §6) with the same addresses and ports:
//
//	netsim preset                  Linux router (nat-lab.sh)
//	PortRestricted (EIM+APDF)      MASQUERADE, inbound UDP to the router dropped
//	Symmetric (APDM+APDF)          MASQUERADE --random-fully
//	BlockUDP                       MASQUERADE + FORWARD -p udp -j DROP
//	SetConflictOnUnsolicited(true) a router that accepts inbound UDP (no DROP):
//	                               an early peer packet confirms a conntrack
//	                               entry and the later SNAT picks another port
//
// Rows marked SP2 were measured on Linux; the others are the RFC 4787
// expectation that the e2e matrix (§8) relies on.
func TestNetsimMatchesLinux(t *testing.T) {
	t.Run("mapping", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			preset netsim.Preset
			same   bool
		}{
			{"MASQUERADE keeps the mapping (SP2)", netsim.PortRestricted, true},
			{"MASQUERADE --random-fully maps per destination (SP2)", netsim.Symmetric, false},
		} {
			inet := netsim.New(netsim.Config{})
			srv := inet.Public(stunIP)
			for _, p := range []uint16{3478, 3479} {
				stunResponder(t, srv, p)
			}
			r := inet.NATPreset(netip.MustParseAddr("198.51.100.10"), tc.preset)
			pc, err := r.Host(netip.MustParseAddr("10.1.0.2")).Listen(4000)
			if err != nil {
				t.Fatal(err)
			}
			m1, ok1 := stunMapping(t, pc, netip.AddrPortFrom(stunIP, 3478), time.Second)
			m2, ok2 := stunMapping(t, pc, netip.AddrPortFrom(stunIP, 3479), time.Second)
			pc.Close()
			if !ok1 || !ok2 {
				t.Fatalf("%s: no STUN answer", tc.name)
			}
			if m1.Addr() != r.PublicIP() || m2.Addr() != r.PublicIP() {
				t.Errorf("%s: mapped to %s and %s, want the router's %s", tc.name, m1, m2, r.PublicIP())
			}
			if same := m1 == m2; same != tc.same {
				t.Errorf("%s: 10.1.0.2:4000 → %s (to :3478), %s (to :3479)", tc.name, m1, m2)
			}
			if tc.same && m1.Port() != 4000 {
				t.Errorf("%s: port %d, want 4000 kept (port preservation)", tc.name, m1.Port())
			}
			t.Logf("%s: 10.1.0.2:4000 → %s (to :3478), %s (to :3479)", tc.name, m1, m2)
		}
	})

	t.Run("punch", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			a, b     netsim.Preset
			order    string // sim | local-first | peer-first
			conflict bool   // rt-a accepts inbound UDP (conntrack collision)
			reply    bool   // a answers to where b's packets come from (relnet's PingFrom)
			ok       bool
		}{
			{"pr<->pr simultaneous (SP2)", netsim.PortRestricted, netsim.PortRestricted, "sim", false, false, true},
			{"pr<->sym simultaneous (SP2)", netsim.PortRestricted, netsim.Symmetric, "sim", false, false, false},
			{"pr<->pr local-first (SP2)", netsim.PortRestricted, netsim.PortRestricted, "local-first", false, false, true},
			{"pr<->pr peer-first, router drops inbound UDP (SP2)", netsim.PortRestricted, netsim.PortRestricted, "peer-first", false, false, true},
			{"pr<->pr peer-first, router accepts inbound UDP (SP2)", netsim.PortRestricted, netsim.PortRestricted, "peer-first", true, false, false},
			{"sym<->sym", netsim.Symmetric, netsim.Symmetric, "sim", false, false, false},
			{"fullcone<->sym, fixed ports", netsim.FullCone, netsim.Symmetric, "sim", false, false, false},
			{"fullcone<->sym, answering the source (peer-reflexive)", netsim.FullCone, netsim.Symmetric, "sim", false, true, true},
			{"block-udp<->pr", netsim.BlockUDP, netsim.PortRestricted, "sim", false, false, false},
		} {
			ra, rb := punch(t, tc.a, tc.b, tc.order, tc.conflict, tc.reply)
			ok := ra > 0 && rb > 0
			t.Logf("%s: a<-b %d, b<-a %d", tc.name, ra, rb)
			if ok != tc.ok {
				t.Errorf("%s: punch ok=%v (a<-b %d, b<-a %d), want ok=%v", tc.name, ok, ra, rb, tc.ok)
			}
		}
	})
}

// punch replays spike-nat.sh's punch on netsim: a (10.1.0.2:5000 behind
// rt-a 198.51.100.10) and b (10.2.0.2:6000 behind rt-b .20) send 15
// datagrams each to the port MASQUERADE would keep on the other router;
// with reply, a sends to where b's last packet came from instead. It
// returns how many datagrams each side received.
func punch(t *testing.T, pa, pb netsim.Preset, order string, conflict, reply bool) (aGot, bGot int) {
	t.Helper()
	inet := netsim.New(netsim.Config{})
	rta := inet.NATPreset(netip.MustParseAddr("198.51.100.10"), pa)
	rtb := inet.NATPreset(netip.MustParseAddr("198.51.100.20"), pb)
	rta.SetConflictOnUnsolicited(conflict)
	ca, err := rta.Host(netip.MustParseAddr("10.1.0.2")).Listen(5000)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	cb, err := rtb.Host(netip.MustParseAddr("10.2.0.2")).Listen(6000)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	toB := net.UDPAddrFromAddrPort(netip.AddrPortFrom(rtb.PublicIP(), 6000))
	toA := net.UDPAddrFromAddrPort(netip.AddrPortFrom(rta.PublicIP(), 5000))
	switch order {
	case "peer-first":
		_, _ = cb.WriteTo([]byte("b0"), toA)
	case "local-first":
		_, _ = ca.WriteTo([]byte("a0"), toB)
	}
	read := func(c net.PacketConn) (int, net.Addr) {
		n := 0
		var last net.Addr
		buf := make([]byte, 64)
		for {
			// netsim delivers synchronously: whatever was sent is queued.
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
			_, from, err := c.ReadFrom(buf)
			if err != nil {
				return n, last
			}
			n, last = n+1, from
		}
	}
	for range 15 {
		_, _ = ca.WriteTo([]byte("a"), toB)
		_, _ = cb.WriteTo([]byte("b"), toA)
		n, from := read(ca)
		aGot += n
		if reply && from != nil {
			toB = from.(*net.UDPAddr)
		}
		n, _ = read(cb)
		bGot += n
	}
	return aGot, bGot
}

// stunResponder answers relnet STUN Binding requests on h:port (a
// stand-in for the control server's STUN, like scripts/stunprobe -serve).
func stunResponder(t *testing.T, h *netsim.Host, port uint16) {
	t.Helper()
	pc, err := h.Listen(port)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for ctx.Err() == nil {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			b := buf[:n]
			if !stun.Is(b) || b[0] != 0x00 || b[1] != 0x01 { // Binding request
				continue
			}
			var id stun.TxID
			copy(id[:], b[8:20])
			_, _ = pc.WriteTo(stun.Response(id, from.(*net.UDPAddr).AddrPort()), from)
		}
	}()
	t.Cleanup(func() { cancel(); pc.Close(); <-done })
}

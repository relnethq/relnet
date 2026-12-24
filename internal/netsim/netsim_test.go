package netsim_test

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/netsim"
)

var (
	s1IP  = netip.MustParseAddr("198.51.100.1")
	s2IP  = netip.MustParseAddr("198.51.100.2")
	natA  = netip.MustParseAddr("203.0.113.10")
	natB  = netip.MustParseAddr("203.0.113.20")
	lanA  = netip.MustParseAddr("10.1.0.2")
	lanB  = netip.MustParseAddr("10.2.0.2")
	epoch = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
)

type sock struct {
	t *testing.T
	c *netsim.Conn
}

func listen(t *testing.T, h *netsim.Host, port uint16) sock {
	t.Helper()
	pc, err := h.Listen(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return sock{t, pc.(*netsim.Conn)}
}

func (s sock) send(to netip.AddrPort, msg string) {
	s.t.Helper()
	if _, err := s.c.WriteToUDPAddrPort([]byte(msg), to); err != nil {
		s.t.Fatal(err)
	}
}

// recv returns the next datagram, or ok=false if none is queued (delivery
// is synchronous: anything sent before is already there).
func (s sock) recv() (msg string, from netip.AddrPort, ok bool) {
	_ = s.c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	b := make([]byte, 1500)
	n, src, err := s.c.ReadFromUDPAddrPort(b)
	if err != nil {
		return "", netip.AddrPort{}, false
	}
	return string(b[:n]), src, true
}

func ap(a netip.Addr, p uint16) netip.AddrPort { return netip.AddrPortFrom(a, p) }

// RFC 4787 table: mapping and filtering for every combination.
func TestRFC4787Behaviours(t *testing.T) {
	for _, m := range []netsim.Mapping{netsim.EIM, netsim.ADM, netsim.APDM} {
		for _, f := range []netsim.Filtering{netsim.EIF, netsim.ADF, netsim.APDF} {
			t.Run(fmt.Sprintf("%s+%s", m, f), func(t *testing.T) {
				in := netsim.New(netsim.Config{})
				s1, s2 := in.Public(s1IP), in.Public(s2IP)
				s1a, s1b, s2a := listen(t, s1, 3478), listen(t, s1, 3479), listen(t, s2, 3478)
				r := in.NAT(natA, m, f)
				h := listen(t, r.Host(lanA), 5000)

				// Mapping: where does each server see the same internal port?
				h.send(ap(s1IP, 3478), "x")
				h.send(ap(s1IP, 3479), "x")
				h.send(ap(s2IP, 3478), "x")
				_, m1, ok1 := s1a.recv()
				_, m2, ok2 := s1b.recv()
				_, m3, ok3 := s2a.recv()
				if !ok1 || !ok2 || !ok3 || m1.Addr() != natA {
					t.Fatalf("outbound: %v %v %v %s", ok1, ok2, ok3, m1)
				}
				sameIP, otherIP := m1 == m2, m1 == m3
				switch m {
				case netsim.EIM:
					if !sameIP || !otherIP || m1.Port() != 5000 {
						t.Fatalf("EIM: %s %s %s", m1, m2, m3)
					}
				case netsim.ADM:
					if !sameIP || otherIP {
						t.Fatalf("ADM: %s %s %s", m1, m2, m3)
					}
				case netsim.APDM:
					if sameIP || otherIP || m2 == m3 {
						t.Fatalf("APDM: %s %s %s", m1, m2, m3)
					}
				}

				// Filtering, on a fresh router that only sent to s1:3478.
				r2 := in.NAT(netip.MustParseAddr("203.0.113.99"), m, f)
				h2 := listen(t, r2.Host(lanA), 5000)
				h2.send(ap(s1IP, 3478), "hello")
				_, mapped, _ := s1a.recv()
				s1a.send(mapped, "same endpoint")
				s1b.send(mapped, "same ip, other port")
				s2a.send(mapped, "other ip")
				got := map[string]bool{}
				for {
					msg, _, ok := h2.recv()
					if !ok {
						break
					}
					got[msg] = true
				}
				want := map[string]bool{"same endpoint": true}
				if f != netsim.APDF {
					want["same ip, other port"] = true
				}
				if f == netsim.EIF {
					want["other ip"] = true
				}
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("filtering %s: got %v want %v", f, got, want)
				}
			})
		}
	}
}

// pair sets up two hosts behind routers with presets pa and pb and a
// public STUN-like echo server; each learns its mapping toward the server.
type pair struct {
	in     *netsim.Internet
	ra, rb *netsim.Router
	a, b   sock
	ma, mb netip.AddrPort // mappings seen by the server
}

func newPair(t *testing.T, pa, pb netsim.Preset) *pair {
	in := netsim.New(netsim.Config{Seed: 42})
	srv := listen(t, in.Public(s1IP), 3478)
	p := &pair{in: in, ra: in.NATPreset(natA, pa), rb: in.NATPreset(natB, pb)}
	p.a, p.b = listen(t, p.ra.Host(lanA), 5000), listen(t, p.rb.Host(lanB), 6000)
	p.a.send(ap(s1IP, 3478), "stun")
	_, p.ma, _ = srv.recv()
	p.b.send(ap(s1IP, 3478), "stun")
	_, p.mb, _ = srv.recv()
	return p
}

// punch: both send to each other's STUN mapping a few times, alternating
// (simultaneous open); reports what each received and from where.
func (p *pair) punch(rounds int) (aGot, bGot int, aFrom netip.AddrPort) {
	for range rounds {
		p.a.send(p.mb, "from a")
		p.b.send(p.ma, "from b")
	}
	for {
		_, from, ok := p.a.recv()
		if !ok {
			break
		}
		aGot, aFrom = aGot+1, from
	}
	for {
		if _, _, ok := p.b.recv(); !ok {
			break
		}
		bGot++
	}
	return
}

func TestHolePunching(t *testing.T) {
	t.Run("pr<->pr", func(t *testing.T) {
		p := newPair(t, netsim.PortRestricted, netsim.PortRestricted)
		// The first packet of each side is dropped by the other's NAT
		// (APDF) but opens its own; the rest go through.
		if a, b, _ := p.punch(3); a < 2 || b < 2 {
			t.Fatalf("a got %d, b got %d; trace %v %v", a, b, p.ra.Trace(), p.rb.Trace())
		}
	})
	t.Run("sym<->sym", func(t *testing.T) {
		p := newPair(t, netsim.Symmetric, netsim.Symmetric)
		if a, b, _ := p.punch(3); a != 0 || b != 0 {
			t.Fatalf("symmetric NATs punched: a %d b %d (seed %d)", a, b, p.in.Seed())
		}
	})
	t.Run("pr<->sym", func(t *testing.T) {
		p := newPair(t, netsim.PortRestricted, netsim.Symmetric)
		if a, b, _ := p.punch(3); a != 0 || b != 0 {
			t.Fatalf("pr<->sym punched: a %d b %d", a, b)
		}
	})
	t.Run("fullcone<->sym via peer-reflexive", func(t *testing.T) {
		p := newPair(t, netsim.FullCone, netsim.Symmetric)
		// b's packets reach a (EIF) from a new port; a answers there.
		a, _, from := p.punch(1)
		if a == 0 || from == p.mb {
			t.Fatalf("a got %d from %s (b's STUN mapping %s)", a, from, p.mb)
		}
		p.a.send(from, "reflexive")
		if msg, _, ok := p.b.recv(); !ok || msg != "reflexive" {
			t.Fatalf("b did not get the answer to its new port: %q %v", msg, ok)
		}
	})
	t.Run("blocked", func(t *testing.T) {
		p := newPair(t, netsim.FullCone, netsim.FullCone)
		p.ra.Block(true)
		if a, b, _ := p.punch(3); a != 0 || b != 0 {
			t.Fatalf("blocked router passed UDP: %d %d", a, b)
		}
		if p.in.Stats().DropBlocked == 0 {
			t.Fatal("DropBlocked not counted")
		}
	})
}

// SP2: pr<->pr where b's packet reaches a's router before a sends (router
// accepting inbound UDP): conntrack gives a's flow another port and the
// punch fails, as on Linux.
func TestConflictOnUnsolicited(t *testing.T) {
	p := newPair(t, netsim.PortRestricted, netsim.PortRestricted)
	p.ra.SetConflictOnUnsolicited(true)
	p.b.send(p.ma, "early") // unsolicited at a's router
	p.a.send(p.mb, "late")  // a's first packet to b
	_, from, ok := p.b.recv()
	if ok {
		t.Fatalf("b got a's packet from %s: no conflict", from)
	}
	if a, b, _ := p.punch(3); a != 0 || b != 0 {
		t.Fatalf("punch worked despite the conflict: a %d b %d; trace %v", a, b, p.ra.Trace())
	}
	// Without the conflict model the same order works.
	q := newPair(t, netsim.PortRestricted, netsim.PortRestricted)
	q.b.send(q.ma, "early")
	if a, b, _ := q.punch(3); a == 0 || b == 0 {
		t.Fatalf("plain pr<->pr peer-first failed: %d %d", a, b)
	}
}

func TestMappingExpires(t *testing.T) {
	clk := fake.New(epoch)
	in := netsim.New(netsim.Config{Clock: clk, MappingTimeout: time.Minute})
	srv := listen(t, in.Public(s1IP), 3478)
	r := in.NATPreset(natA, netsim.PortRestricted)
	h := listen(t, r.Host(lanA), 5000)
	h.send(ap(s1IP, 3478), "out")
	_, m, _ := srv.recv()
	clk.Advance(30 * time.Second)
	srv.send(m, "in time")
	if _, _, ok := h.recv(); !ok {
		t.Fatal("reply within the timeout dropped")
	}
	clk.Advance(61 * time.Second)
	srv.send(m, "too late")
	if _, _, ok := h.recv(); ok {
		t.Fatal("reply after expiry delivered")
	}
	if r.Mappings() != 0 || in.Stats().DropNoMapping != 1 {
		t.Fatalf("mappings %d stats %+v", r.Mappings(), in.Stats())
	}
}

func TestLiveControls(t *testing.T) {
	in := netsim.New(netsim.Config{})
	s := in.Public(s1IP)
	srv := listen(t, s, 3478)
	r := in.NATPreset(natA, netsim.PortRestricted)
	hh := r.Host(lanA)
	h := listen(t, hh, 5000)
	roundTrip := func() bool {
		h.send(ap(s1IP, 3478), "ping")
		_, m, ok := srv.recv()
		if !ok {
			return false
		}
		srv.send(m, "pong")
		_, _, ok = h.recv()
		return ok
	}
	if !roundTrip() {
		t.Fatal("baseline")
	}
	in.Partition(hh, s, true)
	if roundTrip() || in.Stats().DropPartition == 0 {
		t.Fatal("partition let traffic through")
	}
	in.Partition(hh, s, false)
	r.Block(true)
	if roundTrip() {
		t.Fatal("block let traffic through")
	}
	r.Block(false)
	if !roundTrip() {
		t.Fatal("unblock")
	}
	// Switching to symmetric flushes mappings: the server sees a new port
	// (preservation no longer applies).
	h.send(ap(s1IP, 3478), "x")
	_, before, _ := srv.recv()
	r.SetMapping(netsim.APDM)
	h.send(ap(s1IP, 3478), "x")
	_, after, _ := srv.recv()
	if before == after {
		t.Fatalf("SetMapping(APDM) kept %s", after)
	}
	r.SetFiltering(netsim.EIF)
	other := listen(t, in.Public(s2IP), 9)
	other.send(after, "anyone")
	if _, _, ok := h.recv(); !ok {
		t.Fatal("SetFiltering(EIF) did not open the mapping")
	}
}

func TestSockets(t *testing.T) {
	in := netsim.New(netsim.Config{QueueLen: 2})
	r := in.NATPreset(natA, netsim.FullCone)
	a := r.Host(lanA)
	b := r.Host(netip.MustParseAddr("10.1.0.3"))
	sa := listen(t, a, 0)
	sb := listen(t, b, 7000)
	if _, err := b.Listen(7000); err == nil {
		t.Fatal("port reuse allowed")
	}
	// Same LAN: direct by LAN IP, no NAT.
	sa.send(ap(b.Addr(), 7000), "lan")
	msg, from, ok := sb.recv()
	if !ok || msg != "lan" || from.Addr() != lanA {
		t.Fatalf("LAN delivery: %q from %s %v", msg, from, ok)
	}
	// Hairpinning is not modelled.
	sa.send(ap(natA, 7000), "hairpin")
	if _, _, ok := sb.recv(); ok {
		t.Fatal("hairpin delivered")
	}
	// Bounded queue, drop-tail.
	for i := range 5 {
		sa.send(ap(b.Addr(), 7000), fmt.Sprint(i))
	}
	if in.Stats().DropQueue != 3 {
		t.Fatalf("stats %+v", in.Stats())
	}
	// net.PacketConn API, deadlines, close.
	var pc net.PacketConn = sb.c
	_ = pc.SetReadDeadline(time.Time{}) // recv left one
	buf := make([]byte, 10)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "0" || addr.(*net.UDPAddr).AddrPort().Addr() != lanA {
		t.Fatalf("ReadFrom: %q %v %v", buf[:n], addr, err)
	}
	_, _, _ = pc.ReadFrom(buf)
	_ = pc.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline: %v", err)
	}
	_ = pc.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() { _, _, err := pc.ReadFrom(buf); done <- err }()
	time.Sleep(10 * time.Millisecond)
	pc.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock ReadFrom")
	}
	if _, err := pc.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(ap(lanA, 1))); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
	if _, err := b.Listen(7000); err != nil {
		t.Fatalf("port not freed by Close: %v", err)
	}
}

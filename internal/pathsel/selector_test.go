package pathsel

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"relnet/internal/clock/fake"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func key(i byte) [32]byte { return [32]byte{i} }

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

var (
	a1 = ap("198.51.100.1:51820")
	a2 = ap("10.0.0.1:51820")
	a3 = ap("203.0.113.9:40000")
)

type link struct {
	up  bool
	rtt time.Duration
}

// sim drives a Selector against a fake network on a fake clock: every ping
// Due returns is Sent and, if its link is up, answered after the link's
// RTT by an AfterFunc on the clock. It checks on every step that Due
// returns nothing before NextWake.
type sim struct {
	t       *testing.T
	clk     *fake.Clock
	sel     Selector
	links   map[netip.AddrPort]*link
	pings   map[netip.AddrPort][]time.Duration // send times since t0
	traffic map[[32]byte]bool                  // peers with continuous traffic
	history map[[32]byte][]Route
	wake    time.Time
}

func newSim(t *testing.T, c Config, peers ...Peer) *sim {
	s := &sim{
		t: t, clk: fake.New(t0), sel: New(c),
		links:   map[netip.AddrPort]*link{},
		pings:   map[netip.AddrPort][]time.Duration{},
		traffic: map[[32]byte]bool{},
		history: map[[32]byte][]Route{},
	}
	s.setPeers(peers...)
	return s
}

func (s *sim) now() time.Time { return s.clk.Now() }

func (s *sim) link(a netip.AddrPort, up bool, rtt time.Duration) { s.links[a] = &link{up, rtt} }

func (s *sim) setPeers(ps ...Peer) {
	s.sel.SetPeers(ps, s.now())
	s.observe()
}

// observe records route changes and refreshes the expected wake time.
func (s *sim) observe() {
	for k, r := range s.sel.Snapshot() {
		h := s.history[k]
		if len(h) == 0 || h[len(h)-1].Candidate != r.Candidate {
			s.history[k] = append(h, r)
		}
	}
	s.wake = s.sel.NextWake()
}

func (s *sim) step() {
	now := s.now()
	for k := range s.traffic {
		s.sel.Traffic(k, now)
	}
	if len(s.traffic) > 0 {
		s.wake = s.sel.NextWake() // Traffic may bring pings forward
	}
	early := !s.wake.IsZero() && now.Before(s.wake) || s.wake.IsZero()
	pings := s.sel.Due(now)
	if early && len(pings) > 0 {
		s.t.Fatalf("at %v Due returned %d pings before NextWake %v", now.Sub(t0), len(pings), s.wake.Sub(t0))
	}
	for _, p := range pings {
		s.sel.Sent(p, now)
		s.pings[p.To] = append(s.pings[p.To], now.Sub(t0))
		if l := s.links[p.To]; l != nil && l.up {
			s.clk.AfterFunc(l.rtt, func() {
				s.sel.Pong(p.Peer, p.To, p.TxID, s.clk.Now())
				s.observe()
			})
		}
	}
	s.observe()
}

// run advances d, stepping at NextWake and at least every 50 ms.
func (s *sim) run(d time.Duration) {
	end := s.now().Add(d)
	for {
		s.step()
		now := s.now()
		if !now.Before(end) {
			return
		}
		next := now.Add(50 * time.Millisecond)
		if !s.wake.IsZero() && s.wake.After(now) && s.wake.Before(next) {
			next = s.wake
		}
		if next.After(end) {
			next = end
		}
		s.clk.Advance(next.Sub(now))
	}
}

// until runs until cond holds and returns the time it took (fails after max).
func (s *sim) until(max time.Duration, cond func() bool) time.Duration {
	start := s.now()
	for !cond() {
		if s.now().Sub(start) > max {
			s.t.Fatalf("condition not met within %v (route %+v)", max, s.sel.Snapshot())
		}
		s.run(10 * time.Millisecond)
	}
	return s.now().Sub(start)
}

func (s *sim) best(k [32]byte) Route { return s.sel.Best(k) }

func (s *sim) kinds(k [32]byte) []Kind {
	var out []Kind
	for _, r := range s.history[k] {
		out = append(out, r.Kind)
	}
	return out
}

func isDirect(r Route, a netip.AddrPort) bool { return r.Kind == Direct && r.Addr == a }

func TestSelector(t *testing.T) {
	k := key(1)
	for _, tc := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"relay only: relay at once, no pings", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true})
			if r := s.best(k); r.Kind != Relay || !r.Since.Equal(t0) {
				t.Fatalf("start %+v", r)
			}
			s.run(time.Minute)
			if len(s.pings) != 0 || !s.sel.NextWake().IsZero() {
				t.Fatalf("pings %v wake %v", s.pings, s.sel.NextWake())
			}
		}},
		{"no relay: starts none", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Direct: []netip.AddrPort{a1}})
			if s.best(k).Kind != None {
				t.Fatalf("start %+v", s.best(k))
			}
			s.run(10 * time.Second)
			if s.best(k).Kind != None {
				t.Fatalf("no pong but %+v", s.best(k))
			}
			s.link(a1, true, 20*time.Millisecond)
			s.until(30*time.Second, func() bool { return isDirect(s.best(k), a1) })
		}},
		{"relay first, then direct on first pong", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.link(a1, true, 30*time.Millisecond)
			if s.best(k).Kind != Relay {
				t.Fatalf("start %+v", s.best(k))
			}
			if d := s.until(time.Second, func() bool { return s.best(k).Kind == Direct }); d > 100*time.Millisecond {
				t.Fatalf("direct after %v", d)
			}
			if r := s.best(k); r.RTT != 30*time.Millisecond || r.Addr != a1 {
				t.Fatalf("route %+v", r)
			}
			if got := s.kinds(k); !slices.Equal(got, []Kind{Relay, Direct}) {
				t.Fatalf("history %v", got)
			}
		}},
		{"direct candidate appears later", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true})
			s.run(10 * time.Second)
			s.link(a1, true, 10*time.Millisecond)
			s.setPeers(Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			if d := s.until(time.Second, func() bool { return isDirect(s.best(k), a1) }); d > 50*time.Millisecond {
				t.Fatalf("direct after %v", d)
			}
		}},
		{"direct dies with traffic: relay within 6 s", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.link(a1, true, 10*time.Millisecond)
			s.traffic[k] = true
			s.run(30 * time.Second)
			if !isDirect(s.best(k), a1) {
				t.Fatalf("not direct: %+v", s.best(k))
			}
			s.link(a1, false, 0)
			if d := s.until(10*time.Second, func() bool { return s.best(k).Kind == Relay }); d > 5100*time.Millisecond {
				t.Fatalf("relay after %v", d)
			} else {
				t.Logf("relay %v after the path died", d)
			}
		}},
		{"direct dies without traffic: relay within 30 s", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.link(a1, true, 10*time.Millisecond)
			s.run(37 * time.Second) // past the schedule and a 25 s ping
			s.link(a1, false, 0)
			if d := s.until(40*time.Second, func() bool { return s.best(k).Kind == Relay }); d > 28100*time.Millisecond {
				t.Fatalf("relay after %v", d)
			} else {
				t.Logf("relay %v after the path died", d)
			}
		}},
		{"recovers direct after relay fallback", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.link(a1, true, 10*time.Millisecond)
			s.traffic[k] = true
			s.run(10 * time.Second)
			s.link(a1, false, 0)
			s.until(10*time.Second, func() bool { return s.best(k).Kind == Relay })
			s.link(a1, true, 10*time.Millisecond)
			if d := s.until(10*time.Second, func() bool { return isDirect(s.best(k), a1) }); d > 2100*time.Millisecond {
				t.Fatalf("back to direct after %v", d)
			}
		}},
		{"ping from unknown address: peer-reflexive direct (fullcone↔sym)", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.link(a1, false, 0) // the symmetric NAT gives the peer another port per destination
			s.run(5 * time.Second)
			if s.best(k).Kind != Relay {
				t.Fatalf("%+v", s.best(k))
			}
			refl := ap("198.51.100.1:61000")
			s.link(refl, true, 15*time.Millisecond)
			s.sel.PingFrom(k, refl, s.now())
			s.observe()
			if d := s.until(time.Second, func() bool { return isDirect(s.best(k), refl) }); d > 50*time.Millisecond {
				t.Fatalf("reflexive direct after %v", d)
			}
		}},
		{"DirectFirst: advertised endpoint is direct from the first packet", func(t *testing.T) {
			s := newSim(t, Config{DirectFirst: true},
				Peer{Key: k, Probe: true, Relay: true, Advertised: 1, Direct: []netip.AddrPort{a1, a2}})
			s.link(a1, true, 20*time.Millisecond)
			if r := s.best(k); !isDirect(r, a1) {
				t.Fatalf("start %+v", r)
			}
			s.run(time.Minute)
			if got := s.kinds(k); !slices.Equal(got, []Kind{Direct}) {
				t.Fatalf("history %v", got)
			}
			if r := s.best(k); !isDirect(r, a1) || r.RTT != 20*time.Millisecond {
				t.Fatalf("route %+v", r)
			}
		}},
		{"DirectFirst: no pong in 3 s → relay", func(t *testing.T) {
			s := newSim(t, Config{DirectFirst: true},
				Peer{Key: k, Probe: true, Relay: true, Advertised: 1, Direct: []netip.AddrPort{a1}})
			s.run(2900 * time.Millisecond)
			if !isDirect(s.best(k), a1) {
				t.Fatalf("at 2.9 s %+v", s.best(k))
			}
			s.run(200 * time.Millisecond)
			if s.best(k).Kind != Relay {
				t.Fatalf("at 3.1 s %+v", s.best(k))
			}
		}},
		{"DirectFirst needs an advertised endpoint; off by default", func(t *testing.T) {
			for _, c := range []struct {
				cfg Config
				adv int
			}{{Config{DirectFirst: true}, 0}, {Config{}, 1}} {
				s := newSim(t, c.cfg, Peer{Key: k, Probe: true, Relay: true, Advertised: c.adv, Direct: []netip.AddrPort{a1}})
				if s.best(k).Kind != Relay {
					t.Fatalf("%+v adv %d: %+v", c.cfg, c.adv, s.best(k))
				}
			}
		}},
		{"two directs: lowest RTT", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1, a2}})
			s.link(a1, true, 50*time.Millisecond)
			s.link(a2, true, 5*time.Millisecond)
			s.run(10 * time.Second)
			if r := s.best(k); !isDirect(r, a2) || r.RTT != 5*time.Millisecond {
				t.Fatalf("%+v", r)
			}
		}},
		{"hysteresis: 10% faster is not enough, 50% is after MinDwell", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1, a2}})
			s.link(a1, true, 10*time.Millisecond)
			s.traffic[k] = true
			s.run(time.Second)
			s.link(a2, true, 9*time.Millisecond)
			s.run(time.Minute)
			if !isDirect(s.best(k), a1) {
				t.Fatalf("switched for 10%%: %+v", s.best(k))
			}
			s.link(a2, true, 5*time.Millisecond)
			s.until(30*time.Second, func() bool { return isDirect(s.best(k), a2) })
		}},
		{"MinDwell: a faster path waits for the dwell", func(t *testing.T) {
			s := newSim(t, Config{MinDwell: 10 * time.Second}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1, a2}})
			s.link(a1, true, 50*time.Millisecond)
			s.run(150 * time.Millisecond) // a1 confirmed, a2 still down
			since := s.best(k).Since
			s.link(a2, true, time.Millisecond)
			s.run(9 * time.Second)
			if !isDirect(s.best(k), a1) {
				t.Fatalf("left a1 before MinDwell: %+v", s.best(k))
			}
			s.until(2*time.Second, func() bool { return isDirect(s.best(k), a2) })
			if d := s.best(k).Since.Sub(since); d < 10*time.Second || d > 10*time.Second+100*time.Millisecond {
				t.Fatalf("switched %v after a1", d)
			}
		}},
		{"no flapping between close RTTs", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1, a2}})
			s.traffic[k] = true
			for i := range 60 {
				d1, d2 := 10*time.Millisecond, 11*time.Millisecond
				if i%2 == 1 {
					d1, d2 = d2, d1
				}
				s.link(a1, true, d1)
				s.link(a2, true, d2)
				s.run(3 * time.Second)
			}
			if h := s.kinds(k); len(h) != 2 {
				t.Fatalf("history %v", s.history[k])
			}
		}},
		{"unknown, repeated or misrouted pongs are ignored", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1, a2}})
			now := s.now()
			pings := s.sel.Due(now)
			for _, p := range pings {
				s.sel.Sent(p, now)
			}
			s.sel.Pong(k, a1, [12]byte{42}, now) // unknown txid
			p := pings[0]                        // to a1
			s.sel.Pong(k, a2, p.TxID, now)       // right txid, wrong address
			s.sel.Pong(key(9), p.To, p.TxID, now)
			if r := s.best(k); r.Kind != Relay {
				t.Fatalf("promoted by a bogus pong: %+v", r)
			}
			s.sel.Pong(k, p.To, p.TxID, now.Add(7*time.Millisecond))
			if r := s.best(k); !isDirect(r, p.To) || r.RTT != 7*time.Millisecond {
				t.Fatalf("valid pong: %+v", r)
			}
			s.sel.Pong(k, p.To, p.TxID, now.Add(time.Second)) // repeated
			if r := s.best(k); r.RTT != 7*time.Millisecond {
				t.Fatalf("repeated pong changed RTT: %+v", r)
			}
			// A pong after the timeout (txid no longer pending) does not count.
			s2 := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			ps := s2.sel.Due(t0)
			s2.sel.Sent(ps[0], t0)
			s2.sel.Due(t0.Add(time.Second))
			s2.sel.Pong(k, a1, ps[0].TxID, t0.Add(1100*time.Millisecond))
			if s2.best(k).Kind != Relay {
				t.Fatalf("late pong promoted: %+v", s2.best(k))
			}
		}},
		{"SetPeers drops a peer and its state", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.link(a1, true, 10*time.Millisecond)
			s.run(100 * time.Millisecond)
			pings := s.sel.Due(s.now().Add(300 * time.Millisecond))
			for _, p := range pings {
				s.sel.Sent(p, s.now())
			}
			s.setPeers()
			if r := s.best(k); r.Kind != None || len(s.sel.Snapshot()) != 0 {
				t.Fatalf("after removal %+v %v", r, s.sel.Snapshot())
			}
			if n := len(s.sel.(*selector).pending); n != 0 {
				t.Fatalf("%d pending pings left", n)
			}
			if !s.sel.NextWake().IsZero() || len(s.sel.Due(s.now().Add(time.Hour))) != 0 {
				t.Fatal("still scheduling pings")
			}
			// Back with a fresh state.
			s.setPeers(Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			if s.best(k).Kind != Relay {
				t.Fatalf("re-added %+v", s.best(k))
			}
		}},
		{"removed candidate: its pongs no longer count", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1, a2}})
			s.link(a1, true, 10*time.Millisecond)
			s.run(time.Second)
			if !isDirect(s.best(k), a1) {
				t.Fatalf("%+v", s.best(k))
			}
			s.setPeers(Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a2}})
			if s.best(k).Kind != Relay {
				t.Fatalf("still on a removed candidate: %+v", s.best(k))
			}
			s.run(10 * time.Second)
			if s.best(k).Kind != Relay || len(s.pings[a1]) == 0 {
				t.Fatalf("%+v", s.best(k))
			}
		}},
		{"legacy peer: legacy, never pinged", func(t *testing.T) {
			s := newSim(t, Config{DirectFirst: true}, Peer{Key: k, Relay: true, Advertised: 1, Direct: []netip.AddrPort{a1}})
			s.link(a1, true, time.Millisecond)
			s.run(time.Minute)
			if r := s.best(k); r.Kind != Legacy || len(s.pings) != 0 {
				t.Fatalf("%+v pings %v", r, s.pings)
			}
			s.sel.PingFrom(k, a2, s.now())
			s.sel.CallMe(k, []netip.AddrPort{a1}, s.now())
			if len(s.sel.Due(s.now())) != 0 {
				t.Fatal("legacy peer pinged")
			}
		}},
		{"Force relay: relay, no pings", func(t *testing.T) {
			s := newSim(t, Config{Force: Relay}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.link(a1, true, time.Millisecond)
			s.run(time.Minute)
			if r := s.best(k); r.Kind != Relay || len(s.pings) != 0 {
				t.Fatalf("%+v pings %v", r, s.pings)
			}
		}},
		{"Force direct: direct from the start, never relay", func(t *testing.T) {
			s := newSim(t, Config{Force: Direct}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1, a2}})
			if !isDirect(s.best(k), a1) {
				t.Fatalf("start %+v", s.best(k))
			}
			s.link(a2, true, time.Millisecond)
			s.run(5 * time.Second)
			if !isDirect(s.best(k), a2) {
				t.Fatalf("%+v", s.best(k))
			}
			s.link(a2, false, 0)
			s.run(time.Minute)
			if !isDirect(s.best(k), a1) || slices.Contains(s.kinds(k), Relay) {
				t.Fatalf("%+v history %v", s.best(k), s.kinds(k))
			}
		}},
		{"CallMe: immediate probe, only IPs from the network map", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.run(time.Minute)
			newPort := ap("198.51.100.1:62000") // same IP as a1
			victim := ap("192.0.2.77:53")       // never listed for the peer
			s.link(newPort, true, 10*time.Millisecond)
			s.link(victim, true, time.Millisecond)
			cands := []netip.AddrPort{victim, newPort}
			for range 10 { // > 8: the extra ones are ignored
				cands = append(cands, victim)
			}
			s.sel.CallMe(k, cands, s.now())
			s.observe()
			if d := s.until(time.Second, func() bool { return isDirect(s.best(k), newPort) }); d > 50*time.Millisecond {
				t.Fatalf("direct after %v", d)
			}
			s.run(time.Minute)
			if len(s.pings[victim]) != 0 {
				t.Fatalf("pinged an address the control never listed: %v", s.pings[victim])
			}
		}},
		{"ping schedule: 0/0.2/0.5/1/2/4 s, then 25 s idle, 2 s with traffic", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			s.run(60 * time.Second)
			ms := func(ds ...float64) []time.Duration {
				var out []time.Duration
				for _, d := range ds {
					out = append(out, time.Duration(d*float64(time.Second)))
				}
				return out
			}
			if got, want := s.pings[a1], ms(0, 0.2, 0.5, 1, 2, 4, 29, 54); !slices.Equal(got, want) {
				t.Fatalf("idle schedule %v, want %v", got, want)
			}
			s.traffic[k] = true
			s.run(10 * time.Second)
			got := s.pings[a1][8:]
			if len(got) < 4 || len(got) > 6 {
				t.Fatalf("with traffic: %v", got)
			}
			for i := 1; i < len(got); i++ {
				if got[i]-got[i-1] != 2*time.Second {
					t.Fatalf("with traffic: %v", got)
				}
			}
		}},
		{"relay with unreachable candidates: bounded pings", func(t *testing.T) {
			cands := []netip.AddrPort{a1, a2, a3}
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: cands})
			s.run(5 * time.Minute)
			for _, c := range cands {
				if n := len(s.pings[c]); n > 6+12+1 {
					t.Fatalf("%s pinged %d times in 5 min", c, n)
				}
			}
			if s.best(k).Kind != Relay {
				t.Fatalf("%+v", s.best(k))
			}
		}},
		{"learned candidates are bounded", func(t *testing.T) {
			s := newSim(t, Config{}, Peer{Key: k, Probe: true, Relay: true, Direct: []netip.AddrPort{a1}})
			for i := range 50 {
				s.sel.PingFrom(k, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 1000), s.now())
			}
			if n := len(s.sel.(*selector).peers[k].cands); n != 1+maxLearned {
				t.Fatalf("%d candidates", n)
			}
		}},
	} {
		t.Run(tc.name, tc.run)
	}
}

// Property: whatever happens, Best is either not direct or one of the
// peer's current candidates (network map, call-me or peer-reflexive).
func TestBestIsACandidate(t *testing.T) {
	addrs := []netip.AddrPort{a1, a2, a3, ap("10.9.9.9:1"), ap("[2001:db8::1]:51820"), ap("198.51.100.1:7")}
	for seed := range uint64(200) {
		r := rand.New(rand.NewPCG(seed, 1))
		cfg := Config{DirectFirst: r.IntN(2) == 0}
		s := newSim(t, cfg)
		allowed := map[[32]byte]map[netip.AddrPort]bool{}
		for _, a := range addrs {
			s.link(a, r.IntN(2) == 0, time.Duration(r.IntN(100))*time.Millisecond)
		}
		for range 40 {
			switch r.IntN(5) {
			case 0:
				var ps []Peer
				for i := range byte(r.IntN(3)) {
					k := key(i)
					p := Peer{Key: k, Probe: r.IntN(4) > 0, Relay: r.IntN(2) == 0}
					for _, a := range addrs {
						if r.IntN(3) == 0 {
							p.Direct = append(p.Direct, a)
						}
					}
					p.Advertised = r.IntN(len(p.Direct) + 1)
					ps = append(ps, p)
					m := map[netip.AddrPort]bool{}
					for _, a := range p.Direct {
						m[a] = true
					}
					// Learned candidates survive a network map change.
					for a := range allowed[k] {
						m[a] = true
					}
					allowed[k] = m
				}
				for k := range allowed {
					if !slices.ContainsFunc(ps, func(p Peer) bool { return p.Key == k }) {
						delete(allowed, k)
					}
				}
				s.setPeers(ps...)
			case 1:
				k, a := key(byte(r.IntN(3))), addrs[r.IntN(len(addrs))]
				s.sel.PingFrom(k, a, s.now())
				if allowed[k] != nil {
					allowed[k][a] = true
				}
			case 2:
				k, a := key(byte(r.IntN(3))), addrs[r.IntN(len(addrs))]
				s.sel.CallMe(k, []netip.AddrPort{a}, s.now())
				if allowed[k] != nil {
					allowed[k][a] = true
				}
			case 3:
				a := addrs[r.IntN(len(addrs))]
				s.link(a, !s.links[a].up, time.Duration(r.IntN(100))*time.Millisecond)
			case 4:
				s.sel.Pong(key(byte(r.IntN(3))), addrs[r.IntN(len(addrs))], [12]byte{byte(r.IntN(3))}, s.now())
			}
			s.observe()
			s.run(time.Duration(r.IntN(5000)) * time.Millisecond)
			for k, rt := range s.sel.Snapshot() {
				if rt.Kind == Direct && !allowed[k][rt.Addr] {
					t.Fatalf("seed %d: peer %x on %s, candidates %v", seed, k[0], rt.Addr, allowed[k])
				}
				if rt.Kind == "" {
					t.Fatalf("seed %d: empty kind", seed)
				}
			}
		}
	}
}

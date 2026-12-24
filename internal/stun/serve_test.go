package stun

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func startServe(t *testing.T, lim Limiter) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, pc, lim) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("Serve did not return after cancel")
		}
		pc.Close()
	})
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// exchange sends req and returns the answer, or nil if none came in wait.
func exchange(t *testing.T, c *net.UDPConn, to netip.AddrPort, req []byte, wait time.Duration) []byte {
	t.Helper()
	if _, err := c.WriteToUDPAddrPort(req, to); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	b := make([]byte, 1500)
	n, _, err := c.ReadFromUDPAddrPort(b)
	if err != nil {
		return nil
	}
	return b[:n]
}

func TestServeAnswersMapping(t *testing.T) {
	c, srv := startServe(t, nil)
	var id TxID
	copy(id[:], "serve-test!!")
	resp := exchange(t, c, srv, Request(id), 2*time.Second)
	gotID, mapped, err := ParseResponse(resp)
	if err != nil || gotID != id {
		t.Fatalf("response %x: %v", resp, err)
	}
	if want := c.LocalAddr().(*net.UDPAddr).AddrPort(); mapped != want {
		t.Fatalf("mapped %s, want %s", mapped, want)
	}
	if len(resp) != ResponseLen4 {
		t.Fatalf("response is %d B", len(resp))
	}
}

func TestServeDropsShortAndForeign(t *testing.T) {
	c, srv := startServe(t, nil)
	var id TxID
	full := Request(id)
	bare := header(typeBindingRequest, 0, id) // 20 B: generic third-party STUN
	short := header(typeBindingRequest, 8, id)
	short = append(short, 0, 0x26, 0, 4, 0, 0, 0, 0) // 28 B < 32 B answer
	badLen := append([]byte(nil), full...)
	binary.BigEndian.PutUint16(badLen[2:], 40)
	for name, b := range map[string][]byte{
		"bare 20 B request": bare,
		"28 B request":      short,
		"length mismatch":   badLen,
		"a response":        Response(id, netip.MustParseAddrPort("192.0.2.1:1")),
		"wireguard":         append([]byte{1, 0, 0, 0}, make([]byte, 144)...),
		"probe":             append([]byte("RLNP\x01"), make([]byte, 80)...),
	} {
		if resp := exchange(t, c, srv, b, 150*time.Millisecond); resp != nil {
			t.Errorf("%s: answered %x", name, resp)
		}
	}
	// The server still works afterwards.
	if exchange(t, c, srv, full, 2*time.Second) == nil {
		t.Fatal("no answer to a padded request")
	}
}

func TestServeRefusedByLimiter(t *testing.T) {
	c, srv := startServe(t, denyAll{})
	if resp := exchange(t, c, srv, Request(TxID{}), 150*time.Millisecond); resp != nil {
		t.Fatalf("answered despite limiter: %x", resp)
	}
}

type denyAll struct{}

func (denyAll) Allow(netip.Addr) bool { return false }

func TestServeReturnsOnPacketConnError(t *testing.T) {
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	if err := Serve(context.Background(), pc, nil); err == nil {
		t.Fatal("Serve on a closed conn returned nil")
	}
}

func TestAnswerRatioV6(t *testing.T) {
	var id TxID
	// A 64 B relnet request covers the 44 B IPv6 answer; a 40 B one does not.
	if r := answer(Request(id), netip.MustParseAddrPort("[2001:db8::1]:9")); len(r) != ResponseLen6 {
		t.Fatalf("v6 answer %d B", len(r))
	}
	req := header(typeBindingRequest, 20, id)
	req = append(req, 0, 0x26, 0, 16)
	req = append(req, make([]byte, 16)...)
	if r := answer(req, netip.MustParseAddrPort("[2001:db8::1]:9")); r != nil {
		t.Fatalf("40 B request got a %d B v6 answer", len(r))
	}
	if r := answer(req, netip.MustParseAddrPort("192.0.2.1:9")); len(r) != ResponseLen4 {
		t.Fatalf("40 B request, v4 source: %d B", len(r))
	}
}

func newTestLimiter(c LimiterConfig) (*limiter, *time.Time) {
	l := NewLimiter(c).(*limiter)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	return l, &now
}

// One source sending 1000 requests/s for 10 s gets about burst + 10 s ×
// PerIP answers, not 10 000.
func TestLimiterPerIPClipped(t *testing.T) {
	l, now := newTestLimiter(LimiterConfig{})
	src := netip.MustParseAddr("198.51.100.7")
	allowed := 0
	for range 10_000 {
		if l.Allow(src) {
			allowed++
		}
		*now = now.Add(time.Millisecond)
	}
	if want := 20 + 10*5; allowed < want-2 || allowed > want+2 {
		t.Fatalf("allowed %d of 10000, want ≈ %d", allowed, want)
	}
	// Another source is unaffected.
	if !l.Allow(netip.MustParseAddr("198.51.100.8")) {
		t.Fatal("other source refused")
	}
}

// Many sources at once are capped by the global bucket.
func TestLimiterGlobalCap(t *testing.T) {
	l, now := newTestLimiter(LimiterConfig{Global: 100})
	allowed := 0
	for i := range 5000 { // 5000 distinct IPs within 1 s
		if l.Allow(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})) {
			allowed++
		}
		*now = now.Add(200 * time.Microsecond)
	}
	if allowed < 100 || allowed > 202 {
		t.Fatalf("allowed %d, want ≈ 100 + 100/s × 1 s", allowed)
	}
}

// A flood of spoofed sources never grows the limiter past Size.
func TestLimiterMemoryBounded(t *testing.T) {
	l, now := newTestLimiter(LimiterConfig{Size: 1024})
	for i := range 1_000_000 {
		l.Allow(netip.AddrFrom4([4]byte{byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}))
		if i%1000 == 0 {
			*now = now.Add(time.Millisecond)
		}
	}
	if len(l.byIP) != 1024 || l.lru.Len() != 1024 {
		t.Fatalf("limiter holds %d/%d sources, want 1024", len(l.byIP), l.lru.Len())
	}
}

func FuzzParseResponse(f *testing.F) {
	var id TxID
	f.Add(Response(id, netip.MustParseAddrPort("192.0.2.3:51881")))
	f.Add(Response(id, netip.MustParseAddrPort("[2001:db8::1]:1")))
	f.Add(Request(id))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		gotID, ap, err := ParseResponse(b)
		if err != nil {
			return
		}
		if !ap.IsValid() {
			t.Fatalf("parsed invalid address from %x", b)
		}
		again, ap2, err := ParseResponse(Response(gotID, ap))
		if want := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()); err != nil || again != gotID || ap2 != want {
			t.Fatalf("re-encode of %s: %s %v", ap, ap2, err)
		}
	})
}

// Whatever comes in, an answer is never longer than the request.
func FuzzAnswer(f *testing.F) {
	var id TxID
	f.Add(Request(id), true)
	f.Add(header(typeBindingRequest, 0, id), false)
	f.Fuzz(func(t *testing.T, b []byte, v6 bool) {
		src := netip.MustParseAddrPort("192.0.2.1:7")
		if v6 {
			src = netip.MustParseAddrPort("[2001:db8::7]:7")
		}
		if r := answer(b, src); r != nil && len(r) > len(b) {
			t.Fatalf("%d B answer to %d B request", len(r), len(b))
		}
	})
}

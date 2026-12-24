package pathbind

// Probe wiring for the B3 tests: they run on stream P's real probe.Box
// and pathsel.Selector; fakeBox below only plays an attacker.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"relnet/internal/probe"
)

// probeDeps configures n's Bind with probes (real probe.Key, probe.Box
// and pathsel through Config.Probe) and sets self to its public key.
func probeDeps(t testing.TB, o *nodeOpts, self *[32]byte) {
	k, err := probe.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	*self = k.Public()
	prev := o.cfg
	o.cfg = func(c *Config) {
		c.Probe = k
		if prev != nil {
			prev(c)
		}
	}
}

// fakeBox is a probe.Box with real wire framing and toy authentication:
// TestForgedProbeIgnored uses it as a forger that knows a peer's public
// probe key but not its secret.

type fakeBox struct {
	mu    sync.Mutex
	self  [32]byte
	peers map[[32]byte]bool
	seen  map[[32]byte]map[[12]byte]bool
}

func newFakeBox(self [32]byte) *fakeBox {
	return &fakeBox{self: self, peers: map[[32]byte]bool{}, seen: map[[32]byte]map[[12]byte]bool{}}
}

func fakeTag(to, from [32]byte, body []byte) []byte {
	h := sha256.New()
	h.Write(to[:])
	h.Write(from[:])
	h.Write(body)
	return h.Sum(nil)[:16]
}

func putAddr(b []byte, a netip.AddrPort) []byte {
	m, _ := a.MarshalBinary()
	return append(append(b, byte(len(m))), m...)
}

func getAddr(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return netip.AddrPort{}, nil, errors.New("short")
	}
	var a netip.AddrPort
	err := a.UnmarshalBinary(b[1 : 1+b[0]])
	return a, b[1+b[0]:], err
}

func (f *fakeBox) Seal(to [32]byte, m probe.Msg) ([]byte, error) {
	body := append([]byte{byte(m.Kind)}, m.TxID[:]...)
	switch m.Kind {
	case probe.Pong:
		body = putAddr(body, m.Observed)
	case probe.CallMe:
		body = append(body, byte(len(m.Candidates)))
		for _, c := range m.Candidates {
			body = putAddr(body, c)
		}
	}
	pkt := append([]byte(probe.Magic), f.self[:]...)
	pkt = append(pkt, make([]byte, 12)...)
	pkt = append(pkt, body...)
	return append(pkt, fakeTag(to, f.self, body)...), nil
}

func (f *fakeBox) Open(pkt []byte) ([32]byte, probe.Msg, error) {
	var from [32]byte
	var m probe.Msg
	if !probe.Is(pkt) || len(pkt) < probe.Overhead+13 {
		return from, m, errors.New("fakebox: short")
	}
	copy(from[:], pkt[5:37])
	body, tag := pkt[probe.HeaderLen:len(pkt)-16], pkt[len(pkt)-16:]
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.peers[from] || !bytes.Equal(tag, fakeTag(f.self, from, body)) {
		return from, m, errors.New("fakebox: rejected")
	}
	m.Kind = probe.Kind(body[0])
	copy(m.TxID[:], body[1:13])
	rest := body[13:]
	var err error
	switch m.Kind {
	case probe.Ping:
	case probe.Pong:
		m.Observed, rest, err = getAddr(rest)
	case probe.CallMe:
		if len(rest) < 1 || rest[0] > probe.MaxCandidates {
			return from, m, errors.New("fakebox: callme")
		}
		n := int(rest[0])
		rest = rest[1:]
		for range n {
			var a netip.AddrPort
			if a, rest, err = getAddr(rest); err != nil {
				break
			}
			m.Candidates = append(m.Candidates, a)
		}
	default:
		return from, m, errors.New("fakebox: kind")
	}
	if err != nil || len(rest) != 0 {
		return from, m, errors.New("fakebox: body")
	}
	if f.seen[from] == nil {
		f.seen[from] = map[[12]byte]bool{}
	}
	if f.seen[from][m.TxID] {
		return from, m, errors.New("fakebox: replay")
	}
	f.seen[from][m.TxID] = true
	return from, m, nil
}

func (f *fakeBox) SetPeers(keys [][32]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.peers)
	for _, k := range keys {
		f.peers[k] = true
	}
}

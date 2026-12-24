package probe

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixedKey(t testing.TB, priv string) *Key {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(unhex(t, priv))
	if err != nil {
		t.Fatal(err)
	}
	return &Key{priv: k}
}

func newKey(t testing.TB) *Key {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pair returns two boxes that accept each other.
func pair(t testing.TB) (a, b Box, pa, pb [32]byte) {
	ka, kb := newKey(t), newKey(t)
	a, b = NewBox(ka), NewBox(kb)
	pa, pb = ka.Public(), kb.Public()
	a.SetPeers([][32]byte{pb})
	b.SetPeers([][32]byte{pa})
	return a, b, pa, pb
}

// docs/PROTOCOL-M3.md §5.1.
const (
	vecPrivA = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	vecPubA  = "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
	vecPrivB = "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
	vecPubB  = "64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d48466"
	vecECDH  = "26c2c17fdb82161cb21ad16e721315355b64d1763119b10bfc962530dc7cc163"
	vecK     = "d33620453682f4de370f7db0cafaddb48b98d7377dfc0275a837e718c7f8a5ab"
)

func TestProtocolVectors(t *testing.T) {
	ka, kb := fixedKey(t, vecPrivA), fixedKey(t, vecPrivB)
	pa, pb := ka.Public(), kb.Public()
	if hex.EncodeToString(pa[:]) != vecPubA || hex.EncodeToString(pb[:]) != vecPubB {
		t.Fatalf("pubs %x %x", pa, pb)
	}
	shared, err := ka.priv.ECDH(kb.priv.PublicKey())
	if err != nil || hex.EncodeToString(shared) != vecECDH {
		t.Fatalf("x25519 %x %v", shared, err)
	}
	// K: AES-256-GCM under the vector K must open what the box seals.
	a := NewBox(ka).(*box)
	b := NewBox(kb)
	b.SetPeers([][32]byte{pa})

	for _, tc := range []struct {
		name, nonce, plaintext, packet string
		m                              Msg
	}{
		{
			"pong", "909192939495969798999a9b",
			"02 a0a1a2a3a4a5a6a7a8a9aaab 04 cb007107 a2a9",
			`524c4e5001 07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c
			909192939495969798999a9b
			fff03533dee2532b76ec1db3ec93f15a6db14f8e2502c4ca7ddca6b1ebe28bfec92ef5eb`,
			Msg{Kind: Pong, TxID: [12]byte(unhex(t, "a0a1a2a3a4a5a6a7a8a9aaab")), Observed: netip.MustParseAddrPort("203.0.113.7:41641")},
		},
		{
			"ping", "c0c1c2c3c4c5c6c7c8c9cacb",
			"01 b0b1b2b3b4b5b6b7b8b9babb",
			`524c4e5001 07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c
			c0c1c2c3c4c5c6c7c8c9cacb
			3a062204b6fb08569dd50c0862eee36c35b575e1d86ca526a2ad8e1ada`,
			Msg{Kind: Ping, TxID: [12]byte(unhex(t, "b0b1b2b3b4b5b6b7b8b9babb"))},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pt, err := encode(tc.m)
			if err != nil || !bytes.Equal(pt, unhex(t, tc.plaintext)) {
				t.Fatalf("plaintext %x %v", pt, err)
			}
			want := unhex(t, tc.packet)
			got, err := a.seal(pb, tc.m, [12]byte(unhex(t, tc.nonce)))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("packet\n got %x\nwant %x (%v)", got, want, err)
			}
			// The vector K opens it too (both sides derive the same K).
			aead, _ := b.(*box).derive(pa)
			ref, _ := a.derive(pb)
			if !bytes.Equal(aead.Seal(nil, make([]byte, 12), nil, nil), ref.Seal(nil, make([]byte, 12), nil, nil)) {
				t.Fatal("A and B derived different keys")
			}
			checkVectorK(t, want, pt)

			from, m, err := b.Open(want)
			if err != nil || from != pa || !msgEqual(m, tc.m) {
				t.Fatalf("open: %x %+v %v", from, m, err)
			}
			// Any single bit flip fails (fresh box: no replay state).
			for i := range len(want) * 8 {
				bb := NewBox(kb)
				bb.SetPeers([][32]byte{pa})
				bad := bytes.Clone(want)
				bad[i/8] ^= 1 << (i % 8)
				if _, _, err := bb.Open(bad); err == nil {
					t.Fatalf("bit %d flipped still opens", i)
				}
			}
		})
	}
}

// checkVectorK opens pkt with the K of the vectors directly.
func checkVectorK(t *testing.T, pkt, plaintext []byte) {
	t.Helper()
	g := gcmFromKey(t, unhex(t, vecK))
	pt, err := g.Open(nil, pkt[37:HeaderLen], pkt[HeaderLen:], pkt[:37])
	if err != nil || !bytes.Equal(pt, plaintext) {
		t.Fatalf("vector K: %x %v", pt, err)
	}
}

func msgEqual(a, b Msg) bool {
	if a.Kind != b.Kind || a.TxID != b.TxID || a.Observed != b.Observed || len(a.Candidates) != len(b.Candidates) {
		return false
	}
	for i := range a.Candidates {
		if a.Candidates[i] != b.Candidates[i] {
			return false
		}
	}
	return true
}

func TestRoundTrip(t *testing.T) {
	a, b, pa, pb := pair(t)
	cands := make([]netip.AddrPort, MaxCandidates)
	for i := range cands {
		cands[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), uint16(51820+i))
	}
	cands[7] = netip.MustParseAddrPort("[2001:db8::7]:41641")
	for i, m := range []Msg{
		{Kind: Ping, TxID: [12]byte{1}},
		{Kind: Pong, TxID: [12]byte{2}, Observed: netip.MustParseAddrPort("[2001:db8::1]:9")},
		{Kind: Pong, TxID: [12]byte{3}, Observed: netip.MustParseAddrPort("[::ffff:198.51.100.1]:9")},
		{Kind: CallMe, TxID: [12]byte{4}, Candidates: cands},
		{Kind: CallMe, TxID: [12]byte{5}},
	} {
		pkt, err := a.Seal(pb, m)
		if err != nil {
			t.Fatalf("%d: seal %v", i, err)
		}
		from, got, err := b.Open(pkt)
		if m.Observed.IsValid() {
			m.Observed = netip.AddrPortFrom(m.Observed.Addr().Unmap(), m.Observed.Port())
		}
		if err != nil || from != pa || !msgEqual(got, m) {
			t.Fatalf("%d: %+v %v", i, got, err)
		}
	}
	// And back.
	pkt, _ := b.Seal(pa, Msg{Kind: Ping, TxID: [12]byte{9}})
	if from, _, err := a.Open(pkt); err != nil || from != pb {
		t.Fatalf("b→a: %v", err)
	}
}

func TestSealRejectsBadMessages(t *testing.T) {
	a, _, _, pb := pair(t)
	for name, m := range map[string]Msg{
		"unknown kind":      {Kind: 9},
		"pong w/o observed": {Kind: Pong},
		"9 candidates":      {Kind: CallMe, Candidates: make([]netip.AddrPort, 9)},
		"invalid candidate": {Kind: CallMe, Candidates: []netip.AddrPort{{}}},
	} {
		if _, err := a.Seal(pb, m); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	// A low-order (all-zero) peer key cannot be sealed to.
	if _, err := a.Seal([32]byte{}, Msg{Kind: Ping}); err == nil {
		t.Error("sealed to the zero key")
	}
}

func TestReplayRejected(t *testing.T) {
	a, b, _, pb := pair(t)
	m := Msg{Kind: Ping, TxID: [12]byte{7}}
	pkt, _ := a.Seal(pb, m)
	if _, _, err := b.Open(pkt); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Open(pkt); !errors.Is(err, ErrReplay) {
		t.Fatalf("same packet again: %v", err)
	}
	// Same TxID under a fresh nonce is a replay too.
	pkt2, _ := a.Seal(pb, m)
	if _, _, err := b.Open(pkt2); !errors.Is(err, ErrReplay) {
		t.Fatalf("same txid, new nonce: %v", err)
	}
	// The window survives a SetPeers that keeps the sender.
	b.SetPeers([][32]byte{a.(*box).pub, {1}})
	if _, _, err := b.Open(pkt); !errors.Is(err, ErrReplay) {
		t.Fatalf("after SetPeers: %v", err)
	}
	// Window is bounded: after ReplayWindow newer txids the oldest is forgotten.
	for i := range ReplayWindow {
		p, _ := a.Seal(pb, Msg{Kind: Ping, TxID: [12]byte{0xff, byte(i >> 8), byte(i)}})
		if _, _, err := b.Open(p); err != nil {
			t.Fatalf("txid %d: %v", i, err)
		}
	}
	if n := len(b.(*box).peers[a.(*box).pub].seen.set); n != ReplayWindow {
		t.Fatalf("replay set holds %d", n)
	}
}

func TestForgedSenderRejected(t *testing.T) {
	a, b, pa, pb := pair(t)
	// C is a peer of B too, but claims to be A.
	kc := newKey(t)
	c := NewBox(kc)
	c.SetPeers([][32]byte{pb})
	b.SetPeers([][32]byte{pa, kc.Public()})
	pkt, _ := c.Seal(pb, Msg{Kind: Pong, TxID: [12]byte{1}, Observed: netip.MustParseAddrPort("192.0.2.66:1")})
	copy(pkt[len(Magic):], pa[:])
	if _, _, err := b.Open(pkt); !errors.Is(err, ErrInvalid) {
		t.Fatalf("forged sender: %v", err)
	}
	// A packet from A, re-sealed header by C: still fails.
	good, _ := a.Seal(pb, Msg{Kind: Ping, TxID: [12]byte{2}})
	kcPub := kc.Public()
	copy(good[len(Magic):], kcPub[:])
	if _, _, err := b.Open(good); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sender swapped: %v", err)
	}
	// A packet sealed for someone else does not open at B.
	other := newKey(t)
	toOther, _ := a.Seal(other.Public(), Msg{Kind: Ping, TxID: [12]byte{3}})
	if _, _, err := b.Open(toOther); !errors.Is(err, ErrInvalid) {
		t.Fatalf("for another recipient: %v", err)
	}
}

func TestNonPeerRejected(t *testing.T) {
	a, b, _, pb := pair(t)
	pkt, _ := a.Seal(pb, Msg{Kind: Ping, TxID: [12]byte{1}})
	b.SetPeers(nil)
	if _, _, err := b.Open(pkt); !errors.Is(err, ErrNotPeer) {
		t.Fatalf("after removal: %v", err)
	}
	fresh := NewBox(newKey(t))
	pkt2, _ := NewBox(newKey(t)).Seal(fresh.(*box).pub, Msg{Kind: Ping})
	if _, _, err := fresh.Open(pkt2); !errors.Is(err, ErrNotPeer) {
		t.Fatalf("before any SetPeers: %v", err)
	}
	for name, p := range map[string][]byte{
		"empty":     nil,
		"magic":     []byte(Magic),
		"short":     pkt[:Overhead-1],
		"bad magic": append([]byte("RLNP\x02"), pkt[5:]...),
	} {
		if _, _, err := b.Open(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Plaintexts that authenticate but break the format are dropped.
func TestMalformedPlaintextRejected(t *testing.T) {
	ka, kb := newKey(t), newKey(t)
	a, b := NewBox(ka).(*box), NewBox(kb)
	b.SetPeers([][32]byte{ka.Public()})
	pb := kb.Public()
	tx := strings.Repeat("\x01", 12)
	for name, pt := range map[string]string{
		"short":          "\x01" + tx[:11],
		"unknown kind":   "\x09" + tx,
		"ping trailing":  "\x01" + tx + "\x00",
		"pong no addr":   "\x02" + tx,
		"bad family":     "\x02" + tx + "\x05\x01\x02\x03\x04\x00\x01",
		"short v4":       "\x02" + tx + "\x04\x01\x02\x03\x04\x00",
		"mapped v6":      "\x02" + tx + "\x06" + "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x01\x02\x03\x04" + "\x00\x01",
		"pong trailing":  "\x02" + tx + "\x04\x01\x02\x03\x04\x00\x01\x00",
		"callme no n":    "\x03" + tx,
		"callme 9":       "\x03" + tx + "\x09" + strings.Repeat("\x04\x01\x02\x03\x04\x00\x01", 9),
		"callme missing": "\x03" + tx + "\x02" + "\x04\x01\x02\x03\x04\x00\x01",
	} {
		pkt := rawSeal(t, a, pb, []byte(pt))
		if _, _, err := b.Open(pkt); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func rawSeal(t *testing.T, a *box, to [32]byte, pt []byte) []byte {
	t.Helper()
	aead, err := a.derive(to)
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte(Magic), a.pub[:]...)
	out = append(out, make([]byte, 12)...)
	return aead.Seal(out, out[37:49], pt, out[:37])
}

func TestKeyNotPrinted(t *testing.T) {
	k := fixedKey(t, vecPrivA)
	raw := k.priv.Bytes()
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		out := fmt.Sprintf(f, k)
		if strings.Contains(out, hex.EncodeToString(raw)) || strings.Contains(out, string(raw)) || strings.Contains(out, "0102030405") {
			t.Fatalf("%s leaks the key: %s", f, out)
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	a, b, _, pb := pair(t)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 200 {
				pkt, err := a.Seal(pb, Msg{Kind: Ping, TxID: [12]byte{byte(g), byte(i)}})
				if err != nil {
					t.Error(err)
					return
				}
				if _, _, err := b.Open(pkt); err != nil {
					t.Error(err)
					return
				}
				if i%50 == 0 {
					b.SetPeers([][32]byte{a.(*box).pub})
				}
			}
		})
	}
	wg.Wait()
}

func FuzzOpen(f *testing.F) {
	ka, kb := fixedKey(f, vecPrivA), fixedKey(f, vecPrivB)
	a := NewBox(ka)
	pb := kb.Public()
	for _, m := range []Msg{
		{Kind: Ping},
		{Kind: Pong, Observed: netip.MustParseAddrPort("192.0.2.1:1")},
		{Kind: CallMe, Candidates: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:2")}},
	} {
		p, _ := a.Seal(pb, m)
		f.Add(p)
	}
	f.Add([]byte(Magic))
	f.Fuzz(func(t *testing.T, pkt []byte) {
		b := NewBox(kb)
		b.SetPeers([][32]byte{ka.Public()})
		from, m, err := b.Open(pkt)
		if err != nil {
			return
		}
		if from != ka.Public() || len(m.Candidates) > MaxCandidates {
			t.Fatalf("opened %x %+v", from, m)
		}
	})
}

// decode accepts exactly what encode produces.
func FuzzDecode(f *testing.F) {
	for _, m := range []Msg{
		{Kind: Ping},
		{Kind: Pong, Observed: netip.MustParseAddrPort("[2001:db8::1]:1")},
		{Kind: CallMe, Candidates: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:2")}},
	} {
		pt, _ := encode(m)
		f.Add(pt)
	}
	f.Fuzz(func(t *testing.T, pt []byte) {
		m, err := decode(pt)
		if err != nil {
			return
		}
		again, err := encode(m)
		if err != nil || !bytes.Equal(again, pt) {
			t.Fatalf("decode/encode %x → %+v → %x %v", pt, m, again, err)
		}
	})
}

func gcmFromKey(t *testing.T, k []byte) cipher.AEAD {
	t.Helper()
	blk, err := aes.NewCipher(k)
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

package probe

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
)

// Errors returned by Box.Open (pathbind counts drops by reason).
var (
	ErrInvalid = errors.New("probe: invalid packet")
	ErrNotPeer = errors.New("probe: sender is not a peer")
	ErrReplay  = errors.New("probe: replayed txid")
)

const (
	hkdfSalt = "relnet-probe/1"
	keyLen   = 32
	nonceLen = 12
	// ReplayWindow is how many TxIDs Open remembers per sender (FIFO, so
	// memory per peer is fixed). Pings go out at most a few per second per
	// candidate, so this spans well over a minute of traffic.
	ReplayWindow = 256
)

// NewBox returns a Box sealing and opening with k. It accepts no sender
// until SetPeers. Safe for concurrent use.
func NewBox(k *Key) Box {
	return &box{key: k, pub: k.Public(), peers: map[[32]byte]*peer{}}
}

type box struct {
	key *Key
	pub [32]byte

	mu    sync.Mutex
	peers map[[32]byte]*peer
}

// peer is the cached symmetric state for one sender/recipient.
type peer struct {
	aead cipher.AEAD
	seen replay
}

func (b *box) SetPeers(keys [][32]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := make(map[[32]byte]*peer, len(keys))
	for _, k := range keys {
		if p, ok := b.peers[k]; ok {
			next[k] = p // keep its derived key and replay window
		} else if _, ok := next[k]; !ok {
			next[k] = nil // derived lazily on first use
		}
	}
	b.peers = next
}

// peerLocked returns the state for k, deriving its key if needed; ok is
// false if k is not a peer.
func (b *box) peerLocked(k [32]byte) (p *peer, ok bool, err error) {
	p, ok = b.peers[k]
	if !ok || p != nil {
		return p, ok, nil
	}
	aead, err := b.derive(k)
	if err != nil {
		return nil, true, err
	}
	p = &peer{aead: aead}
	b.peers[k] = p
	return p, true, nil
}

// derive is K = HKDF-SHA256(X25519(priv, peerPub), salt, min‖max pubs).
func (b *box) derive(peerPub [32]byte) (cipher.AEAD, error) {
	pub, err := ecdh.X25519().NewPublicKey(peerPub[:])
	if err != nil {
		return nil, err
	}
	shared, err := b.key.priv.ECDH(pub)
	if err != nil {
		return nil, err // low-order peer key
	}
	lo, hi := b.pub[:], peerPub[:]
	if bytes.Compare(lo, hi) > 0 {
		lo, hi = hi, lo
	}
	k, err := hkdf.Key(sha256.New, shared, []byte(hkdfSalt), string(lo)+string(hi), keyLen)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func (b *box) Seal(to [32]byte, m Msg) ([]byte, error) {
	var nonce [nonceLen]byte
	_, _ = rand.Read(nonce[:]) // never fails (crypto/rand)
	return b.seal(to, m, nonce)
}

func (b *box) seal(to [32]byte, m Msg, nonce [nonceLen]byte) ([]byte, error) {
	pt, err := encode(m)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var aead cipher.AEAD
	if p, ok, err := b.peerLocked(to); err != nil {
		return nil, err
	} else if ok {
		aead = p.aead
	} else if aead, err = b.derive(to); err != nil { // not a peer (yet): not cached
		return nil, err
	}
	out := make([]byte, 0, Overhead+len(pt))
	out = append(out, Magic...)
	out = append(out, b.pub[:]...)
	out = append(out, nonce[:]...)
	return aead.Seal(out, nonce[:], pt, out[:len(Magic)+32]), nil
}

func (b *box) Open(pkt []byte) (from [32]byte, m Msg, err error) {
	if len(pkt) < Overhead || !Is(pkt) {
		return from, m, ErrInvalid
	}
	from = [32]byte(pkt[len(Magic) : len(Magic)+32])
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok, err := b.peerLocked(from)
	if !ok {
		return from, m, ErrNotPeer
	}
	if err != nil {
		return from, m, ErrInvalid
	}
	pt, err := p.aead.Open(nil, pkt[len(Magic)+32:HeaderLen], pkt[HeaderLen:], pkt[:len(Magic)+32])
	if err != nil {
		return from, m, ErrInvalid
	}
	if m, err = decode(pt); err != nil {
		return from, Msg{}, err
	}
	if !p.seen.add(m.TxID) {
		return from, Msg{}, ErrReplay
	}
	return from, m, nil
}

// replay remembers the last ReplayWindow TxIDs (FIFO).
type replay struct {
	ring [ReplayWindow][12]byte
	n    int
	set  map[[12]byte]struct{}
}

// add records id and reports whether it was new.
func (r *replay) add(id [12]byte) bool {
	if r.set == nil {
		r.set = make(map[[12]byte]struct{}, ReplayWindow)
	}
	if _, dup := r.set[id]; dup {
		return false
	}
	i := r.n % ReplayWindow
	if r.n >= ReplayWindow {
		delete(r.set, r.ring[i])
	}
	r.ring[i] = id
	r.set[id] = struct{}{}
	r.n++
	return true
}

// encode is the plaintext: kind(1) | txid(12) | body (PROTOCOL-M3 §2.2).
func encode(m Msg) ([]byte, error) {
	out := append(make([]byte, 0, 1+12+1+MaxCandidates*19), byte(m.Kind))
	out = append(out, m.TxID[:]...)
	switch m.Kind {
	case Ping:
	case Pong:
		if !m.Observed.IsValid() {
			return nil, errors.New("probe: pong without observed address")
		}
		out = appendAddr(out, m.Observed)
	case CallMe:
		if len(m.Candidates) > MaxCandidates {
			return nil, errors.New("probe: too many call-me candidates")
		}
		out = append(out, byte(len(m.Candidates)))
		for _, c := range m.Candidates {
			if !c.IsValid() {
				return nil, errors.New("probe: invalid call-me candidate")
			}
			out = appendAddr(out, c)
		}
	default:
		return nil, errors.New("probe: unknown kind")
	}
	return out, nil
}

// appendAddr is family(1: 4|6) | ip | port; IPv4 is never sent mapped.
func appendAddr(b []byte, ap netip.AddrPort) []byte {
	a := ap.Addr().Unmap()
	if a.Is4() {
		b = append(b, 4)
	} else {
		b = append(b, 6)
	}
	b = append(b, a.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

// decode parses a plaintext exactly: anything unknown, short or left over
// is ErrInvalid.
func decode(pt []byte) (Msg, error) {
	var m Msg
	if len(pt) < 13 {
		return m, ErrInvalid
	}
	m.Kind = Kind(pt[0])
	copy(m.TxID[:], pt[1:13])
	rest := pt[13:]
	var err error
	switch m.Kind {
	case Ping:
	case Pong:
		if m.Observed, rest, err = readAddr(rest); err != nil {
			return Msg{}, err
		}
	case CallMe:
		if len(rest) < 1 || rest[0] > MaxCandidates {
			return Msg{}, ErrInvalid
		}
		n := int(rest[0])
		rest = rest[1:]
		if n > 0 {
			m.Candidates = make([]netip.AddrPort, n)
		}
		for i := range n {
			if m.Candidates[i], rest, err = readAddr(rest); err != nil {
				return Msg{}, err
			}
		}
	default:
		return Msg{}, ErrInvalid
	}
	if len(rest) != 0 {
		return Msg{}, ErrInvalid
	}
	return m, nil
}

func readAddr(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < 1 {
		return netip.AddrPort{}, nil, ErrInvalid
	}
	var n int
	switch b[0] {
	case 4:
		n = 4
	case 6:
		n = 16
	default:
		return netip.AddrPort{}, nil, ErrInvalid
	}
	if len(b) < 1+n+2 {
		return netip.AddrPort{}, nil, ErrInvalid
	}
	a, _ := netip.AddrFromSlice(b[1 : 1+n])
	if n == 16 && a.Is4In6() {
		return netip.AddrPort{}, nil, ErrInvalid // IPv4 must be family 4
	}
	return netip.AddrPortFrom(a, binary.BigEndian.Uint16(b[1+n:])), b[1+n+2:], nil
}

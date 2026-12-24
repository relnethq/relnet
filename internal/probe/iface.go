// Package probe seals and opens relnet's NAT traversal probes: ping, pong
// and call-me messages between agents, encrypted with ephemeral X25519
// probe keys published in the network map (X25519 + HKDF-SHA256 +
// AES-256-GCM, stdlib only). Wire format: docs/PROTOCOL-M3.md.
//
// Frozen in M3 F0: types and signature assertions here; Is and the format
// constants in demux.go; Key, Box and their bodies belong to stream P
// (key.go, box.go).
package probe

import (
	"crypto/ecdh"
	"net/netip"
)

// Key is a node's ephemeral probe key pair: a new one on every agent start,
// kept in memory only, never written to disk or logs.
type Key struct {
	priv *ecdh.PrivateKey
}

// Kind is the probe message type (byte values frozen by PROTOCOL-M3).
type Kind uint8

const (
	Ping   Kind = 1 // "are you there on this path?"; TxID chosen by the sender
	Pong   Kind = 2 // answer to Ping: same TxID, Observed = the ping's source as seen by the answerer
	CallMe Kind = 3 // sent through the relay: "probe me now at these Candidates" (≤ MaxCandidates)
)

// MaxCandidates bounds Msg.Candidates of a CallMe.
const MaxCandidates = 8

// Msg is a decoded probe. Observed is set only in Pong, Candidates only in
// CallMe. Messages carry no timestamps (no clock dependency between nodes).
type Msg struct {
	Kind       Kind
	TxID       [12]byte
	Observed   netip.AddrPort
	Candidates []netip.AddrPort
}

// Box seals probes to peers and opens probes from peers.
type Box interface {
	// Seal encrypts m to the peer whose probe public key is to.
	Seal(to [32]byte, m Msg) ([]byte, error)
	// Open authenticates and decrypts pkt. It fails for senders not in the
	// last SetPeers, garbage, and a TxID already seen from that sender
	// (anti-replay).
	Open(pkt []byte) (from [32]byte, m Msg, err error)
	// SetPeers replaces the set of probe public keys Open accepts.
	SetPeers(keys [][32]byte)
}

// Frozen signatures.
type (
	NewKeyFunc func() (*Key, error)
	NewBoxFunc func(k *Key) Box
	IsFunc     func(b []byte) bool
)

var (
	_ NewKeyFunc          = NewKey
	_ NewBoxFunc          = NewBox
	_ IsFunc              = Is
	_ func(*Key) [32]byte = (*Key).Public
)

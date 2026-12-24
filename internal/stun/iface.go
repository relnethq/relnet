// Package stun is relnet's minimal STUN (RFC 5389): Binding requests and
// responses with XOR-MAPPED-ADDRESS, nothing else. Agents send requests
// from the WireGuard UDP socket to learn their NAT mapping; the control
// server answers them (Serve). Wire format: docs/PROTOCOL-M3.md.
//
// Frozen in M3 F0: types and signature assertions here; the codec (Is,
// Request, Response, ParseResponse) in codec.go; Serve and the Limiter
// implementation belong to stream P (serve.go).
package stun

import (
	"context"
	"net"
	"net/netip"
)

// TxID is a STUN transaction ID.
type TxID [12]byte

// Limiter decides whether a request from src may be answered. Serve's
// limiter is bounded in memory (fixed-size LRU per source IP, which is
// spoofable) and has a global packets-per-second cap.
type Limiter interface {
	Allow(src netip.Addr) bool
}

// Frozen signatures.
type (
	IsFunc            func(b []byte) bool
	RequestFunc       func(id TxID) []byte
	ResponseFunc      func(id TxID, mapped netip.AddrPort) []byte
	ParseResponseFunc func(b []byte) (TxID, netip.AddrPort, error)
	// ServeFunc answers Binding requests on pc until ctx is done or pc
	// fails. Only requests at least as long as their answer are answered
	// (ratio 1, no amplification); lim may refuse any of them. A nil lim
	// means Serve's default limiter.
	ServeFunc func(ctx context.Context, pc net.PacketConn, lim Limiter) error
)

var (
	_ IsFunc            = Is
	_ RequestFunc       = Request
	_ ResponseFunc      = Response
	_ ParseResponseFunc = ParseResponse
	_ ServeFunc         = Serve
)

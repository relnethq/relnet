package fwd

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// Return-route check (M7, docs/PROTOCOL-M7.md §4.5, Q17): a router that
// keeps the real source (-snat-subnet-routes=false) only works if its LAN
// routes the mesh (100.64.0.0/10) back to it. CheckReturn sends ICMP echo
// requests to a LAN host with the router's mesh address as source: an
// answer that comes back to this host means the LAN has that route.

// CheckReturnFunc is CheckReturn's signature (tests replace it).
type CheckReturnFunc func(ctx context.Context, from, to netip.Addr) (bool, error)

// ErrCheckUnsupported: only Linux routers keep the source (Q14).
var ErrCheckUnsupported = errors.New("fwd: the return-route check needs a Linux router")

const (
	checkTries = 3
	checkWait  = time.Second // per try
)

// echoRequest is an ICMP echo request with id, seq and a fixed payload.
func echoRequest(id, seq uint16) []byte {
	b := make([]byte, 8+16)
	b[0] = 8 // echo request
	binary.BigEndian.PutUint16(b[4:6], id)
	binary.BigEndian.PutUint16(b[6:8], seq)
	copy(b[8:], "relnet-return-ck")
	binary.BigEndian.PutUint16(b[2:4], icmpChecksum(b))
	return b
}

// isEchoReply reports whether b (an ICMP message, no IP header) is the
// echo reply with id and seq.
func isEchoReply(b []byte, id, seq uint16) bool {
	return len(b) >= 8 && b[0] == 0 && b[1] == 0 &&
		binary.BigEndian.Uint16(b[4:6]) == id && binary.BigEndian.Uint16(b[6:8]) == seq
}

// icmpChecksum is the Internet checksum of b (its checksum field zero).
func icmpChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

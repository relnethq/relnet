package pathbind

import (
	"relnet/internal/probe"
	"relnet/internal/stun"
)

// class of a datagram on the shared UDP socket (PROTOCOL-M3 §1).
type class uint8

const (
	classDrop class = iota
	classProbe
	classSTUN
	classWG
)

// classify applies the demux rules in order: probe, STUN, WireGuard, the
// rest is dropped. The classes are disjoint.
func classify(b []byte) class {
	switch {
	case probe.Is(b):
		return classProbe
	case isSTUN(b):
		return classSTUN
	case isWG(b):
		return classWG
	}
	return classDrop
}

// isSTUN: a STUN Binding success response, the only STUN message the Bind
// handles. stun.Is alone also matches WireGuard messages whose index
// happens to hold the cookie bytes (01 00 00 00 21 12 a4 42 ...: found by
// FuzzDemux); the type 0x0101 (b[1] ≠ 0) makes the classes disjoint.
func isSTUN(b []byte) bool {
	return stun.Is(b) && b[0] == 0x01 && b[1] == 0x01
}

// isWG: message type 1-4 in a little-endian u32 (b[1:4] zero).
func isWG(b []byte) bool {
	return len(b) >= 4 && b[0] >= 1 && b[0] <= 4 && b[1] == 0 && b[2] == 0 && b[3] == 0
}

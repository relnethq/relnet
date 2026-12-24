package filter

import (
	"encoding/binary"
	"net/netip"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58

	icmpEchoReply    = 0
	icmpUnreachable  = 3
	icmpEchoRequest  = 8
	icmpTimeExceeded = 11

	// ICMPv6 (M6); normalised to the ICMP values above by parse.
	icmp6Unreachable  = 1
	icmp6PacketTooBig = 2
	icmp6TimeExceeded = 3
	icmp6EchoRequest  = 128
	icmp6EchoReply    = 129
	icmpOther         = 255 // any other ICMPv6 type (NDP, MLD...): never tracked

	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10

	// IPv6 extension headers parse walks (M6).
	ext6HopByHop = 0
	ext6Routing  = 43
	ext6Fragment = 44
	ext6DestOpts = 60
	ext6Max      = 8 // longer chains are dropped
)

// addr is an IP address as the engine keys it: IPv6 as is, IPv4 mapped
// (::ffff:a.b.c.d), so both families share the flow table without
// colliding.
type addr = [16]byte

func addrOf(ip netip.Addr) addr { return ip.As16() }

func ipOf(a addr) netip.Addr { return netip.AddrFrom16(a).Unmap() }

// v4mapped is the prefix of an IPv4 addr.
var v4mapped = [12]byte{10: 0xff, 11: 0xff}

// packet is the part of an IP packet the filter looks at. For ICMP echo
// both ports hold the echo identifier, so a request and its reply share a
// flow key. ICMPv6 is normalised to ICMP (proto, echo and error types), so
// the rules treat both families alike; v6 tells them apart (and the
// addresses, mapped for IPv4, never collide).
type packet struct {
	v6       bool
	proto    uint8
	src, dst addr
	sport    uint16
	dport    uint16
	tcpFlags uint8
	icmpType uint8
	// l4 is where the TCP/UDP/ICMP header starts and end where the packet
	// ends in b (quoted packets of ICMP errors).
	l4, end int
}

// parse decodes an IPv4 or IPv6 packet into p, which must be zero (see
// parseIPv4, parseIPv6).
func parse(b []byte, p *packet) bool {
	if len(b) == 0 {
		return false
	}
	switch b[0] >> 4 {
	case 4:
		return parseIPv4(b, p)
	case 6:
		return parseIPv6(b, p)
	}
	return false
}

// parseIPv4 decodes b. It fails on anything that is not a well-formed IPv4
// packet carrying a complete-enough TCP/UDP/ICMP header (or another protocol,
// whose ports stay zero), and on non-first fragments, which carry no ports.
func parseIPv4(b []byte, p *packet) bool {
	if len(b) < 20 || b[0]>>4 != 4 {
		return false
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < 20 || total < ihl || total > len(b) {
		return false
	}
	if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		return false // non-first fragment
	}
	p.proto = b[9]
	copy(p.src[:12], v4mapped[:])
	copy(p.dst[:12], v4mapped[:])
	copy(p.src[12:], b[12:16])
	copy(p.dst[12:], b[16:20])
	p.l4, p.end = ihl, total
	// parseL4, inlined by hand: the IPv4 hot path (bench without
	// regression against M5).
	l4 := b[ihl:total]
	switch p.proto {
	case protoTCP:
		if len(l4) < 20 {
			return false
		}
		p.sport = binary.BigEndian.Uint16(l4[0:2])
		p.dport = binary.BigEndian.Uint16(l4[2:4])
		p.tcpFlags = l4[13]
	case protoUDP:
		if len(l4) < 8 {
			return false
		}
		p.sport = binary.BigEndian.Uint16(l4[0:2])
		p.dport = binary.BigEndian.Uint16(l4[2:4])
	case protoICMP:
		if len(l4) < 8 {
			return false
		}
		p.icmpType = l4[0]
		if p.icmpType == icmpEchoRequest || p.icmpType == icmpEchoReply {
			id := binary.BigEndian.Uint16(l4[4:6])
			p.sport, p.dport = id, id
		}
	}
	return true
}

// parseL4 fills the ports, flags and ICMP type of p from its L4 header.
func parseL4(p *packet, l4 []byte) bool {
	switch p.proto {
	case protoTCP:
		if len(l4) < 20 {
			return false
		}
		p.sport = binary.BigEndian.Uint16(l4[0:2])
		p.dport = binary.BigEndian.Uint16(l4[2:4])
		p.tcpFlags = l4[13]
	case protoUDP:
		if len(l4) < 8 {
			return false
		}
		p.sport = binary.BigEndian.Uint16(l4[0:2])
		p.dport = binary.BigEndian.Uint16(l4[2:4])
	case protoICMP:
		if len(l4) < 8 {
			return false
		}
		p.icmpType = l4[0]
		if p.icmpType == icmpEchoRequest || p.icmpType == icmpEchoReply {
			id := binary.BigEndian.Uint16(l4[4:6])
			p.sport, p.dport = id, id
		}
	}
	return true
}

// parseIPv6 decodes b like parseIPv4: the fixed header, then the extension
// headers (hop-by-hop only first, destination options, a routing header
// with no segments left, a fragment header) up to the upper layer. It
// fails on malformed packets, on non-first fragments (no ports) and on
// chains longer than ext6Max. ICMPv6 becomes protoICMP with its echo and
// error types mapped to ICMP's (packet too big counts as unreachable);
// other ICMPv6 types get icmpOther.
func parseIPv6(b []byte, p *packet) bool {
	if len(b) < 40 || b[0]>>4 != 6 {
		return false
	}
	total := 40 + int(binary.BigEndian.Uint16(b[4:6]))
	if total > len(b) {
		return false
	}
	p.v6 = true
	copy(p.src[:], b[8:24])
	copy(p.dst[:], b[24:40])
	// Audit A4: an IPv4-mapped address (::ffff:a.b.c.d) in an IPv6 packet
	// would look like IPv4 to the rules (ipOf unmaps), so an IPv6 packet
	// could match an IPv4 LAN or Dst rule. Never valid on the wire (RFC
	// 4291 §2.5.5.2; the kernels drop them too, and nft never matches them:
	// ::ffff:0:0/96 is in neverDst6), so dropped, as nft does.
	if [12]byte(p.src[:12]) == v4mapped || [12]byte(p.dst[:12]) == v4mapped {
		return false
	}
	next, off := b[6], 40
walk:
	for i := 0; ; i++ {
		if i > ext6Max {
			return false
		}
		switch next {
		case ext6HopByHop, ext6DestOpts, ext6Routing:
			if next == ext6HopByHop && i != 0 {
				return false // only right after the fixed header (RFC 8200)
			}
			if off+8 > total {
				return false
			}
			if next == ext6Routing && b[off+3] != 0 {
				return false // source routing through this node: never
			}
			n := (int(b[off+1]) + 1) * 8
			if off+n > total {
				return false
			}
			next, off = b[off], off+n
			continue
		case ext6Fragment:
			if off+8 > total {
				return false
			}
			if binary.BigEndian.Uint16(b[off+2:off+4])&0xfff8 != 0 {
				return false // non-first fragment
			}
			next, off = b[off], off+8
			continue
		}
		break walk
	}
	p.proto = next
	p.l4, p.end = off, total
	if p.proto != protoICMPv6 {
		return parseL4(p, b[off:total])
	}
	l4 := b[off:total]
	if len(l4) < 8 {
		return false
	}
	p.proto = protoICMP
	switch l4[0] {
	case icmp6EchoRequest, icmp6EchoReply:
		p.icmpType = icmpEchoReply
		if l4[0] == icmp6EchoRequest {
			p.icmpType = icmpEchoRequest
		}
		id := binary.BigEndian.Uint16(l4[4:6])
		p.sport, p.dport = id, id
	case icmp6Unreachable, icmp6PacketTooBig:
		p.icmpType = icmpUnreachable
	case icmp6TimeExceeded:
		p.icmpType = icmpTimeExceeded
	default:
		p.icmpType = icmpOther
	}
	return true
}

// parseQuoted decodes the packet an ICMP error quotes (q, after the 8-byte
// ICMP header): usually truncated to its headers + 8 bytes, enough for
// ports and echo identifiers but not for the length checks of parse. Only
// TCP, UDP and echo requests.
func parseQuoted(q []byte, v6 bool) (packet, bool) {
	var p packet
	var l4 []byte
	if !v6 {
		if len(q) < 20 || q[0]>>4 != 4 {
			return p, false
		}
		ihl := int(q[0]&0x0f) * 4
		if ihl < 20 || len(q) < ihl+8 {
			return p, false
		}
		p.proto = q[9]
		copy(p.src[:12], v4mapped[:])
		copy(p.dst[:12], v4mapped[:])
		copy(p.src[12:], q[12:16])
		copy(p.dst[12:], q[16:20])
		l4 = q[ihl:]
	} else {
		if len(q) < 48 || q[0]>>4 != 6 {
			return p, false
		}
		p.v6 = true
		copy(p.src[:], q[8:24])
		copy(p.dst[:], q[24:40])
		p.proto = q[6]
		l4 = q[40:] // extension headers in a quoted packet: not followed
	}
	switch p.proto {
	case protoTCP, protoUDP:
		p.sport = binary.BigEndian.Uint16(l4[0:2])
		p.dport = binary.BigEndian.Uint16(l4[2:4])
	case protoICMP, protoICMPv6:
		if (p.proto == protoICMP) == v6 {
			return p, false
		}
		if (!v6 && l4[0] != icmpEchoRequest) || (v6 && l4[0] != icmp6EchoRequest) {
			return p, false
		}
		p.proto, p.icmpType = protoICMP, icmpEchoRequest
		id := binary.BigEndian.Uint16(l4[4:6])
		p.sport, p.dport = id, id
	default:
		return p, false
	}
	return p, true
}

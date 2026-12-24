package via

// SP7: reference table of the SIIT prototype,
// round trip, FuzzSIIT and the per-packet cost. Packets are built here
// and checked with an independent byte-by-byte checksum (the translator
// adjusts checksums incrementally).
//
//	go test ./internal/via -run 'TestSIIT' -v
//	go test ./internal/via -run '^$' -fuzz FuzzSIIT -fuzztime 10m
//	go test ./internal/via -run '^$' -bench SIIT -benchmem

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
)

var (
	tVia64  = netip.MustParsePrefix("fd7a:115c:a1e0:ffff::/64")
	tMesh64 = netip.MustParsePrefix("fd7a:115c:a1e0:1::/64")
	client4 = netip.MustParseAddr("100.64.0.9")
	host4   = netip.MustParseAddr("192.168.1.10")
	client6 = netip.MustParseAddr("fd7a:115c:a1e0:1::6440:9")
	host6   = netip.MustParseAddr("fd7a:115c:a1e0:ffff:0:8:c0a8:10a") // site 8
	other6  = netip.MustParseAddr("fd7a:115c:a1e0:ffff:0:7:c0a8:10a") // site 7
	r2mesh6 = netip.MustParseAddr("fd7a:115c:a1e0:1::6440:2")
)

func newT(t testing.TB) *SIIT {
	t.Helper()
	tr, err := New(Config{Via64: tVia64, Mesh64: tMesh64, Site: 8, MSS: 1220})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// ---- independent checksum and builders ----

func refCsum(parts ...[]byte) uint16 {
	b := bytes.Join(parts, nil)
	var s uint32
	for i := 0; i < len(b); i += 2 {
		w := uint32(b[i]) << 8
		if i+1 < len(b) {
			w |= uint32(b[i+1])
		}
		s += w
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func ph4(src, dst netip.Addr, proto byte, n int) []byte {
	s, d := src.As4(), dst.As4()
	b := append(append(append([]byte{}, s[:]...), d[:]...), 0, proto, 0, 0)
	binary.BigEndian.PutUint16(b[10:], uint16(n))
	return b
}

func ph6(src, dst netip.Addr, proto byte, n int) []byte {
	s, d := src.As16(), dst.As16()
	b := append(append(append([]byte{}, s[:]...), d[:]...), 0, 0, 0, 0, 0, 0, 0, proto)
	binary.BigEndian.PutUint32(b[32:], uint32(n))
	return b
}

func tcpSeg(sport, dport uint16, flags byte, opts, data []byte) []byte {
	hl := 20 + len(opts)
	b := make([]byte, hl+len(data))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint32(b[4:], 0x01020304)
	b[12] = byte(hl/4) << 4
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:], 64240)
	copy(b[20:], opts)
	copy(b[hl:], data)
	return b
}

func udpDgram(sport, dport uint16, data []byte) []byte {
	b := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], data)
	return b
}

func icmpMsg(typ, code byte, word uint32, body []byte) []byte {
	b := make([]byte, 8+len(body))
	b[0], b[1] = typ, code
	binary.BigEndian.PutUint32(b[4:], word)
	copy(b[8:], body)
	return b
}

// fill4/fill6 compute the transport checksum of l4 (proto) for the given
// addresses (ICMPv4: no pseudo-header).
func fill(l4 []byte, proto byte, src, dst netip.Addr) []byte {
	l4 = bytes.Clone(l4)
	off := map[byte]int{6: 16, 17: 6, 1: 2, 58: 2}[proto]
	l4[off], l4[off+1] = 0, 0
	var ck uint16
	switch {
	case proto == 1:
		ck = refCsum(l4)
	case src.Is4():
		ck = refCsum(ph4(src, dst, proto, len(l4)), l4)
	default:
		ck = refCsum(ph6(src, dst, proto, len(l4)), l4)
	}
	if ck == 0 && proto == 17 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(l4[off:], ck)
	return l4
}

func ip6pkt(src, dst netip.Addr, nh, hop byte, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
	b[6], b[7] = nh, hop
	s, d := src.As16(), dst.As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	copy(b[40:], payload)
	return b
}

func ip4pkt(src, dst netip.Addr, proto, ttl byte, frag uint16, id uint16, opts, payload []byte) []byte {
	hl := 20 + len(opts)
	b := make([]byte, hl+len(payload))
	b[0] = 0x40 | byte(hl/4)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], frag)
	b[8], b[9] = ttl, proto
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	copy(b[20:], opts)
	binary.BigEndian.PutUint16(b[10:], refCsum(b[:hl]))
	copy(b[hl:], payload)
	return b
}

func fragHdr(nh byte, off uint16, more bool, id uint32) []byte {
	b := make([]byte, 8)
	b[0] = nh
	fo := off << 3
	if more {
		fo |= 1
	}
	binary.BigEndian.PutUint16(b[2:], fo)
	binary.BigEndian.PutUint32(b[4:], id)
	return b
}

// ---- checks ----

type pk4 struct {
	b          []byte
	src, dst   netip.Addr
	proto, ttl byte
	df, mf     bool
	off        int // bytes
	id         uint16
	l4         []byte
}

func parse4(t *testing.T, b []byte) pk4 {
	t.Helper()
	if len(b) < 20 || b[0] != 0x45 {
		t.Fatalf("not a 20-byte-header IPv4 packet: % x", b[:min(len(b), 24)])
	}
	if int(binary.BigEndian.Uint16(b[2:])) != len(b) {
		t.Fatalf("total length %d, packet %d", binary.BigEndian.Uint16(b[2:]), len(b))
	}
	if refCsum(b[:20]) != 0 {
		t.Fatalf("bad IPv4 header checksum")
	}
	fw := binary.BigEndian.Uint16(b[6:])
	return pk4{b: b, src: netip.AddrFrom4([4]byte(b[12:16])), dst: netip.AddrFrom4([4]byte(b[16:20])), proto: b[9], ttl: b[8],
		df: fw&0x4000 != 0, mf: fw&0x2000 != 0, off: int(fw&0x1fff) * 8, id: binary.BigEndian.Uint16(b[4:]), l4: b[20:]}
}

type pk6 struct {
	b        []byte
	src, dst netip.Addr
	nh, hop  byte
	frag     []byte // fragment header, if any
	l4       []byte
}

func parse6t(t *testing.T, b []byte) pk6 {
	t.Helper()
	if len(b) < 40 || b[0]>>4 != 6 || int(binary.BigEndian.Uint16(b[4:]))+40 != len(b) {
		t.Fatalf("bad IPv6 packet (len %d)", len(b))
	}
	p := pk6{b: b, src: netip.AddrFrom16([16]byte(b[8:24])), dst: netip.AddrFrom16([16]byte(b[24:40])), nh: b[6], hop: b[7], l4: b[40:]}
	if p.nh == 44 {
		p.frag, p.nh, p.l4 = b[40:48], b[40], b[48:]
	}
	return p
}

func l4ok4(p pk4) bool {
	if p.proto == 1 {
		return refCsum(p.l4) == 0
	}
	return refCsum(ph4(p.src, p.dst, p.proto, len(p.l4)), p.l4) == 0
}

func l4ok6(p pk6) bool { return refCsum(ph6(p.src, p.dst, p.nh, len(p.l4)), p.l4) == 0 }

func mssOf(seg []byte) uint16 {
	hl := int(seg[12]>>4) * 4
	for o := seg[20:hl]; len(o) >= 4; o = o[o[1]:] {
		if o[0] == 2 {
			return binary.BigEndian.Uint16(o[2:])
		}
		if o[0] == 1 {
			o = o[1:]
			continue
		}
	}
	return 0
}

var mss1440 = []byte{2, 4, 0x05, 0xa0, 1, 1, 4, 2} // MSS 1440, NOP NOP SACK-perm
var mss1460 = []byte{2, 4, 0x05, 0xb4}

// ---- the reference table ----

type refCase struct {
	name  string
	in    []byte
	want  Reason
	check func(t *testing.T, fwd [][]byte, back []byte)
}

func one4(t *testing.T, fwd [][]byte) pk4 {
	t.Helper()
	if len(fwd) != 1 {
		t.Fatalf("%d packets, want 1", len(fwd))
	}
	return parse4(t, fwd[0])
}

func one6(t *testing.T, fwd [][]byte) pk6 {
	t.Helper()
	if len(fwd) != 1 {
		t.Fatalf("%d packets, want 1", len(fwd))
	}
	return parse6t(t, fwd[0])
}

func addrs4(t *testing.T, p pk4, src, dst netip.Addr) {
	t.Helper()
	if p.src != src || p.dst != dst {
		t.Fatalf("addresses %v → %v, want %v → %v", p.src, p.dst, src, dst)
	}
}

func addrs6(t *testing.T, p pk6, src, dst netip.Addr) {
	t.Helper()
	if p.src != src || p.dst != dst {
		t.Fatalf("addresses %v → %v, want %v → %v", p.src, p.dst, src, dst)
	}
}

func refCases6to4() []refCase {
	var cs []refCase
	add := func(name string, in []byte, want Reason, check func(*testing.T, [][]byte, []byte)) {
		cs = append(cs, refCase{"6to4/" + name, in, want, check})
	}
	tcp6 := func(src, dst netip.Addr, flags byte, opts, data []byte) []byte {
		return ip6pkt(src, dst, 6, 63, fill(tcpSeg(40000, 443, flags, opts, data), 6, src, dst))
	}
	udp6 := func(src, dst netip.Addr, data []byte) []byte {
		return ip6pkt(src, dst, 17, 63, fill(udpDgram(40000, 53, data), 17, src, dst))
	}
	echo6 := func(typ byte, data []byte) []byte {
		return ip6pkt(client6, host6, 58, 63, fill(icmpMsg(typ, 0, 0x12340001, data), 58, client6, host6))
	}

	add("tcp-syn-mss-clamp", tcp6(client6, host6, 0x02, mss1440, nil), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		addrs4(t, p, client4, host4)
		if p.proto != 6 || p.ttl != 63 || p.df || p.mf || !l4ok4(p) || mssOf(p.l4) != 1220 {
			t.Fatalf("proto %d ttl %d df %v ck %v mss %d", p.proto, p.ttl, p.df, l4ok4(p), mssOf(p.l4))
		}
	})
	add("tcp-syn-mss-below", tcp6(client6, host6, 0x02, []byte{2, 4, 0x04, 0x00}, nil), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); mssOf(p.l4) != 1024 || !l4ok4(p) {
			t.Fatalf("mss %d (want 1024 untouched)", mssOf(p.l4))
		}
	})
	add("tcp-ack-mss-untouched", tcp6(client6, host6, 0x10, mss1440, []byte("x")), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); mssOf(p.l4) != 1440 || !l4ok4(p) {
			t.Fatalf("mss %d on a non-SYN", mssOf(p.l4))
		}
	})
	add("tcp-1280-df0", tcp6(client6, host6, 0x18, nil, make([]byte, 1220)), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); len(p.b) != 1260 || p.df || !l4ok4(p) {
			t.Fatalf("len %d df %v", len(p.b), p.df)
		}
	})
	add("tcp-1300-df1", tcp6(client6, host6, 0x18, nil, make([]byte, 1240)), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); len(p.b) != 1280 || !p.df || !l4ok4(p) {
			t.Fatalf("len %d df %v", len(p.b), p.df)
		}
	})
	add("tcp-odd-payload", tcp6(client6, host6, 0x18, nil, []byte("abc")), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); !l4ok4(p) || string(p.l4[20:]) != "abc" {
			t.Fatal("bad checksum or payload")
		}
	})
	add("udp", udp6(client6, host6, []byte("hello")), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		addrs4(t, p, client4, host4)
		if p.proto != 17 || !l4ok4(p) || string(p.l4[8:]) != "hello" {
			t.Fatal("bad udp")
		}
	})
	z := udp6(client6, host6, []byte("z"))
	z[40+6], z[40+7] = 0, 0
	add("udp-zero-checksum", z, UDPZero6, nil)
	add("icmp-echo-request", echo6(128, []byte("ping")), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		if p.proto != 1 || p.l4[0] != 8 || p.l4[1] != 0 || !l4ok4(p) || binary.BigEndian.Uint32(p.l4[4:]) != 0x12340001 {
			t.Fatalf("% x", p.l4[:8])
		}
	})
	add("icmp-echo-reply", echo6(129, nil), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.l4[0] != 0 || !l4ok4(p) {
			t.Fatalf("% x", p.l4[:8])
		}
	})
	bad := echo6(128, []byte("ping"))
	bad[len(bad)-1] ^= 0xff
	add("icmp-bad-checksum", bad, Malformed, nil)
	add("other-site", udp6(client6, other6, []byte("x")), NotOurSite, nil)
	add("dst-mesh", udp6(client6, r2mesh6, []byte("x")), NotOurSite, nil)
	add("dst-site0", udp6(client6, netip.MustParseAddr("fd7a:115c:a1e0:ffff::c0a8:10a"), []byte("x")), NotOurSite, nil)
	add("src-pathbind", udp6(netip.MustParseAddr("fd52:4c4e:6574::1"), host6, []byte("x")), BadSource, nil)
	add("src-mesh64-not-cgnat", udp6(netip.MustParseAddr("fd7a:115c:a1e0:1::a00:1"), host6, []byte("x")), BadSource, nil)
	add("src-mesh64-high-bits", udp6(netip.MustParseAddr("fd7a:115c:a1e0:1:1::6440:9"), host6, []byte("x")), BadSource, nil)
	add("src-via", udp6(other6, host6, []byte("x")), BadSource, nil)

	// A UDP datagram of 2000 bytes in two IPv6 fragments.
	big := fill(udpDgram(40000, 9000, bytes.Repeat([]byte("0123456789abcdef"), 125)), 17, client6, host6)
	f1 := ip6pkt(client6, host6, 44, 63, append(fragHdr(17, 0, true, 0xabcd1234), big[:1232]...))
	f2 := ip6pkt(client6, host6, 44, 63, append(fragHdr(17, 1232/8, false, 0xabcd1234), big[1232:]...))
	var got4 [][]byte
	add("udp-frag-first", f1, OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		if !p.mf || p.off != 0 || p.df || p.id != 0x1234 {
			t.Fatalf("mf %v off %d df %v id %x", p.mf, p.off, p.df, p.id)
		}
		got4 = append(got4[:0], p.l4)
	})
	add("udp-frag-second", f2, OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		if p.mf || p.off != 1232 || p.id != 0x1234 {
			t.Fatalf("mf %v off %d id %x", p.mf, p.off, p.id)
		}
		if !bytes.Equal(p.l4, big[1232:]) {
			t.Fatal("non-first fragment changed")
		}
		whole := bytes.Join(append(got4, p.l4), nil)
		if refCsum(ph4(client4, host4, 17, len(whole)), whole) != 0 {
			t.Fatal("reassembled UDP checksum invalid")
		}
	})
	add("icmp-fragment", ip6pkt(client6, host6, 44, 63, append(fragHdr(58, 0, true, 7), make([]byte, 64)...)), ICMPFragment, nil)
	hbh := append([]byte{17, 0, 1, 4, 0, 0, 0, 0}, fill(udpDgram(1, 2, []byte("h")), 17, client6, host6)...)
	add("hop-by-hop-skipped", ip6pkt(client6, host6, 0, 63, hbh), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.proto != 17 || !l4ok4(p) || len(p.l4) != 9 {
			t.Fatal("hop-by-hop not skipped")
		}
	})
	rh := append([]byte{17, 0, 0, 1, 0, 0, 0, 0}, fill(udpDgram(1, 2, []byte("h")), 17, client6, host6)...)
	add("routing-segments-left", ip6pkt(client6, host6, 43, 63, rh), ExtHeader, nil)
	add("hop-limit-0", ip6pkt(client6, host6, 17, 0, fill(udpDgram(1, 2, nil), 17, client6, host6)), TTL, nil)
	add("gre", ip6pkt(client6, host6, 47, 63, make([]byte, 8)), Proto, nil)
	trunc := udp6(client6, host6, []byte("x"))
	add("truncated", trunc[:len(trunc)-1], Malformed, nil)
	add("short", trunc[:30], Malformed, nil)
	tc := udp6(client6, host6, []byte("x"))
	tc[0], tc[1] = 0x6b, 0x80 // traffic class 0xb8
	add("traffic-class", tc, OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.b[1] != 0xb8 {
			t.Fatalf("tos %x", p.b[1])
		}
	})

	// ICMPv6 errors from the client (or r2) about a packet the LAN host
	// sent (via → mesh): the inner packet is translated too.
	innerUDP := ip6pkt(host6, client6, 17, 62, fill(udpDgram(53, 40000, []byte("answer")), 17, host6, client6))
	innerTCP := ip6pkt(host6, client6, 6, 62, fill(tcpSeg(443, 40000, 0x12, mss1460, nil), 6, host6, client6))
	errFrom := func(src netip.Addr, typ, code byte, word uint32, inner []byte) []byte {
		return ip6pkt(src, host6, 58, 63, fill(icmpMsg(typ, code, word, inner), 58, src, host6))
	}
	checkInner4 := func(t *testing.T, p pk4, proto byte) {
		t.Helper()
		in := parse4(t, p.l4[8:])
		addrs4(t, in, host4, client4)
		if in.proto != proto || !l4ok4(in) {
			t.Fatalf("inner proto %d checksum ok %v", in.proto, l4ok4(in))
		}
	}
	add("ptb-to-frag-needed", errFrom(r2mesh6, 2, 0, 1280, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		addrs4(t, p, netip.MustParseAddr("100.64.0.2"), host4)
		if p.l4[0] != 3 || p.l4[1] != 4 || binary.BigEndian.Uint16(p.l4[6:]) != 1260 || !l4ok4(p) {
			t.Fatalf("% x", p.l4[:8])
		}
		checkInner4(t, p, 17)
	})
	add("port-unreachable", errFrom(client6, 1, 4, 0, innerTCP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		if p.l4[0] != 3 || p.l4[1] != 3 || !l4ok4(p) {
			t.Fatalf("% x", p.l4[:8])
		}
		checkInner4(t, p, 6)
	})
	for _, c := range []struct{ code, want byte }{{0, 1}, {1, 10}, {2, 1}, {3, 1}} {
		add(fmt.Sprintf("dest-unreach-%d", c.code), errFrom(client6, 1, c.code, 0, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
			if p := one4(t, f); p.l4[0] != 3 || p.l4[1] != c.want || !l4ok4(p) {
				t.Fatalf("% x", p.l4[:8])
			}
		})
	}
	add("dest-unreach-5", errFrom(client6, 1, 5, 0, innerUDP), ICMPType, nil)
	add("time-exceeded", errFrom(r2mesh6, 3, 0, 0, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.l4[0] != 11 || p.l4[1] != 0 || !l4ok4(p) {
			t.Fatalf("% x", p.l4[:8])
		}
	})
	add("param-problem-ptr6", errFrom(client6, 4, 0, 6, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.l4[0] != 12 || p.l4[4] != 9 || !l4ok4(p) {
			t.Fatalf("% x", p.l4[:8])
		}
	})
	add("param-problem-ptr2", errFrom(client6, 4, 0, 2, innerUDP), ICMPType, nil)
	add("param-problem-next-header", errFrom(client6, 4, 1, 40, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.l4[0] != 3 || p.l4[1] != 2 {
			t.Fatalf("% x", p.l4[:8])
		}
	})
	innerOther := ip6pkt(other6, client6, 17, 62, fill(udpDgram(53, 40000, nil), 17, other6, client6))
	add("error-inner-other-site", errFrom(client6, 1, 4, 0, innerOther), ICMPInner, nil)
	innerEcho := ip6pkt(host6, client6, 58, 62, fill(icmpMsg(129, 0, 0x55, []byte("pong")), 58, host6, client6))
	add("error-inner-echo", errFrom(client6, 3, 0, 0, innerEcho), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		in := parse4(t, p.l4[8:])
		if in.proto != 1 || in.l4[0] != 0 || refCsum(in.l4) != 0 {
			t.Fatalf("inner echo % x ck %v", in.l4[:4], refCsum(in.l4) == 0)
		}
	})
	innerErr := ip6pkt(host6, client6, 58, 62, fill(icmpMsg(1, 4, 0, innerUDP), 58, host6, client6))
	add("error-in-error", errFrom(client6, 1, 4, 0, innerErr), ICMPInner, nil)
	add("truncated-inner", errFrom(client6, 1, 4, 0, innerTCP[:48]), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one4(t, f)
		if !l4ok4(p) || len(p.l4) != 8+20+8 {
			t.Fatalf("len %d", len(p.l4))
		}
	})
	add("neighbor-solicitation", errFrom(client6, 135, 0, 0, nil), ICMPType, nil)
	add("mld", errFrom(client6, 130, 0, 0, nil), ICMPType, nil)
	return cs
}

func refCases4to6() []refCase {
	var cs []refCase
	add := func(name string, in []byte, want Reason, check func(*testing.T, [][]byte, []byte)) {
		cs = append(cs, refCase{"4to6/" + name, in, want, check})
	}
	const df = 0x4000
	tcp4 := func(flags byte, opts, data []byte, frag uint16) []byte {
		return ip4pkt(host4, client4, 6, 63, frag, 77, nil, fill(tcpSeg(443, 40000, flags, opts, data), 6, host4, client4))
	}
	udp4 := func(src, dst netip.Addr, data []byte) []byte {
		return ip4pkt(src, dst, 17, 63, 0, 78, nil, fill(udpDgram(53, 40000, data), 17, src, dst))
	}
	add("tcp-synack-mss-clamp", tcp4(0x12, mss1460, nil, df), OK, func(t *testing.T, f [][]byte, b []byte) {
		p := one6(t, f)
		addrs6(t, p, host6, client6)
		if p.nh != 6 || p.hop != 63 || p.frag != nil || !l4ok6(p) || mssOf(p.l4) != 1220 || b != nil {
			t.Fatalf("nh %d hop %d ck %v mss %d", p.nh, p.hop, l4ok6(p), mssOf(p.l4))
		}
	})
	add("tcp-1260-fits", tcp4(0x18, nil, make([]byte, 1220), df), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one6(t, f); len(p.b) != 1280 || !l4ok6(p) {
			t.Fatalf("len %d", len(p.b))
		}
	})
	add("tcp-df-too-big", tcp4(0x18, nil, make([]byte, 1300), df), TooBig, func(t *testing.T, f [][]byte, b []byte) {
		if f != nil || b == nil {
			t.Fatal("want only an ICMP back")
		}
		p := parse4(t, b)
		addrs4(t, p, client4, host4)
		if p.proto != 1 || p.l4[0] != 3 || p.l4[1] != 4 || binary.BigEndian.Uint16(p.l4[6:]) != 1260 || !l4ok4(p) {
			t.Fatalf("% x", p.l4[:8])
		}
		if q := p.l4[8:]; len(q) != 28 || netip.AddrFrom4([4]byte(q[12:16])) != host4 || netip.AddrFrom4([4]byte(q[16:20])) != client4 {
			t.Fatalf("quote % x", q)
		}
	})
	add("udp", udp4(host4, client4, []byte("answer")), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one6(t, f)
		addrs6(t, p, host6, client6)
		if p.nh != 17 || !l4ok6(p) {
			t.Fatal("bad udp")
		}
	})
	z := ip4pkt(host4, client4, 17, 63, 0, 1, nil, udpDgram(53, 40000, []byte("no checksum")))
	add("udp-zero-checksum-computed", z, OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one6(t, f)
		if binary.BigEndian.Uint16(p.l4[6:]) == 0 || !l4ok6(p) {
			t.Fatal("checksum not computed")
		}
	})
	zf := ip4pkt(host4, client4, 17, 63, 0x2000, 1, nil, udpDgram(53, 40000, make([]byte, 64)))
	add("udp-zero-checksum-fragmented", zf, UDPZeroFrag, nil)
	add("echo-reply", ip4pkt(host4, client4, 1, 63, 0, 3, nil, fill(icmpMsg(0, 0, 0x12340001, []byte("pong")), 1, host4, client4)), OK,
		func(t *testing.T, f [][]byte, _ []byte) {
			p := one6(t, f)
			if p.nh != 58 || p.l4[0] != 129 || !l4ok6(p) {
				t.Fatalf("% x", p.l4[:8])
			}
		})
	add("echo-request", ip4pkt(host4, client4, 1, 63, 0, 3, nil, fill(icmpMsg(8, 0, 1, nil), 1, host4, client4)), OK,
		func(t *testing.T, f [][]byte, _ []byte) {
			if p := one6(t, f); p.l4[0] != 128 || !l4ok6(p) {
				t.Fatalf("% x", p.l4[:8])
			}
		})
	add("dst-not-mesh", udp4(host4, netip.MustParseAddr("192.168.1.20"), nil), BadDest, nil)
	for _, s := range []string{"0.0.0.1", "127.0.0.1", "224.0.0.1", "255.255.255.255", "240.0.0.1", "100.64.0.3"} {
		add("src-"+s, udp4(netip.MustParseAddr(s), client4, nil), BadLANSource, nil)
	}
	add("src-other-private", udp4(netip.MustParseAddr("10.9.8.7"), client4, nil), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one6(t, f); p.src != netip.MustParseAddr("fd7a:115c:a1e0:ffff:0:8:a09:807") {
			t.Fatal(p.src)
		}
	})
	lsrr := []byte{131, 7, 4, 0, 0, 0, 0, 0} // LSRR + EOL padding
	add("lsrr", ip4pkt(host4, client4, 17, 63, 0, 1, lsrr, fill(udpDgram(1, 2, nil), 17, host4, client4)), SourceRoute, nil)
	ts := []byte{1, 68, 7, 5, 0, 0, 0, 0} // NOP + a timestamp option
	add("options-stripped", ip4pkt(host4, client4, 17, 63, 0, 1, ts, fill(udpDgram(1, 2, []byte("o")), 17, host4, client4)), OK,
		func(t *testing.T, f [][]byte, _ []byte) {
			if p := one6(t, f); len(p.l4) != 9 || !l4ok6(p) {
				t.Fatal("options not stripped")
			}
		})
	badck := udp4(host4, client4, nil)
	badck[10] ^= 1
	add("bad-header-checksum", badck, Malformed, nil)
	add("ttl-0", ip4pkt(host4, client4, 17, 0, 0, 1, nil, fill(udpDgram(1, 2, nil), 17, host4, client4)), TTL, nil)
	add("gre", ip4pkt(host4, client4, 47, 63, 0, 1, nil, make([]byte, 8)), Proto, nil)
	add("version-5", []byte{0x55, 0, 0, 20}, Malformed, nil)
	add("empty", nil, Malformed, nil)
	tos := udp4(host4, client4, nil)
	tos[1] = 0xb8
	binary.BigEndian.PutUint16(tos[10:], 0)
	binary.BigEndian.PutUint16(tos[10:], refCsum(tos[:20]))
	add("tos", tos, OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one6(t, f); p.b[0] != 0x6b || p.b[1] != 0x80 {
			t.Fatalf("tc % x", p.b[:2])
		}
	})

	// DF=0 datagram bigger than 1280 → IPv6 fragments.
	big := fill(udpDgram(53, 40000, bytes.Repeat([]byte("x"), 3000)), 17, host4, client4)
	add("df0-split", ip4pkt(host4, client4, 17, 63, 0, 0x4242, nil, big), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if len(f) != 3 {
			t.Fatalf("%d fragments", len(f))
		}
		var whole []byte
		for i, b := range f {
			p := parse6t(t, b)
			fo := binary.BigEndian.Uint16(p.frag[2:])
			if len(b) > 1280 || p.frag == nil || int(fo>>3)*8 != len(whole) || (fo&1 == 1) != (i < 2) ||
				binary.BigEndian.Uint32(p.frag[4:]) != 0x4242 || p.nh != 17 {
				t.Fatalf("fragment %d: len %d frag % x", i, len(b), p.frag)
			}
			whole = append(whole, p.l4...)
		}
		if refCsum(ph6(host6, client6, 17, len(whole)), whole) != 0 {
			t.Fatal("reassembled checksum invalid")
		}
	})
	full := fill(udpDgram(53, 40000, bytes.Repeat([]byte("y"), 1000)), 17, host4, client4)
	add("v4-frag-first", ip4pkt(host4, client4, 17, 63, 0x2000, 0x99, nil, full[:600]), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one6(t, f)
		fo := binary.BigEndian.Uint16(p.frag[2:])
		if p.frag == nil || fo != 1 || binary.BigEndian.Uint32(p.frag[4:]) != 0x99 || p.nh != 17 {
			t.Fatalf("frag % x", p.frag)
		}
	})
	add("v4-frag-last", ip4pkt(host4, client4, 17, 63, 600/8, 0x99, nil, full[600:]), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one6(t, f)
		if fo := binary.BigEndian.Uint16(p.frag[2:]); fo != 600/8<<3 || !bytes.Equal(p.l4, full[600:]) {
			t.Fatalf("frag % x", p.frag)
		}
	})
	add("icmp-fragment", ip4pkt(host4, client4, 1, 63, 0x2000, 1, nil, make([]byte, 64)), ICMPFragment, nil)

	// ICMPv4 errors from the LAN about a packet the client sent (mesh → LAN).
	innerUDP := ip4pkt(client4, host4, 17, 62, 0, 5, nil, fill(udpDgram(40000, 53, []byte("query")), 17, client4, host4))
	innerTCP := ip4pkt(client4, host4, 6, 62, 0x4000, 5, nil, fill(tcpSeg(40000, 443, 0x02, mss1440, nil), 6, client4, host4))
	errFrom := func(src netip.Addr, typ, code byte, word uint32, inner []byte) []byte {
		return ip4pkt(src, client4, 1, 63, 0, 9, nil, fill(icmpMsg(typ, code, word, inner), 1, src, client4))
	}
	checkInner6 := func(t *testing.T, p pk6, nh byte) {
		t.Helper()
		in := parse6t(t, p.l4[8:])
		addrs6(t, in, client6, host6)
		if in.nh != nh || !l4ok6(in) {
			t.Fatalf("inner nh %d checksum ok %v", in.nh, l4ok6(in))
		}
	}
	add("frag-needed-to-ptb", errFrom(netip.MustParseAddr("192.168.1.1"), 3, 4, 1000, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one6(t, f)
		addrs6(t, p, netip.MustParseAddr("fd7a:115c:a1e0:ffff:0:8:c0a8:101"), client6)
		if p.l4[0] != 2 || binary.BigEndian.Uint32(p.l4[4:]) != 1280 || !l4ok6(p) {
			t.Fatalf("% x", p.l4[:8])
		}
		checkInner6(t, p, 17)
	})
	add("frag-needed-1400", errFrom(host4, 3, 4, 1400, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one6(t, f); binary.BigEndian.Uint32(p.l4[4:]) != 1280 {
			t.Fatalf("mtu %d", binary.BigEndian.Uint32(p.l4[4:]))
		}
	})
	add("port-unreachable", errFrom(host4, 3, 3, 0, innerTCP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one6(t, f)
		if p.l4[0] != 1 || p.l4[1] != 4 || !l4ok6(p) {
			t.Fatalf("% x", p.l4[:8])
		}
		checkInner6(t, p, 6)
	})
	for _, c := range []struct{ code, t6, c6 byte }{{0, 1, 0}, {1, 1, 0}, {2, 4, 1}, {9, 1, 1}, {13, 1, 1}} {
		add(fmt.Sprintf("dest-unreach-%d", c.code), errFrom(host4, 3, c.code, 0, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
			if p := one6(t, f); p.l4[0] != c.t6 || p.l4[1] != c.c6 || !l4ok6(p) {
				t.Fatalf("% x", p.l4[:8])
			}
		})
	}
	add("dest-unreach-14", errFrom(host4, 3, 14, 0, innerUDP), ICMPType, nil)
	add("time-exceeded", errFrom(netip.MustParseAddr("192.168.1.1"), 11, 0, 0, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one6(t, f); p.l4[0] != 3 || !l4ok6(p) {
			t.Fatalf("% x", p.l4[:8])
		}
	})
	add("param-problem-ptr9", errFrom(host4, 12, 0, 9<<24, innerUDP), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one6(t, f); p.l4[0] != 4 || p.l4[7] != 6 || !l4ok6(p) {
			t.Fatalf("% x", p.l4[:8])
		}
	})
	add("param-problem-ptr5", errFrom(host4, 12, 0, 5<<24, innerUDP), ICMPType, nil)
	add("redirect", errFrom(host4, 5, 1, 0, innerUDP), ICMPType, nil)
	add("timestamp", errFrom(host4, 13, 0, 0, nil), ICMPType, nil)
	innerOther := ip4pkt(netip.MustParseAddr("10.0.0.1"), host4, 17, 62, 0, 5, nil, fill(udpDgram(1, 2, nil), 17, netip.MustParseAddr("10.0.0.1"), host4))
	add("error-inner-not-mesh", errFrom(host4, 3, 3, 0, innerOther), ICMPInner, nil)
	innerErr := ip4pkt(client4, host4, 1, 62, 0, 5, nil, fill(icmpMsg(3, 3, 0, innerUDP), 1, client4, host4))
	add("error-in-error", errFrom(host4, 3, 3, 0, innerErr), ICMPInner, nil)
	innerEcho := ip4pkt(client4, host4, 1, 62, 0, 5, nil, fill(icmpMsg(8, 0, 0x77, []byte("ping")), 1, client4, host4))
	add("error-inner-echo", errFrom(host4, 11, 0, 0, innerEcho), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one6(t, f)
		in := parse6t(t, p.l4[8:])
		if in.nh != 58 || in.l4[0] != 128 || !l4ok6(in) {
			t.Fatalf("inner % x ok %v", in.l4[:4], l4ok6(in))
		}
	})
	add("truncated-inner", errFrom(host4, 3, 3, 0, innerTCP[:28]), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one6(t, f); !l4ok6(p) || len(p.l4) != 8+40+8 {
			t.Fatalf("len %d", len(p.l4))
		}
	})
	return cs
}

func TestSIITReference(t *testing.T) {
	cases := append(refCases6to4(), refCases4to6()...)
	tr := newT(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := bytes.Clone(c.in)
			fwd, back, r := tr.Translate(in)
			if !bytes.Equal(in, c.in) {
				t.Fatal("input modified")
			}
			if r != c.want {
				t.Fatalf("reason %v, want %v", r, c.want)
			}
			if r != OK && r != TooBig && (fwd != nil || back != nil) {
				t.Fatal("dropped but produced output")
			}
			if c.check != nil {
				c.check(t, fwd, back)
			}
		})
	}
	t.Logf("SP7 reference table: %d packets; counters %v", len(cases), tr.Counts())
}

// TestSIITRoundTrip: a packet translated one way and its reflection
// (addresses and ports swapped) translated back is the original reflected.
func TestSIITRoundTrip(t *testing.T) {
	tr := newT(t)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 2000 {
		data := make([]byte, rng.IntN(1200))
		for j := range data {
			data[j] = byte(rng.Uint32())
		}
		var in []byte
		switch i % 3 {
		case 0:
			in = ip6pkt(client6, host6, 6, 64, fill(tcpSeg(uint16(rng.Uint32()), 443, 0x18, nil, data), 6, client6, host6))
		case 1:
			in = ip6pkt(client6, host6, 17, 64, fill(udpDgram(uint16(rng.Uint32()), 53, data), 17, client6, host6))
		case 2:
			in = ip6pkt(client6, host6, 58, 64, fill(icmpMsg(128, 0, rng.Uint32(), data), 58, client6, host6))
		}
		fwd, _, r := tr.Translate(in)
		if r != OK {
			t.Fatalf("%d: %v", i, r)
		}
		p4 := bytes.Clone(fwd[0])
		// reflect: swap addresses (and ports), keep checksums (sums commute)
		s := bytes.Clone(p4[12:16])
		copy(p4[12:16], p4[16:20])
		copy(p4[16:20], s)
		if p4[9] != 1 {
			l := p4[20:]
			a, b := bytes.Clone(l[0:2]), bytes.Clone(l[2:4])
			copy(l[0:2], b)
			copy(l[2:4], a)
		}
		back, _, r := tr.Translate(p4)
		if r != OK || len(back) != 1 {
			t.Fatalf("%d: back %v", i, r)
		}
		want := bytes.Clone(in)
		s6 := bytes.Clone(want[8:24])
		copy(want[8:24], want[24:40])
		copy(want[24:40], s6)
		if want[6] != 58 {
			l := want[40:]
			a, b := bytes.Clone(l[0:2]), bytes.Clone(l[2:4])
			copy(l[0:2], b)
			copy(l[2:4], a)
		} else {
			// echo request stays a request; its checksum covers the swapped
			// pseudo-header (same sum).
		}
		if !bytes.Equal(back[0], want) {
			t.Fatalf("%d: round trip differs\n got % x\nwant % x", i, back[0][:48], want[:48])
		}
	}
}

// FuzzSIIT: no panic; every output is well formed; nothing is emitted
// for a packet that is not ours (the other site never gets traffic);
// valid transport checksums stay valid.
func FuzzSIIT(f *testing.F) {
	for _, c := range append(append(refCases6to4(), refCases4to6()...), strictCases()...) {
		f.Add(c.in, false)
	}
	tr := newT(f)
	f.Fuzz(func(t *testing.T, b []byte, fix bool) {
		if fix && len(b) >= 20 {
			// help the fuzzer past the length/header checks
			switch b[0] >> 4 {
			case 6:
				if len(b) >= 40 {
					binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
				}
			case 4:
				hl := int(b[0]&0xf) * 4
				if hl >= 20 && hl <= len(b) {
					binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
					b[10], b[11] = 0, 0
					binary.BigEndian.PutUint16(b[10:], refCsum(b[:hl]))
				}
			}
		}
		in := bytes.Clone(b)
		fwd, back, r := tr.Translate(in)
		if !bytes.Equal(in, b) {
			t.Fatal("input modified")
		}
		if r != OK && r != TooBig && (fwd != nil || back != nil) {
			t.Fatal("dropped but produced output")
		}
		site := SitePrefix(tVia64, 8)
		if (r == OK) != (len(fwd) > 0) {
			t.Fatalf("%v with %d packets", r, len(fwd))
		}
		for _, o := range fwd {
			switch o[0] >> 4 {
			case 4: // from IPv6: its dst was in our site
				if b[0]>>4 != 6 || !site.Contains(netip.AddrFrom16([16]byte(b[24:40]))) {
					t.Fatal("IPv4 out for a packet not addressed to our site")
				}
				p := parse4(t, o)
				if !mesh4.Contains(p.src) || mesh4.Contains(p.dst) || p.dst.IsLoopback() || p.dst.IsMulticast() {
					t.Fatalf("IPv4 out %v → %v", p.src, p.dst)
				}
				if p.off == 0 && !p.mf && p.proto == 1 && refCsum(p.l4) != 0 {
					t.Fatal("ICMPv4 checksum")
				}
			case 6: // from IPv4: src in our site, dst a client
				p := parse6t(t, o)
				if !site.Contains(p.src) || !tMesh64.Contains(p.dst) || len(o) > 1280 {
					t.Fatalf("IPv6 out %v → %v len %d", p.src, p.dst, len(o))
				}
				if p.frag == nil && p.nh == 58 && !l4ok6(p) {
					t.Fatal("ICMPv6 checksum")
				}
			default:
				t.Fatal("bad version out")
			}
		}
		if back != nil {
			p := parse4(t, back)
			if refCsum(p.l4) != 0 {
				t.Fatal("frag-needed checksum")
			}
		}
		// valid TCP/UDP checksum in → valid out (whole datagrams)
		if r == OK && len(fwd) == 1 {
			switch b[0] >> 4 {
			case 6:
				v, _ := parse6(b[:40+int(binary.BigEndian.Uint16(b[4:]))])
				if v.frag || (v.proto != 6 && v.proto != 17) {
					return
				}
				src, dst := netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
				l4 := b[v.off : 40+int(binary.BigEndian.Uint16(b[4:]))]
				if refCsum(ph6(src, dst, v.proto, len(l4)), l4) == 0 && !l4ok4(parse4(t, fwd[0])) {
					t.Fatal("valid checksum became invalid (6→4)")
				}
			case 4:
				p := parse6t(t, fwd[0])
				hl := int(b[0]&0xf) * 4
				total := int(binary.BigEndian.Uint16(b[2:]))
				if p.frag != nil || (p.nh != 6 && p.nh != 17) {
					return
				}
				src, dst := netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
				l4 := b[hl:total]
				zeroUDP := p.nh == 17 && len(l4) >= 8 && l4[6] == 0 && l4[7] == 0
				if (zeroUDP || refCsum(ph4(src, dst, p.nh, len(l4)), l4) == 0) && !l4ok6(p) {
					t.Fatal("valid checksum became invalid (4→6)")
				}
			}
		}
	})
}

func BenchmarkSIIT6to4TCP1280(b *testing.B) {
	tr := newT(b)
	in := ip6pkt(client6, host6, 6, 64, fill(tcpSeg(40000, 443, 0x18, nil, make([]byte, 1220)), 6, client6, host6))
	b.SetBytes(int64(len(in)))
	for b.Loop() {
		if _, _, r := tr.Translate(in); r != OK {
			b.Fatal(r)
		}
	}
}

func BenchmarkSIIT4to6TCP1260(b *testing.B) {
	tr := newT(b)
	in := ip4pkt(host4, client4, 6, 64, 0x4000, 1, nil, fill(tcpSeg(443, 40000, 0x18, nil, make([]byte, 1220)), 6, host4, client4))
	b.SetBytes(int64(len(in)))
	for b.Loop() {
		if _, _, r := tr.Translate(in); r != OK {
			b.Fatal(r)
		}
	}
}

func BenchmarkSIIT4to6UDPZeroChecksum(b *testing.B) {
	tr := newT(b)
	in := ip4pkt(host4, client4, 17, 64, 0, 1, nil, udpDgram(53, 40000, make([]byte, 1232)))
	b.SetBytes(int64(len(in)))
	for b.Loop() {
		if _, _, r := tr.Translate(in); r != OK {
			b.Fatal(r)
		}
	}
}

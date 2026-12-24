package via

// The translator (RFC 7915; docs/PROTOCOL-M8.md "Traducción"). Reference tables and fuzz in siit_test.go and
// siit_strict_test.go.

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"
)

// SIIT is the real Translator: stateless but for the IPv4 Identification counter and the
// drop counters; safe for concurrent use.
type SIIT struct {
	via    [12]byte // via64 + site: the /96
	mesh   [8]byte  // mesh64
	mss    uint16
	mtu6   int
	id     atomic.Uint32
	counts [nReasons]atomic.Uint64
}

// mesh4 is the IPv4 range of every mesh.
var mesh4 = netip.MustParsePrefix("100.64.0.0/10")

// New checks c and builds a SIIT.
func New(c Config) (*SIIT, error) {
	if !c.Via64.IsValid() || c.Via64.Bits() != 64 || !c.Via64.Addr().Is6() || c.Via64 != c.Via64.Masked() ||
		!c.Mesh64.IsValid() || c.Mesh64.Bits() != 64 || !c.Mesh64.Addr().Is6() || c.Mesh64 != c.Mesh64.Masked() ||
		c.Via64 == c.Mesh64 || c.Site == 0 {
		return nil, errors.New("via: want two distinct canonical IPv6 /64 and a site 1..2^32-1")
	}
	if c.MTU6 == 0 {
		c.MTU6 = 1280
	}
	if c.MTU6 < 1280 || c.MTU6 > 65535 {
		return nil, errors.New("via: MTU6 out of range")
	}
	t := &SIIT{mss: c.MSS, mtu6: c.MTU6}
	v, m := c.Via64.Addr().As16(), c.Mesh64.Addr().As16()
	copy(t.via[:8], v[:8])
	binary.BigEndian.PutUint32(t.via[8:12], c.Site)
	copy(t.mesh[:], m[:8])
	return t, nil
}

// Counts are the packets translated (OK) and dropped per Reason.
func (t *SIIT) Counts() map[string]uint64 {
	out := map[string]uint64{}
	for i := range t.counts {
		if n := t.counts[i].Load(); n > 0 {
			out[Reason(i).String()] = n
		}
	}
	return out
}

const (
	protoICMP  = 1
	protoTCP   = 6
	protoUDP   = 17
	protoICMP6 = 58
	nhHop      = 0
	nhRouting  = 43
	nhFrag     = 44
	nhDstOpts  = 60
	maxDF0v4   = 1260 // RFC 7915 §5.1: DF=0 up to 1260 bytes
)

// Translate translates one packet (IPv6 from the mesh, or IPv4 from the
// LAN). fwd are the translated packets (more than one when an IPv4
// datagram is split into IPv6 fragments); back is an ICMP error for the
// sender in its own family (frag-needed), if any. Nothing aliases pkt.
func (t *SIIT) Translate(pkt []byte) (fwd [][]byte, back []byte, r Reason) {
	switch {
	case len(pkt) > 0 && pkt[0]>>4 == 6:
		var out []byte
		out, r = t.from6(pkt)
		if r == OK {
			fwd = [][]byte{out}
		}
	case len(pkt) > 0 && pkt[0]>>4 == 4:
		fwd, back, r = t.from4(pkt)
	default:
		r = Malformed
	}
	t.counts[r].Add(1)
	return fwd, back, r
}

// ---- addresses ----

// to4 maps an IPv6 address: via=true wants our site's /96, else the
// network's /64 with a mesh IPv4 in it.
func (t *SIIT) to4(a []byte, via bool) ([4]byte, bool) {
	var v4 [4]byte
	copy(v4[:], a[12:16])
	if via {
		return v4, string(a[:12]) == string(t.via[:])
	}
	return v4, string(a[:8]) == string(t.mesh[:]) && a[8] == 0 && a[9] == 0 && a[10] == 0 && a[11] == 0 &&
		mesh4.Contains(netip.AddrFrom4(v4))
}

// lanHost: v4 can be a host of a LAN: not 0/8, 127/8, 224/3 (multicast,
// reserved, broadcast) nor the mesh (a client would reach it masqueraded
// as this router).
func lanHost(v4 []byte) bool {
	return v4[0] != 0 && v4[0] != 127 && v4[0] < 224 && !mesh4.Contains(netip.AddrFrom4([4]byte(v4)))
}

// to6 is to4's reverse: via=true puts v4 in our site's /96 (a LAN host,
// any unicast but a mesh IPv4), else in the network's /64 (must be a mesh
// IPv4).
func (t *SIIT) to6(v4 []byte, via bool) ([16]byte, bool) {
	var a [16]byte
	if via {
		copy(a[:12], t.via[:])
		copy(a[12:], v4)
		return a, lanHost(v4)
	}
	copy(a[:8], t.mesh[:])
	copy(a[12:], v4)
	return a, mesh4.Contains(netip.AddrFrom4([4]byte(v4)))
}

// ---- checksums ----

func sum16(b []byte, s uint64) uint64 {
	for len(b) >= 8 {
		s += uint64(binary.BigEndian.Uint32(b)) + uint64(binary.BigEndian.Uint32(b[4:]))
		b = b[8:]
	}
	for len(b) >= 2 {
		s += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint64(b[0]) << 8
	}
	return s
}

func fold(s uint64) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// checksum is the Internet checksum of b with init already summed.
func checksum(b []byte, init uint64) uint16 { return ^fold(sum16(b, init)) }

// adjust updates checksum ck when the 16-bit words of old become those of
// new (RFC 1624 eq. 3; old and new need not have the same length: words
// only removed or only added are fine).
func adjust(ck uint16, old, new []byte) uint16 {
	s := uint64(^ck)
	// subtracting x in one's complement = adding ^x: sum old and fold
	// first, then add its complement.
	s += uint64(^fold(sum16(old, 0)))
	s = sum16(new, s)
	return ^fold(s)
}

func pseudo6(src, dst []byte, length int, proto byte) uint64 {
	s := sum16(src, 0)
	s = sum16(dst, s)
	return s + uint64(length>>16) + uint64(length&0xffff) + uint64(proto)
}

func pseudo4(src, dst []byte, length int, proto byte) uint64 {
	s := sum16(src, 0)
	s = sum16(dst, s)
	return s + uint64(length) + uint64(proto)
}

func ipv4Checksum(h []byte) {
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:], checksum(h, 0))
}

// ---- transport ----

// l4 fixes the transport header (first fragment or whole datagram) of a
// TCP/UDP payload whose pseudo-header addresses change from oldA to newA
// (the length and protocol words are equal in both families). It clamps
// the MSS of SYNs. full: the whole datagram is here (needed to compute a
// missing UDP checksum).
func (t *SIIT) l4(proto byte, p []byte, oldA, newA []byte, to6 bool, full bool, newPseudo func(n int) uint64) Reason {
	switch proto {
	case protoTCP:
		if len(p) < 20 {
			return Malformed
		}
		ck := adjust(binary.BigEndian.Uint16(p[16:]), oldA, newA)
		binary.BigEndian.PutUint16(p[16:], ck)
		t.clampMSS(p)
	case protoUDP:
		if len(p) < 8 {
			return Malformed
		}
		ck := binary.BigEndian.Uint16(p[6:])
		if ck == 0 {
			if !to6 {
				return UDPZero6
			}
			if !full {
				return UDPZeroFrag
			}
			if int(binary.BigEndian.Uint16(p[4:])) != len(p) {
				return Malformed
			}
			// RFC 7915 §4.5: compute it.
			ck = checksum(p, newPseudo(len(p)))
		} else {
			ck = adjust(ck, oldA, newA)
		}
		if ck == 0 {
			ck = 0xffff
		}
		binary.BigEndian.PutUint16(p[6:], ck)
	}
	return OK
}

// clampMSS lowers the MSS option of a TCP SYN to t.mss.
func (t *SIIT) clampMSS(p []byte) {
	if t.mss == 0 || p[13]&0x02 == 0 {
		return
	}
	hl := int(p[12]>>4) * 4
	if hl < 20 || hl > len(p) {
		return
	}
	o := p[20:hl]
	for len(o) > 0 {
		switch o[0] {
		case 0:
			return
		case 1:
			o = o[1:]
			continue
		}
		if len(o) < 2 || o[1] < 2 || int(o[1]) > len(o) {
			return
		}
		if o[0] == 2 && o[1] == 4 {
			if mss := binary.BigEndian.Uint16(o[2:]); mss > t.mss {
				var nw [2]byte
				binary.BigEndian.PutUint16(nw[:], t.mss)
				ck := adjust(binary.BigEndian.Uint16(p[16:]), o[2:4], nw[:])
				copy(o[2:4], nw[:])
				binary.BigEndian.PutUint16(p[16:], ck)
			}
			return
		}
		o = o[o[1]:]
	}
}

// badFragment: no reassembly can use a fragment of n bytes at off (8-byte
// units): empty, not a multiple of 8 before the last, past 64 KiB, or TCP
// that starts inside the fixed header (RFC 1858: it rewrites the flags).
func badFragment(proto byte, off uint16, more bool, n int) bool {
	return n == 0 || (more && n%8 != 0) || int(off)*8+n > 65535 || (proto == protoTCP && off > 0 && off < 3)
}

// ---- IPv6 → IPv4 ----

// v6info is a parsed IPv6 header chain.
type v6info struct {
	proto    byte
	off      int // start of the upper-layer payload
	frag     bool
	fragOff  uint16 // in 8-byte units
	more     bool
	id       uint32
	hopLimit byte
}

func parse6(p []byte) (v6info, Reason) {
	var v v6info
	if len(p) < 40 || p[0]>>4 != 6 {
		return v, Malformed
	}
	if 40+int(binary.BigEndian.Uint16(p[4:])) != len(p) {
		return v, Malformed
	}
	nh, off := p[6], 40
	v.hopLimit = p[7]
	for {
		switch nh {
		case nhHop, nhDstOpts, nhRouting:
			// After a fragment header: removing it would shift the other
			// fragments (and in a later one these bytes are data).
			if (nh == nhHop && off != 40) || v.frag {
				return v, ExtHeader
			}
			if len(p) < off+8 {
				return v, Malformed
			}
			if nh == nhRouting && p[off+3] != 0 { // segments left
				return v, ExtHeader
			}
			n := (int(p[off+1]) + 1) * 8
			if len(p) < off+n {
				return v, Malformed
			}
			nh, off = p[off], off+n
		case nhFrag:
			if v.frag {
				return v, ExtHeader
			}
			if len(p) < off+8 {
				return v, Malformed
			}
			fo := binary.BigEndian.Uint16(p[off+2:])
			v.frag, v.fragOff, v.more = true, fo>>3, fo&1 == 1
			v.id = binary.BigEndian.Uint32(p[off+4:])
			nh, off = p[off], off+8
		default:
			v.proto, v.off = nh, off
			return v, OK
		}
	}
}

func (t *SIIT) from6(p []byte) ([]byte, Reason) {
	if len(p) < 40 || p[0]>>4 != 6 {
		return nil, Malformed
	}
	if pl := 40 + int(binary.BigEndian.Uint16(p[4:])); pl <= len(p) {
		p = p[:pl]
	}
	v, r := parse6(p)
	if r != OK {
		return nil, r
	}
	dst4, ok := t.to4(p[24:40], true)
	if !ok {
		return nil, NotOurSite
	}
	if !lanHost(dst4[:]) {
		return nil, BadDest
	}
	src4, ok := t.to4(p[8:24], false)
	if !ok {
		return nil, BadSource
	}
	if v.hopLimit == 0 {
		return nil, TTL
	}
	payload := p[v.off:]
	proto := v.proto
	first := !v.frag || v.fragOff == 0
	whole := !v.frag || (v.fragOff == 0 && !v.more)
	if !whole && badFragment(proto, v.fragOff, v.more, len(payload)) {
		return nil, Malformed
	}
	var body []byte
	switch proto {
	case protoTCP, protoUDP:
		body = append(make([]byte, 0, len(payload)), payload...)
		if first {
			var oldA, newA [32]byte
			copy(oldA[:16], p[8:24])
			copy(oldA[16:], p[24:40])
			copy(newA[:4], src4[:])
			copy(newA[4:8], dst4[:])
			if r := t.l4(proto, body, oldA[:], newA[:8], false, whole, nil); r != OK {
				return nil, r
			}
		}
	case protoICMP6:
		if !whole {
			return nil, ICMPFragment
		}
		var r Reason
		if body, r = t.icmp6to4(payload, p[8:24], p[24:40]); r != OK {
			return nil, r
		}
		proto = protoICMP
	default:
		return nil, Proto
	}
	out := make([]byte, 20+len(body))
	h := out[:20]
	h[0] = 0x45
	h[1] = p[0]<<4 | p[1]>>4 // traffic class
	binary.BigEndian.PutUint16(h[2:], uint16(len(out)))
	switch {
	case v.frag:
		binary.BigEndian.PutUint16(h[4:], uint16(v.id))
		fo := v.fragOff
		if v.more {
			fo |= 0x2000
		}
		binary.BigEndian.PutUint16(h[6:], fo)
	default:
		binary.BigEndian.PutUint16(h[4:], uint16(t.id.Add(1)))
		if len(out) > maxDF0v4 {
			h[6] = 0x40 // DF
		}
	}
	h[8] = v.hopLimit
	h[9] = proto
	copy(h[12:16], src4[:])
	copy(h[16:20], dst4[:])
	ipv4Checksum(h)
	copy(out[20:], body)
	return out, OK
}

// icmp6to4 translates an ICMPv6 message (src, dst: the outer IPv6
// addresses) into an ICMPv4 message with its checksum.
func (t *SIIT) icmp6to4(m []byte, src, dst []byte) ([]byte, Reason) {
	if len(m) < 8 {
		return nil, Malformed
	}
	if checksum(m, pseudo6(src, dst, len(m), protoICMP6)) != 0 {
		return nil, Malformed
	}
	typ, code := m[0], m[1]
	switch typ {
	case 128, 129: // echo request/reply → 8/0
		out := append(make([]byte, 0, len(m)), m...)
		out[0] = 8
		if typ == 129 {
			out[0] = 0
		}
		out[2], out[3] = 0, 0
		binary.BigEndian.PutUint16(out[2:], checksum(out, 0))
		return out, OK
	}
	var t4, c4 byte
	var word [4]byte // bytes 4..7 of the ICMPv4 message
	switch typ {
	case 1: // destination unreachable
		t4 = 3
		switch code {
		case 0, 2, 3:
			c4 = 1
		case 1:
			c4 = 10
		case 4:
			c4 = 3
		default:
			return nil, ICMPType
		}
	case 2: // packet too big → frag needed
		t4, c4 = 3, 4
		mtu := binary.BigEndian.Uint32(m[4:])
		if mtu < 20+68 {
			mtu = 20 + 68
		}
		mtu = min(mtu, uint32(t.mtu6)) - 20 // never more than the tunnel takes
		binary.BigEndian.PutUint16(word[2:], uint16(mtu))
	case 3: // time exceeded
		t4, c4 = 11, code
		if code > 1 {
			return nil, ICMPType
		}
	case 4: // parameter problem
		switch code {
		case 0:
			t4, c4 = 12, 0
			ptr, ok := ptr6to4(binary.BigEndian.Uint32(m[4:]))
			if !ok {
				return nil, ICMPType
			}
			word[0] = ptr
		case 1:
			t4, c4 = 3, 2
		default:
			return nil, ICMPType
		}
	default:
		return nil, ICMPType
	}
	inner, r := t.inner6to4(m[8:])
	if r != OK {
		return nil, r
	}
	out := make([]byte, 8+len(inner))
	out[0], out[1] = t4, c4
	copy(out[4:8], word[:])
	copy(out[8:], inner)
	binary.BigEndian.PutUint16(out[2:], checksum(out, 0))
	return out, OK
}

// ptr6to4 is RFC 7915 Figure 6.
func ptr6to4(p uint32) (byte, bool) {
	switch {
	case p == 0, p == 1:
		return byte(p), true
	case p == 4, p == 5:
		return 2, true
	case p == 6:
		return 9, true
	case p == 7:
		return 8, true
	case p >= 8 && p <= 23:
		return 12, true
	case p >= 24 && p <= 39:
		return 16, true
	}
	return 0, false
}

// inner6to4 translates the (possibly truncated) IPv6 packet inside an
// ICMPv6 error: one that went IPv4 → IPv6 (src in our site, dst a mesh
// client).
func (t *SIIT) inner6to4(p []byte) ([]byte, Reason) {
	if len(p) < 40 || p[0]>>4 != 6 {
		return nil, ICMPInner
	}
	src4, ok1 := t.to4(p[8:24], true)
	dst4, ok2 := t.to4(p[24:40], false)
	if !ok1 || !ok2 || !lanHost(src4[:]) {
		return nil, ICMPInner
	}
	plen := int(binary.BigEndian.Uint16(p[4:]))
	nh, off := p[6], 40
	var fragWord uint16
	var id uint16
	if nh == nhFrag {
		if len(p) < 48 {
			return nil, ICMPInner
		}
		fo := binary.BigEndian.Uint16(p[42:])
		fragWord = fo >> 3
		if fo&1 == 1 {
			fragWord |= 0x2000
		}
		id = uint16(binary.BigEndian.Uint32(p[44:]))
		nh, off, plen = p[40], 48, plen-8
	}
	if nh != protoTCP && nh != protoUDP && nh != protoICMP6 {
		return nil, ICMPInner
	}
	if plen < 0 || 20+plen > 65535 {
		return nil, ICMPInner
	}
	body := append([]byte(nil), p[off:min(len(p), off+plen)]...)
	proto := nh
	if fragWord&0x1fff == 0 {
		switch nh {
		case protoTCP, protoUDP:
			ckOff := 16
			if nh == protoUDP {
				ckOff = 6
			}
			if len(body) >= ckOff+2 && !(nh == protoUDP && binary.BigEndian.Uint16(body[ckOff:]) == 0) {
				var newA [8]byte
				copy(newA[:4], src4[:])
				copy(newA[4:], dst4[:])
				ck := adjust(binary.BigEndian.Uint16(body[ckOff:]), p[8:40], newA[:])
				if nh == protoUDP && ck == 0 {
					ck = 0xffff
				}
				binary.BigEndian.PutUint16(body[ckOff:], ck)
			}
		case protoICMP6:
			// Only echo can be inside an error (never an error in an
			// error); its checksum loses the pseudo-header.
			if len(body) < 4 || (body[0] != 128 && body[0] != 129) {
				return nil, ICMPInner
			}
			old := [2]byte{body[0], body[1]}
			body[0] = 8
			if old[0] == 129 {
				body[0] = 0
			}
			ck := adjust(binary.BigEndian.Uint16(body[2:]), old[:], body[0:2])
			ps := pseudo6(p[8:24], p[24:40], plen, protoICMP6)
			// remove the pseudo-header sum
			ck = ^fold(uint64(^ck) + uint64(^fold(ps)))
			binary.BigEndian.PutUint16(body[2:], ck)
			proto = protoICMP
		}
	} else if nh == protoICMP6 {
		proto = protoICMP
	}
	h := make([]byte, 20, 20+len(body))
	h[0] = 0x45
	h[1] = p[0]<<4 | p[1]>>4
	binary.BigEndian.PutUint16(h[2:], uint16(20+plen))
	binary.BigEndian.PutUint16(h[4:], id)
	binary.BigEndian.PutUint16(h[6:], fragWord)
	h[8] = p[7]
	h[9] = proto
	copy(h[12:16], src4[:])
	copy(h[16:20], dst4[:])
	ipv4Checksum(h)
	return append(h, body...), OK
}

// ---- IPv4 → IPv6 ----

func (t *SIIT) from4(p []byte) ([][]byte, []byte, Reason) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return nil, nil, Malformed
	}
	hl := int(p[0]&0xf) * 4
	total := int(binary.BigEndian.Uint16(p[2:]))
	if hl < 20 || total < hl || total > len(p) || checksum(p[:hl], 0) != 0 {
		return nil, nil, Malformed
	}
	p = p[:total]
	for o := p[20:hl]; len(o) > 0; {
		switch o[0] {
		case 0:
			o = nil
			continue
		case 1:
			o = o[1:]
			continue
		case 131, 137:
			return nil, nil, SourceRoute
		}
		if len(o) < 2 || o[1] < 2 || int(o[1]) > len(o) {
			return nil, nil, Malformed
		}
		o = o[o[1]:]
	}
	dst6, ok := t.to6(p[16:20], false)
	if !ok {
		return nil, nil, BadDest
	}
	src6, ok := t.to6(p[12:16], true)
	if !ok {
		return nil, nil, BadLANSource
	}
	if p[8] == 0 {
		return nil, nil, TTL
	}
	fw := binary.BigEndian.Uint16(p[6:])
	df, mf, foff := fw&0x4000 != 0, fw&0x2000 != 0, fw&0x1fff
	isFrag := mf || foff != 0
	whole := !isFrag
	payload := p[hl:]
	proto := p[9]
	if isFrag && badFragment(proto, foff, mf, len(payload)) {
		return nil, nil, Malformed
	}
	var body []byte
	switch proto {
	case protoTCP, protoUDP:
		body = append(make([]byte, 0, len(payload)), payload...)
		if foff == 0 {
			var newA [32]byte
			copy(newA[:16], src6[:])
			copy(newA[16:], dst6[:])
			ps := func(n int) uint64 { return pseudo6(src6[:], dst6[:], n, proto) }
			if r := t.l4(proto, body, p[12:20], newA[:], true, whole, ps); r != OK {
				return nil, nil, r
			}
		}
	case protoICMP:
		if !whole {
			return nil, nil, ICMPFragment
		}
		var r Reason
		if body, r = t.icmp4to6(payload, src6[:], dst6[:]); r != OK {
			return nil, nil, r
		}
		proto = protoICMP6
	default:
		return nil, nil, Proto
	}
	if !isFrag && 40+len(body) > t.mtu6 && df {
		return nil, t.fragNeeded(p), TooBig
	}
	hdr := func(n int, frag bool) []byte {
		out := make([]byte, 40, 48+n)
		out[0] = 0x60 | p[1]>>4
		out[1] = p[1] << 4
		pl := n
		if frag {
			pl += 8
		}
		binary.BigEndian.PutUint16(out[4:], uint16(pl))
		out[6] = proto
		out[7] = p[8]
		copy(out[8:24], src6[:])
		copy(out[24:40], dst6[:])
		return out
	}
	if !isFrag && 40+len(body) <= t.mtu6 {
		return [][]byte{append(hdr(len(body), false), body...)}, nil, OK
	}
	// IPv6 fragments: the IPv4 fragment as one, or the datagram (DF=0)
	// split at multiples of 8 bytes.
	maxChunk := (t.mtu6 - 48) &^ 7
	var fwd [][]byte
	base := int(foff) * 8
	for i := 0; i < len(body); i += maxChunk {
		end := min(i+maxChunk, len(body))
		last := end == len(body)
		out := hdr(end-i, true)
		out[6] = nhFrag
		var fh [8]byte
		fh[0] = proto
		fo := uint16((base+i)/8) << 3
		if !last || mf {
			fo |= 1
		}
		binary.BigEndian.PutUint16(fh[2:], fo)
		binary.BigEndian.PutUint32(fh[4:], uint32(binary.BigEndian.Uint16(p[4:])))
		out = append(out, fh[:]...)
		fwd = append(fwd, append(out, body[i:end]...))
	}
	return fwd, nil, OK
}

// fragNeeded is the ICMPv4 frag-needed (MTU6-20) for IPv4 packet p, from
// p's destination (the kernel's conntrack then NATs it back as related).
func (t *SIIT) fragNeeded(p []byte) []byte {
	hl := int(p[0]&0xf) * 4
	quote := min(len(p), hl+8)
	out := make([]byte, 20+8+quote)
	h := out[:20]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(len(out)))
	binary.BigEndian.PutUint16(h[4:], uint16(t.id.Add(1)))
	h[8] = 64
	h[9] = protoICMP
	copy(h[12:16], p[16:20])
	copy(h[16:20], p[12:16])
	ipv4Checksum(h)
	m := out[20:]
	m[0], m[1] = 3, 4
	binary.BigEndian.PutUint16(m[6:], uint16(t.mtu6-20))
	copy(m[8:], p[:quote])
	binary.BigEndian.PutUint16(m[2:], checksum(m, 0))
	return out
}

// icmp4to6 translates an ICMPv4 message into ICMPv6 with its checksum
// (src, dst: the new outer IPv6 addresses).
func (t *SIIT) icmp4to6(m []byte, src, dst []byte) ([]byte, Reason) {
	if len(m) < 8 || checksum(m, 0) != 0 {
		return nil, Malformed
	}
	typ, code := m[0], m[1]
	var t6, c6 byte
	var word [4]byte
	switch typ {
	case 8, 0:
		out := append(make([]byte, 0, len(m)), m...)
		out[0] = 128
		if typ == 0 {
			out[0] = 129
		}
		out[2], out[3] = 0, 0
		binary.BigEndian.PutUint16(out[2:], checksum(out, pseudo6(src, dst, len(out), protoICMP6)))
		return out, OK
	case 3:
		t6 = 1
		switch code {
		case 0, 1, 5, 6, 7, 8, 11, 12:
			c6 = 0
		case 9, 10, 13, 15:
			c6 = 1
		case 3:
			c6 = 4
		case 2:
			t6, c6 = 4, 1
			word[3] = 6 // pointer to Next Header
		case 4:
			t6, c6 = 2, 0
			mtu := int(binary.BigEndian.Uint16(m[6:]))
			if mtu == 0 { // RFC 1191 plateau below the inner total length
				mtu = plateau(m[8:])
			}
			mtu6 := min(mtu+20, t.mtu6)
			binary.BigEndian.PutUint32(word[:], uint32(max(mtu6, 1280)))
		default:
			return nil, ICMPType
		}
	case 11:
		if code > 1 {
			return nil, ICMPType
		}
		t6, c6 = 3, code
	case 12:
		if code != 0 && code != 2 {
			return nil, ICMPType
		}
		ptr, ok := ptr4to6(m[4])
		if !ok {
			return nil, ICMPType
		}
		t6, c6 = 4, 0
		word[3] = ptr
	default:
		return nil, ICMPType
	}
	inner, r := t.inner4to6(m[8:])
	if r != OK {
		return nil, r
	}
	// RFC 4443: an error fits in the minimum MTU.
	if max6 := 1280 - 40 - 8; len(inner) > max6 {
		inner = inner[:max6]
	}
	out := make([]byte, 8+len(inner))
	out[0], out[1] = t6, c6
	copy(out[4:8], word[:])
	copy(out[8:], inner)
	binary.BigEndian.PutUint16(out[2:], checksum(out, pseudo6(src, dst, len(out), protoICMP6)))
	return out, OK
}

// ptr4to6 is RFC 7915 Figure 3.
func ptr4to6(p byte) (byte, bool) {
	switch {
	case p == 0, p == 1:
		return p, true
	case p == 2, p == 3:
		return 4, true
	case p == 8:
		return 7, true
	case p == 9:
		return 6, true
	case p >= 12 && p <= 15:
		return 8, true
	case p >= 16 && p <= 19:
		return 24, true
	}
	return 0, false
}

// plateau is RFC 1191's next plateau below the total length of the inner
// IPv4 packet q.
func plateau(q []byte) int {
	if len(q) < 4 {
		return 68
	}
	n := int(binary.BigEndian.Uint16(q[2:]))
	for _, p := range []int{65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68} {
		if p < n {
			return p
		}
	}
	return 68
}

// inner4to6 translates the (possibly truncated) IPv4 packet inside an
// ICMPv4 error: one that went IPv6 → IPv4 (src a mesh client, dst in our
// site).
func (t *SIIT) inner4to6(p []byte) ([]byte, Reason) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return nil, ICMPInner
	}
	hl := int(p[0]&0xf) * 4
	if hl < 20 || len(p) < hl {
		return nil, ICMPInner
	}
	src6, ok1 := t.to6(p[12:16], false)
	dst6, ok2 := t.to6(p[16:20], true)
	if !ok1 || !ok2 {
		return nil, ICMPInner
	}
	total := int(binary.BigEndian.Uint16(p[2:]))
	fw := binary.BigEndian.Uint16(p[6:])
	isFrag := fw&0x3fff != 0
	proto := p[9]
	if proto != protoTCP && proto != protoUDP && proto != protoICMP {
		return nil, ICMPInner
	}
	if total < hl {
		return nil, ICMPInner
	}
	plen := total - hl
	body := append([]byte(nil), p[hl:min(len(p), total)]...)
	if fw&0x1fff == 0 {
		switch proto {
		case protoTCP, protoUDP:
			ckOff := 16
			if proto == protoUDP {
				ckOff = 6
			}
			if len(body) >= ckOff+2 && !(proto == protoUDP && binary.BigEndian.Uint16(body[ckOff:]) == 0) {
				var newA [32]byte
				copy(newA[:16], src6[:])
				copy(newA[16:], dst6[:])
				ck := adjust(binary.BigEndian.Uint16(body[ckOff:]), p[12:20], newA[:])
				if proto == protoUDP && ck == 0 {
					ck = 0xffff
				}
				binary.BigEndian.PutUint16(body[ckOff:], ck)
			}
		case protoICMP:
			if len(body) < 4 || (body[0] != 8 && body[0] != 0) {
				return nil, ICMPInner
			}
			old := [2]byte{body[0], body[1]}
			body[0] = 128
			if old[0] == 0 {
				body[0] = 129
			}
			ck := adjust(binary.BigEndian.Uint16(body[2:]), old[:], body[0:2])
			ck = ^fold(uint64(^ck) + pseudo6(src6[:], dst6[:], plen, protoICMP6))
			binary.BigEndian.PutUint16(body[2:], ck)
		}
	}
	if proto == protoICMP {
		proto = protoICMP6
	}
	h := make([]byte, 40, 48+len(body))
	h[0] = 0x60 | p[1]>>4
	h[1] = p[1] << 4
	h[6] = proto
	h[7] = p[8]
	copy(h[8:24], src6[:])
	copy(h[24:40], dst6[:])
	if isFrag {
		binary.BigEndian.PutUint16(h[4:], uint16(plen+8))
		h[6] = nhFrag
		var fh [8]byte
		fh[0] = proto
		fo := (fw & 0x1fff) << 3
		if fw&0x2000 != 0 {
			fo |= 1
		}
		binary.BigEndian.PutUint16(fh[2:], fo)
		binary.BigEndian.PutUint32(fh[4:], uint32(binary.BigEndian.Uint16(p[4:])))
		h = append(h, fh[:]...)
	} else {
		binary.BigEndian.PutUint16(h[4:], uint16(plen))
	}
	return append(h, body...), OK
}

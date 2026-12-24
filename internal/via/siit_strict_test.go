package via

// T1: what the SP7 prototype let through and must be dropped, and the
// negative test between sites. Same table type as siit_test.go.

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

func at8(v4 string) netip.Addr { return Addr(tVia64, 8, netip.MustParseAddr(v4)) }

func strictCases() []refCase {
	var cs []refCase
	add := func(name string, in []byte, want Reason, check func(*testing.T, [][]byte, []byte)) {
		cs = append(cs, refCase{name, in, want, check})
	}
	udp6 := func(dst netip.Addr) []byte {
		return ip6pkt(client6, dst, 17, 63, fill(udpDgram(40000, 53, []byte("x")), 17, client6, dst))
	}
	// Not hosts of a LAN, although inside our /96: the mesh itself (it
	// would come out masqueraded as the router), loopback, multicast.
	for _, a := range []string{"100.64.0.2", "127.0.0.1", "0.0.0.0", "224.0.0.251", "255.255.255.255"} {
		add("6to4/dst-"+a, udp6(at8(a)), BadDest, nil)
	}
	add("6to4/dst-other-lan-host", udp6(at8("10.9.8.7")), OK, func(t *testing.T, f [][]byte, _ []byte) {
		addrs4(t, one4(t, f), client4, netip.MustParseAddr("10.9.8.7"))
	})

	// Headers after the fragment header: removing them would shift the
	// other fragments, and in a later fragment the bytes are data.
	dstOpts := append([]byte{17, 0, 1, 4, 0, 0, 0, 0}, make([]byte, 24)...)
	add("6to4/frag-first-dst-options", ip6pkt(client6, host6, 44, 63, append(fragHdr(60, 0, true, 7), dstOpts...)), ExtHeader, nil)
	add("6to4/frag-later-dst-options", ip6pkt(client6, host6, 44, 63, append(fragHdr(60, 4, false, 7), dstOpts...)), ExtHeader, nil)
	add("6to4/frag-twice", ip6pkt(client6, host6, 44, 63, append(fragHdr(44, 0, true, 7), append(fragHdr(17, 0, true, 7), make([]byte, 16)...)...)), ExtHeader, nil)
	whole := fill(udpDgram(1, 2, []byte("dst")), 17, client6, host6)
	add("6to4/dst-options-skipped", ip6pkt(client6, host6, 60, 63, append([]byte{17, 0, 1, 4, 0, 0, 0, 0}, whole...)), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.proto != 17 || !l4ok4(p) {
			t.Fatal("destination options not skipped")
		}
	})
	add("6to4/empty-routing-skipped", ip6pkt(client6, host6, 43, 63, append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, whole...)), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.proto != 17 || !l4ok4(p) {
			t.Fatal("empty routing header not skipped")
		}
	})
	add("6to4/atomic-fragment", ip6pkt(client6, host6, 44, 63, append(fragHdr(17, 0, false, 0x77), whole...)), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); p.mf || p.off != 0 || !l4ok4(p) {
			t.Fatalf("mf %v off %d", p.mf, p.off)
		}
	})
	add("6to4/esp", ip6pkt(client6, host6, 50, 63, make([]byte, 16)), Proto, nil)

	// Fragments no reassembly can use.
	f6 := func(proto byte, off uint16, more bool, n int) []byte {
		return ip6pkt(client6, host6, 44, 63, append(fragHdr(proto, off, more, 7), make([]byte, n)...))
	}
	f4 := func(proto byte, word uint16, n int) []byte {
		return ip4pkt(host4, client4, proto, 63, word, 7, nil, make([]byte, n))
	}
	add("6to4/frag-not-multiple-of-8", f6(17, 10, true, 21), Malformed, nil)
	add("6to4/frag-empty", f6(17, 10, false, 0), Malformed, nil)
	add("6to4/frag-past-64k", f6(17, 8191, false, 64), Malformed, nil)
	add("6to4/tcp-flags-overlap", f6(6, 1, false, 24), Malformed, nil)
	add("4to6/frag-not-multiple-of-8", f4(17, 0x2000|10, 21), Malformed, nil)
	add("4to6/frag-empty", f4(17, 10, 0), Malformed, nil)
	add("4to6/frag-past-64k", f4(17, 8191, 64), Malformed, nil)
	add("4to6/tcp-flags-overlap", f4(6, 1, 24), Malformed, nil)

	// UDP without checksum whose length field lies: there is nothing to
	// compute a checksum over.
	for name, n := range map[string]uint16{"short": 4, "long": 99, "trailing": 9} {
		d := udpDgram(53, 40000, []byte("abcd"))
		binary.BigEndian.PutUint16(d[4:], n)
		add("4to6/udp-zero-checksum-length-"+name, ip4pkt(host4, client4, 17, 63, 0, 1, nil, d), Malformed, nil)
	}

	// Errors: a path MTU above the tunnel's is the tunnel's, and a quoted
	// packet whose lengths do not add up is not quoted.
	inner6 := ip6pkt(host6, client6, 17, 62, fill(udpDgram(53, 40000, []byte("answer")), 17, host6, client6))
	err6 := func(typ, code byte, word uint32, inner []byte) []byte {
		return ip6pkt(client6, host6, 58, 63, fill(icmpMsg(typ, code, word, inner), 58, client6, host6))
	}
	add("6to4/ptb-above-tunnel", err6(2, 0, 9000, inner6), OK, func(t *testing.T, f [][]byte, _ []byte) {
		if p := one4(t, f); binary.BigEndian.Uint16(p.l4[6:]) != 1260 || !l4ok4(p) {
			t.Fatalf("mtu %d", binary.BigEndian.Uint16(p.l4[6:]))
		}
	})
	badFrag := ip6pkt(host6, client6, 44, 62, fragHdr(17, 0, true, 1))
	binary.BigEndian.PutUint16(badFrag[4:], 3) // shorter than its fragment header
	add("6to4/error-inner-bad-length", err6(1, 4, 0, badFrag), ICMPInner, nil)
	huge := bytes.Clone(inner6)
	binary.BigEndian.PutUint16(huge[4:], 65530)
	add("6to4/error-inner-too-long-for-v4", err6(1, 4, 0, huge), ICMPInner, nil)
	add("6to4/error-inner-site-mesh", err6(1, 4, 0, ip6pkt(at8("100.64.0.2"), client6, 17, 62, udpDgram(1, 2, nil))), ICMPInner, nil)
	err4 := func(inner []byte) []byte {
		return ip4pkt(host4, client4, 1, 63, 0, 9, nil, fill(icmpMsg(3, 3, 0, inner), 1, host4, client4))
	}
	inner4 := ip4pkt(client4, host4, 17, 62, 0, 5, nil, fill(udpDgram(40000, 53, []byte("query")), 17, client4, host4))
	short := bytes.Clone(inner4)
	binary.BigEndian.PutUint16(short[2:], 8) // shorter than its own header
	add("4to6/error-inner-bad-length", err4(short), ICMPInner, nil)
	add("4to6/error-inner-padding-cut", err4(append(bytes.Clone(inner4), make([]byte, 40)...)), OK, func(t *testing.T, f [][]byte, _ []byte) {
		p := one6(t, f)
		if in := parse6t(t, p.l4[8:]); !l4ok6(in) || !l4ok6(p) {
			t.Fatal("padding kept")
		}
	})
	return cs
}

func TestVIA_SIITStrict(t *testing.T) {
	tr := newT(t)
	for _, c := range strictCases() {
		t.Run(c.name, func(t *testing.T) {
			in := bytes.Clone(c.in)
			fwd, back, r := tr.Translate(in)
			if !bytes.Equal(in, c.in) {
				t.Fatal("input modified")
			}
			if r != c.want {
				t.Fatalf("reason %v, want %v", r, c.want)
			}
			if r != OK && (fwd != nil || back != nil) {
				t.Fatal("dropped but produced output")
			}
			if c.check != nil {
				c.check(t, fwd, back)
			}
		})
	}
}

// TestVIA_SitesNeverCross: every packet of the tables and 20000 random
// ones addressed to site 8 (or any other) give nothing at site 7, in
// either direction, and what site 7 emits only ever carries site 7.
func TestVIA_SitesNeverCross(t *testing.T) {
	cfg := Config{Via64: tVia64, Mesh64: tMesh64, Site: 7, MSS: MSS}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range append(refCases6to4(), strictCases()...) {
		if !strings.HasPrefix(c.name, "6to4/") || strings.HasSuffix(c.name, "/other-site") {
			continue // other-site is addressed to 7
		}
		if fwd, back, r := a.Translate(c.in); r == OK || fwd != nil || back != nil {
			t.Errorf("%s: site 7 translated a packet of site 8 (%v)", c.name, r)
		}
	}
	rng := rand.New(rand.NewPCG(7, 8))
	site7 := SitePrefix(tVia64, 7)
	for range 20000 {
		site := rng.Uint32()
		if rng.IntN(2) == 0 {
			site = 7 ^ 1<<rng.IntN(32) // one bit away
		}
		v4 := netip.AddrFrom4([4]byte{192, 168, byte(rng.Uint32()), byte(rng.Uint32())})
		dst := Addr(tVia64, site, v4)
		in := ip6pkt(client6, dst, 17, 64, fill(udpDgram(1, 2, nil), 17, client6, dst))
		fwd, _, r := a.Translate(in)
		if (site == 7) != (r == OK) || (site != 7 && (r != NotOurSite || fwd != nil)) {
			t.Fatalf("site %d: %v", site, r)
		}
		out, _, r := a.Translate(ip4pkt(v4, client4, 17, 64, 0, 1, nil, fill(udpDgram(2, 1, nil), 17, v4, client4)))
		if r != OK || !site7.Contains(parse6t(t, out[0]).src) {
			t.Fatalf("answer of %v: %v", v4, r)
		}
	}
}

func TestVIA_NewRejects(t *testing.T) {
	ok := Config{Via64: tVia64, Mesh64: tMesh64, Site: 8}
	for name, f := range map[string]func(*Config){
		"site 0":        func(c *Config) { c.Site = 0 },
		"same /64":      func(c *Config) { c.Mesh64 = c.Via64 },
		"via /96":       func(c *Config) { c.Via64 = SitePrefix(tVia64, 8) },
		"not canonical": func(c *Config) { c.Mesh64 = netip.PrefixFrom(client6, 64) },
		"IPv4":          func(c *Config) { c.Mesh64 = netip.MustParsePrefix("100.64.0.0/10") },
		"small MTU":     func(c *Config) { c.MTU6 = 1279 },
		"no prefix":     func(c *Config) { c.Via64 = netip.Prefix{} },
	} {
		c := ok
		f(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
}

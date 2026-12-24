package control_test

// M6 SP8 (pure part): the mesh ULA prototype. A random RFC 4193 /48 per
// installation, a /64 per network (16 random bits), and node address =
// /64 + ::<IPv4 of the mesh> (100.64.0.5 → ::6440:5). The /48 must never
// overlap pathbind's fd52:4c4e:6574::/48 (H16). The netns / Happy Eyeballs
// part of SP8 is a script.

import (
	"crypto/rand"
	"net/netip"
	"testing"
)

var spikePathbindULA = netip.MustParsePrefix("fd52:4c4e:6574::/48")

// spikeULA48 draws fdXX:XXXX:XXXX::/48 (L=1, 40 random bits), redrawing
// while it overlaps a reserved prefix.
func spikeULA48(reserved ...netip.Prefix) netip.Prefix {
	for {
		var a [16]byte
		a[0] = 0xfd
		_, _ = rand.Read(a[1:6])
		p := netip.PrefixFrom(netip.AddrFrom16(a), 48)
		ok := true
		for _, r := range reserved {
			if p.Overlaps(r) {
				ok = false
			}
		}
		if ok {
			return p
		}
	}
}

// spikeNet64 is the /64 of subnet id sub inside ula.
func spikeNet64(ula netip.Prefix, sub uint16) netip.Prefix {
	a := ula.Addr().As16()
	a[6], a[7] = byte(sub>>8), byte(sub)
	return netip.PrefixFrom(netip.AddrFrom16(a), 64)
}

// spikeNodeIP6 embeds ip4 in the low 32 bits of net64.
func spikeNodeIP6(net64 netip.Prefix, ip4 netip.Addr) netip.Addr {
	a := net64.Addr().As16()
	b := ip4.As4()
	copy(a[12:], b[:])
	return netip.AddrFrom16(a)
}

func TestSpikeSP8ULANeverOverlapsPathbind(t *testing.T) {
	ula := netip.MustParsePrefix("fc00::/7")
	for range 100_000 {
		p := spikeULA48(spikePathbindULA)
		if p.Overlaps(spikePathbindULA) || !ula.Contains(p.Addr()) || p.Addr().As16()[0] != 0xfd {
			t.Fatalf("bad /48 %s", p)
		}
	}
}

func TestSpikeSP8EmbeddedIPv4(t *testing.T) {
	ula := netip.MustParsePrefix("fd8a:1b2c:3d4e::/48")
	n := spikeNet64(ula, 7)
	if n.String() != "fd8a:1b2c:3d4e:7::/64" {
		t.Fatalf("net64 %s", n)
	}
	got := spikeNodeIP6(n, netip.MustParseAddr("100.64.0.5"))
	if got.String() != "fd8a:1b2c:3d4e:7::6440:5" || !n.Contains(got) {
		t.Fatalf("node ip6 %s", got)
	}
	// Distinct IPv4 → distinct IPv6 inside the same /64 (no extra allocation).
	seen := map[netip.Addr]bool{}
	for i := range 1 << 12 {
		ip4 := netip.AddrFrom4([4]byte{100, 64 + byte(i>>8)&0x3f, byte(i), 1})
		a := spikeNodeIP6(n, ip4)
		if seen[a] || spikePathbindULA.Contains(a) {
			t.Fatalf("collision/overlap at %s", a)
		}
		seen[a] = true
	}
}

package filter

import (
	"net/netip"
	"slices"
	"strings"
)

// rect is one element of a concatenated interval set "<src> . <dst>"
// (M7: LAN prefixes on both sides, site-to-site and @lan_keep): a source
// prefix, a destination prefix and its timeout in seconds (0 = none).
type rect struct {
	src, dst netip.Prefix
	ttl      int64
}

// disjointRects makes rs safe for one nft concatenated interval set,
// which rejects any two elements that overlap (SP4, checked on nft 1.1.3:
// "File exists" even for a partial overlap). Prefixes nest or are
// disjoint, so two rects overlap only if both their sources and their
// destinations nest. Bigger rects go first; a rect inside a kept one is
// dropped (the outer one keeps its own lifetime, as mergeNested: fails
// closed until the next Set), an equal one merges lifetimes, and one that
// is wider on one side and narrower on the other is cut into the pieces
// of its wider side outside the kept rect. The union stays the same.
func disjointRects(rs []rect) []rect {
	rs = slices.Clone(rs)
	for i := range rs {
		rs[i].src, rs[i].dst = rs[i].src.Masked(), rs[i].dst.Masked()
	}
	slices.SortStableFunc(rs, func(a, b rect) int {
		if c := (a.src.Bits() + a.dst.Bits()) - (b.src.Bits() + b.dst.Bits()); c != 0 {
			return c
		}
		if c := a.src.Addr().Compare(b.src.Addr()); c != 0 {
			return c
		}
		return a.dst.Addr().Compare(b.dst.Addr())
	})
	var kept []rect
	var add func(r rect)
	add = func(r rect) {
		for i := range kept {
			k := &kept[i]
			if !k.src.Overlaps(r.src) || !k.dst.Overlaps(r.dst) {
				continue
			}
			switch {
			case k.src == r.src && k.dst == r.dst:
				k.ttl = longest(k.ttl, r.ttl)
				return
			case k.src.Bits() <= r.src.Bits() && k.dst.Bits() <= r.dst.Bits():
				return // inside k
			case k.src.Bits() <= r.src.Bits(): // r is wider on dst
				for _, d := range subtractPrefix(r.dst, k.dst) {
					add(rect{r.src, d, r.ttl})
				}
				return
			default: // r is wider on src (and not inside k on dst either)
				if k.dst.Bits() <= r.dst.Bits() {
					for _, s := range subtractPrefix(r.src, k.src) {
						add(rect{s, r.dst, r.ttl})
					}
					return
				}
				// wider on both sides: cannot happen after the sort
				// (it would have come first); keep it safe anyway.
				for _, s := range subtractPrefix(r.src, k.src) {
					add(rect{s, r.dst, r.ttl})
				}
				add(rect{k.src, r.dst, r.ttl})
				return
			}
		}
		kept = append(kept, r)
	}
	for _, r := range rs {
		add(r)
	}
	return kept
}

// subtractPrefix is outer minus inner (inner inside outer): the sibling
// halves on the way down from outer to inner, disjoint.
func subtractPrefix(outer, inner netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	cur := outer
	for cur.Bits() < inner.Bits() {
		lo, hi := halves(cur)
		if lo.Contains(inner.Addr()) {
			out, cur = append(out, hi), lo
		} else {
			out, cur = append(out, lo), hi
		}
	}
	return out
}

// halves splits p in its two prefixes one bit longer.
func halves(p netip.Prefix) (lo, hi netip.Prefix) {
	bits := p.Bits() + 1
	lo = netip.PrefixFrom(p.Addr(), bits)
	b := p.Addr().AsSlice()
	idx := p.Bits()
	b[idx/8] |= 0x80 >> (idx % 8)
	a, _ := netip.AddrFromSlice(b)
	hi = netip.PrefixFrom(a, bits)
	return lo, hi
}

// hostOrPrefix renders p as an address when it is a single host (the
// form the M6 sets used for mesh nodes), else as a prefix.
func hostOrPrefix(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// rectElems renders rects as "<src> . <dst>[ . <port>]" elements, sorted.
func rectElems(rs []rect, port uint16, out []nftElem) []nftElem {
	for _, r := range rs {
		key := r.src.String() + " . " + hostOrPrefix(r.dst)
		if port != 0 {
			key += " . " + itoa(port)
		}
		out = append(out, nftElem{key, r.ttl})
	}
	return out
}

func itoa(p uint16) string {
	var b [5]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + p%10)
		if p /= 10; p == 0 {
			break
		}
	}
	return string(b[i:])
}

func sortElems(el []nftElem) {
	slices.SortFunc(el, func(a, b nftElem) int { return strings.Compare(a.key, b.key) })
}

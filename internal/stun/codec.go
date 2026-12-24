package stun

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Codec of the STUN subset in docs/PROTOCOL-M3.md (frozen in M3 F0).

const (
	magicCookie = 0x2112A442
	headerLen   = 20

	typeBindingRequest  = 0x0001
	typeBindingResponse = 0x0101

	attrXORMappedAddress = 0x0020
	attrPadding          = 0x0026 // RFC 5780

	// RequestLen is the size of a relnet Binding request: padded so it is
	// never shorter than any answer (ratio-1 rule).
	RequestLen = 64
	// ResponseLen4 and ResponseLen6 are the sizes of a Binding response
	// carrying an IPv4 or IPv6 XOR-MAPPED-ADDRESS.
	ResponseLen4 = 32
	ResponseLen6 = 44
)

var errNotResponse = errors.New("stun: not a Binding success response")

// Is reports whether b looks like a STUN message: the two top bits are 0
// and the magic cookie is at [4:8] (the UDP demux rule).
func Is(b []byte) bool {
	return len(b) >= headerLen && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:8]) == magicCookie
}

func header(typ uint16, attrLen int, id TxID) []byte {
	b := make([]byte, headerLen, headerLen+attrLen)
	binary.BigEndian.PutUint16(b[0:], typ)
	binary.BigEndian.PutUint16(b[2:], uint16(attrLen))
	binary.BigEndian.PutUint32(b[4:], magicCookie)
	copy(b[8:], id[:])
	return b
}

// Request returns a Binding request with transaction id, padded with a
// PADDING attribute to RequestLen bytes.
func Request(id TxID) []byte {
	const pad = RequestLen - headerLen - 4
	b := header(typeBindingRequest, RequestLen-headerLen, id)
	b = binary.BigEndian.AppendUint16(b, attrPadding)
	b = binary.BigEndian.AppendUint16(b, pad)
	return append(b, make([]byte, pad)...)
}

// Response returns the Binding success response to id telling the client
// it was seen at mapped: the header and one XOR-MAPPED-ADDRESS
// (ResponseLen4 or ResponseLen6 bytes).
func Response(id TxID, mapped netip.AddrPort) []byte {
	a := mapped.Addr().Unmap()
	ip := a.AsSlice()
	family := byte(0x01)
	if a.Is6() {
		family = 0x02
	}
	vlen := 4 + len(ip)
	b := header(typeBindingResponse, 4+vlen, id)
	b = binary.BigEndian.AppendUint16(b, attrXORMappedAddress)
	b = binary.BigEndian.AppendUint16(b, uint16(vlen))
	b = append(b, 0, family)
	b = binary.BigEndian.AppendUint16(b, mapped.Port()^uint16(magicCookie>>16))
	key := b[4:20] // cookie + transaction ID
	for i := range ip {
		b = append(b, ip[i]^key[i])
	}
	return b
}

// ParseResponse parses a Binding success response and returns its
// transaction ID and XOR-MAPPED-ADDRESS. Unknown attributes are skipped.
func ParseResponse(b []byte) (TxID, netip.AddrPort, error) {
	var id TxID
	if !Is(b) || binary.BigEndian.Uint16(b[0:]) != typeBindingResponse {
		return id, netip.AddrPort{}, errNotResponse
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n%4 != 0 || headerLen+n != len(b) {
		return id, netip.AddrPort{}, errors.New("stun: bad message length")
	}
	copy(id[:], b[8:20])
	key := b[4:20]
	for attrs := b[headerLen:]; len(attrs) > 0; {
		if len(attrs) < 4 {
			return id, netip.AddrPort{}, errors.New("stun: truncated attribute")
		}
		typ, alen := binary.BigEndian.Uint16(attrs), int(binary.BigEndian.Uint16(attrs[2:]))
		padded := (alen + 3) &^ 3
		if 4+padded > len(attrs) {
			return id, netip.AddrPort{}, errors.New("stun: truncated attribute")
		}
		v := attrs[4 : 4+alen]
		attrs = attrs[4+padded:]
		if typ != attrXORMappedAddress {
			continue
		}
		if len(v) < 4 {
			return id, netip.AddrPort{}, errors.New("stun: bad XOR-MAPPED-ADDRESS")
		}
		port := binary.BigEndian.Uint16(v[2:]) ^ uint16(magicCookie>>16)
		var ip []byte
		switch {
		case v[1] == 0x01 && len(v) == 8:
			ip = make([]byte, 4)
		case v[1] == 0x02 && len(v) == 20:
			ip = make([]byte, 16)
		default:
			return id, netip.AddrPort{}, errors.New("stun: bad XOR-MAPPED-ADDRESS")
		}
		for i := range ip {
			ip[i] = v[4+i] ^ key[i]
		}
		a, _ := netip.AddrFromSlice(ip)
		return id, netip.AddrPortFrom(a, port), nil
	}
	return id, netip.AddrPort{}, errors.New("stun: no XOR-MAPPED-ADDRESS")
}

package stun

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 5769 §2.2 and §2.3 sample responses (SOFTWARE, MESSAGE-INTEGRITY and
// FINGERPRINT are unknown to us and skipped).
func TestParseResponseRFC5769(t *testing.T) {
	for _, tc := range []struct{ name, msg, want string }{
		{"ipv4", `0101 003c 2112 a442 b7e7 a701 bc34 d686 fa87 dfae
			8022 000b 7465 7374 2076 6563 746f 7220
			0020 0008 0001 a147 e112 a643
			0008 0014 2b91 f599 fd9e 90c3 8c74 89f9 2af9 ba53 f06b e7d7
			8028 0004 c07d 4c96`, "192.0.2.1:32853"},
		{"ipv6", `0101 0048 2112 a442 b7e7 a701 bc34 d686 fa87 dfae
			8022 000b 7465 7374 2076 6563 746f 7220
			0020 0014 0002 a147 0113 a9fa a5d3 f179 bc25 f4b5 bed2 b9d9
			0008 0014 a382 954e 4be6 7bf1 1784 c97c 8292 c275 bfe3 ed41
			8028 0004 c8fb 0b4c`, "[2001:db8:1234:5678:11:2233:4455:6677]:32853"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := unhex(t, tc.msg)
			if !Is(b) {
				t.Fatal("Is = false")
			}
			id, ap, err := ParseResponse(b)
			if err != nil || ap.String() != tc.want || hex.EncodeToString(id[:]) != "b7e7a701bc34d686fa87dfae" {
				t.Fatalf("got %x %s %v", id, ap, err)
			}
		})
	}
}

// docs/PROTOCOL-M3.md vectors.
const (
	vecTxID     = "0102030405060708090a0b0c"
	vecRequest  = "0001002c2112a4420102030405060708090a0b0c00260028" + "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
	vecResponse = "0101000c2112a4420102030405060708090a0b0c002000080001ebbbe112a641"
)

func TestProtocolVectors(t *testing.T) {
	var id TxID
	copy(id[:], unhex(t, vecTxID))
	req := Request(id)
	if hex.EncodeToString(req) != vecRequest || len(req) != RequestLen {
		t.Fatalf("request %x", req)
	}
	resp := Response(id, netip.MustParseAddrPort("192.0.2.3:51881"))
	if hex.EncodeToString(resp) != vecResponse || len(resp) != ResponseLen4 {
		t.Fatalf("response %x", resp)
	}
	if r6 := Response(id, netip.MustParseAddrPort("[2001:db8::1]:51881")); len(r6) != ResponseLen6 {
		t.Fatalf("v6 response is %d bytes", len(r6))
	}
}

func TestRoundTripAndRatio(t *testing.T) {
	var id TxID
	copy(id[:], "relnet-txid!")
	for _, s := range []string{"203.0.113.9:4500", "[2001:db8::42]:51820", "[::ffff:198.51.100.7]:1"} {
		ap := netip.MustParseAddrPort(s)
		resp := Response(id, ap)
		if len(resp) > RequestLen {
			t.Errorf("%s: response %d B > request %d B (amplification)", s, len(resp), RequestLen)
		}
		gotID, got, err := ParseResponse(resp)
		if err != nil || gotID != id || got != netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()) {
			t.Errorf("%s: got %s %v", s, got, err)
		}
	}
	// Requests are not responses; truncations are errors.
	if _, _, err := ParseResponse(Request(id)); err == nil {
		t.Error("request parsed as response")
	}
	resp := Response(id, netip.MustParseAddrPort("192.0.2.1:1"))
	for i := range len(resp) {
		if _, _, err := ParseResponse(resp[:i]); err == nil {
			t.Errorf("truncated to %d parsed", i)
		}
	}
}

func TestIsDemux(t *testing.T) {
	var id TxID
	wgInit := append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{0xAA}, 144)...)
	for _, tc := range []struct {
		b    []byte
		want bool
	}{
		{Request(id), true},
		{Response(id, netip.MustParseAddrPort("192.0.2.1:1")), true},
		{wgInit, false},
		{append([]byte("RLNP\x01"), make([]byte, 60)...), false},
		{make([]byte, 19), false},
	} {
		if got := Is(tc.b); got != tc.want {
			t.Errorf("Is(%x...) = %v", tc.b[:min(8, len(tc.b))], got)
		}
	}
}

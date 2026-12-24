package fwd

import "testing"

func TestSRC_EchoRequest(t *testing.T) {
	b := echoRequest(0x1234, 7)
	if b[0] != 8 || b[1] != 0 || icmpChecksum(b) != 0 {
		t.Fatalf("bad echo request % x (checksum over it %#x)", b, icmpChecksum(b))
	}
	reply := append([]byte(nil), b...)
	reply[0] = 0
	if !isEchoReply(reply, 0x1234, 7) || isEchoReply(reply, 0x1234, 8) || isEchoReply(reply, 0x1235, 7) || isEchoReply(b, 0x1234, 7) || isEchoReply(reply[:6], 0x1234, 7) {
		t.Fatal("isEchoReply")
	}
	// RFC 1071 example.
	if got := icmpChecksum([]byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}); got != ^uint16(0xddf2) {
		t.Fatalf("checksum %#x", got)
	}
}

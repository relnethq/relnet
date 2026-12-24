package relay_test

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"relnet/internal/relay"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func key32(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b
	}
	return k
}

// The frame vectors of docs/PROTOCOL-M3.md §5.3 (normative).
func TestProtocolVectors(t *testing.T) {
	k1, k2 := key32(0x11), key32(0x22)
	pkt := []byte{0xde, 0xad, 0xbe, 0xef}
	send := relay.AppendFrame(nil, relay.FrameSend, k1[:], pkt)
	recv := relay.AppendFrame(nil, relay.FrameRecv, k2[:], pkt)
	gone := relay.AppendFrame(nil, relay.FramePeerGone, k1[:], []byte{relay.GoneDenied})
	for name, c := range map[string]struct {
		got  []byte
		want string
	}{
		"send":      {send, "01 0024 1111111111111111111111111111111111111111111111111111111111111111 deadbeef"},
		"recv":      {recv, "02 0024 2222222222222222222222222222222222222222222222222222222222222222 deadbeef"},
		"peer_gone": {gone, "05 0021 1111111111111111111111111111111111111111111111111111111111111111 02"},
		"client": {relay.AppendWSKey(nil, relay.OpBinary, send, &[4]byte{1, 2, 3, 4}),
			"82 a7 01020304 0002271510131215101312151013121510131215101312151013121510131215101312daacbcec"},
		"server": {relay.AppendWSKey(nil, relay.OpBinary, recv, nil),
			"82 27 0200242222222222222222222222222222222222222222222222222222222222222222deadbeef"},
	} {
		if want := unhex(t, c.want); !bytes.Equal(c.got, want) {
			t.Errorf("%s:\n got %x\nwant %x", name, c.got, want)
		}
	}

	// And they parse back.
	op, m, err := relay.ReadWS(bufio.NewReader(bytes.NewReader(unhex(t,
		"82 a7 01020304 0002271510131215101312151013121510131215101312151013121510131215101312daacbcec"))), true, nil)
	if err != nil || op != relay.OpBinary || !bytes.Equal(m, send) {
		t.Fatalf("client message: op %d %x %v", op, m, err)
	}
	typ, p, err := relay.ParseFrame(m)
	if err != nil || typ != relay.FrameSend || !bytes.Equal(p[:32], k1[:]) || !bytes.Equal(p[32:], pkt) {
		t.Fatalf("send frame: %d %x %v", typ, p, err)
	}
	if got := relay.AcceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" { // RFC 6455 §1.3
		t.Fatalf("accept key %s", got)
	}
}

func TestReadWSRejects(t *testing.T) {
	long := relay.AppendWSKey(nil, relay.OpBinary, make([]byte, relay.MaxMessage+1), &[4]byte{})
	for name, c := range map[string]struct {
		msg  []byte
		mask bool
	}{
		"text":            {relay.AppendWSKey(nil, 0x1, []byte("hi"), &[4]byte{}), true},
		"continuation":    {relay.AppendWSKey(nil, 0x0, []byte("hi"), &[4]byte{}), true},
		"not FIN":         {append([]byte{0x02, 0x80}, 0, 0, 0, 0), true},
		"RSV1 (deflate)":  {append([]byte{0xc2, 0x80}, 0, 0, 0, 0), true},
		"unmasked client": {relay.AppendWSKey(nil, relay.OpBinary, []byte("x"), nil), true},
		"masked server":   {relay.AppendWSKey(nil, relay.OpBinary, []byte("x"), &[4]byte{}), false},
		"oversize":        {long, true},
		"long ping":       {relay.AppendWSKey(nil, relay.OpPing, make([]byte, 126), &[4]byte{}), true},
		"64-bit length":   {[]byte{0x82, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0}, true},
	} {
		_, _, err := relay.ReadWS(bufio.NewReader(bytes.NewReader(c.msg)), c.mask, nil)
		if !errors.Is(err, relay.ErrProtocol) {
			t.Errorf("%s: want a protocol error, got %v", name, err)
		}
	}
	for name, m := range map[string][]byte{
		"short":         {1, 0},
		"len too big":   {1, 0, 5, 1, 2},
		"len too short": {1, 0, 1, 1, 2},
		"type 0":        {0, 0, 0},
		"type 7":        {7, 0, 0},
	} {
		if _, _, err := relay.ParseFrame(m); !errors.Is(err, relay.ErrProtocol) {
			t.Errorf("%s: want a protocol error, got %v", name, err)
		}
	}
}

// FuzzReadFrame: arbitrary bytes never panic, and whatever parses
// re-encodes to the same message.
func FuzzReadFrame(f *testing.F) {
	f.Add(unhex(f, "82 a7 01020304 0002271510131215101312151013121510131215101312151013121510131215101312daacbcec"), true)
	f.Add(unhex(f, "82 27 0200242222222222222222222222222222222222222222222222222222222222222222deadbeef"), false)
	f.Add([]byte{0x89, 0x80, 1, 2, 3, 4}, true)
	f.Add([]byte{0x82, 0xfe, 0xff, 0xff, 1, 2, 3, 4}, true)
	f.Add([]byte{0x82, 0x03, 3, 0, 0}, false)
	f.Fuzz(func(t *testing.T, data []byte, mask bool) {
		op, m, err := relay.ReadWS(bufio.NewReader(bytes.NewReader(data)), mask, nil)
		if err != nil {
			return
		}
		if len(m) > relay.MaxMessage {
			t.Fatalf("accepted a %d-byte message", len(m))
		}
		ext := map[byte]int{126: 2, 127: 8}[data[1]&0x7f]
		var key *[4]byte
		if mask {
			key = (*[4]byte)(data[2+ext : 2+ext+4])
		}
		minimal := ext == 0 || (ext == 2 && len(m) >= 126) || (ext == 8 && len(m) > 0xffff)
		if again := relay.AppendWSKey(nil, op, m, key); minimal && !bytes.Equal(again, data[:len(again)]) {
			t.Fatalf("re-encoding differs:\n%x\n%x", again, data)
		}
		if op != relay.OpBinary {
			return
		}
		typ, p, err := relay.ParseFrame(m)
		if err != nil {
			return
		}
		if typ < relay.FrameSend || typ > relay.FrameClose || len(p) != len(m)-3 {
			t.Fatalf("bad parse: type %d, %d of %d bytes", typ, len(p), len(m))
		}
		if !bytes.Equal(relay.AppendFrame(nil, typ, p), m) {
			t.Fatal("frame re-encoding differs")
		}
	})
}

package relay

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Framing (docs/PROTOCOL-M3.md §3): the minimal RFC 6455 subset the relay
// speaks, and the relnet frames carried one per binary WebSocket message.

// wsGUID is the RFC 6455 handshake GUID.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// WebSocket opcodes we accept (continuation and text are protocol errors).
const (
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA
)

// frameHeader is type(1) | len(2).
const frameHeader = 3

// maxMessage is the largest binary WebSocket payload: one relnet frame.
const maxMessage = frameHeader + MaxPayload

// maxControl is RFC 6455's limit for control frame payloads.
const maxControl = 125

// errProtocol marks a framing violation: the connection is closed.
var errProtocol = errors.New("relay: protocol error")

func protoErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errProtocol, fmt.Sprintf(format, a...))
}

// acceptKey is Sec-WebSocket-Accept for a Sec-WebSocket-Key.
func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// readWS reads one WebSocket frame: FIN set, RSV bits clear, opcode binary,
// close, ping or pong, masked exactly when wantMask (client → server). The
// payload is unmasked into buf when it fits (else a new slice); it is only
// valid until the next call with the same buf.
func readWS(r *bufio.Reader, wantMask bool, buf []byte) (op byte, payload []byte, err error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	if h[0]&0x80 == 0 {
		return 0, nil, protoErr("fragmented message")
	}
	if h[0]&0x70 != 0 {
		return 0, nil, protoErr("RSV bits set")
	}
	op = h[0] & 0x0f
	switch op {
	case opBinary, opClose, opPing, opPong:
	default:
		return 0, nil, protoErr("opcode %#x", op)
	}
	if masked := h[1]&0x80 != 0; masked != wantMask {
		return 0, nil, protoErr("masking rule violated")
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	limit := uint64(maxMessage)
	if op != opBinary {
		limit = maxControl
	}
	if n > limit {
		return 0, nil, protoErr("message of %d bytes", n)
	}
	var key [4]byte
	if wantMask {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return 0, nil, err
		}
	}
	if uint64(cap(buf)) >= n {
		payload = buf[:n]
	} else {
		payload = make([]byte, n)
	}
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if wantMask {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	return op, payload, nil
}

// appendWS appends one FIN WebSocket frame with opcode op. With mask (the
// client side) a random masking key is used.
func appendWS(b []byte, op byte, p []byte, mask bool) []byte {
	if !mask {
		return appendWSKey(b, op, p, nil)
	}
	var key [4]byte
	_, _ = rand.Read(key[:])
	return appendWSKey(b, op, p, &key)
}

// appendWSKey appends one FIN WebSocket frame, masked with key if not nil.
func appendWSKey(b []byte, op byte, p []byte, key *[4]byte) []byte {
	b = append(b, 0x80|op)
	var m byte
	if key != nil {
		m = 0x80
	}
	switch n := len(p); {
	case n < 126:
		b = append(b, m|byte(n))
	case n <= 0xffff:
		b = append(b, m|126)
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	default:
		b = append(b, m|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if key == nil {
		return append(b, p...)
	}
	b = append(b, key[:]...)
	off := len(b)
	b = append(b, p...)
	for i := range p {
		b[off+i] ^= key[i%4]
	}
	return b
}

// appendFrame appends the relnet frame typ whose payload is the
// concatenation of parts. The caller keeps the payload ≤ MaxPayload.
func appendFrame(b []byte, typ byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b = append(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// parseFrame splits one relnet frame (a whole binary message) and checks
// its type and length. Payload sizes per type are checked by the reader of
// each side.
func parseFrame(m []byte) (typ byte, payload []byte, err error) {
	if len(m) < frameHeader {
		return 0, nil, protoErr("short frame")
	}
	typ = m[0]
	if typ < FrameSend || typ > FrameClose {
		return 0, nil, protoErr("frame type %d", typ)
	}
	if n := int(binary.BigEndian.Uint16(m[1:])); n != len(m)-frameHeader {
		return 0, nil, protoErr("frame len %d in a %d-byte message", n, len(m))
	}
	return typ, m[frameHeader:], nil
}

// closePayload is the payload of a WebSocket close frame: status 1000
// (normal) or 1002 (protocol error).
func closePayload(protocolError bool) []byte {
	if protocolError {
		return []byte{0x03, 0xea}
	}
	return []byte{0x03, 0xe8}
}

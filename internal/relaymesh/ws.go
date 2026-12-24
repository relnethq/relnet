package relaymesh

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
)

// The link speaks the same minimal RFC 6455 subset as the relay
// (PROTOCOL-M3 §3): one mesh frame (type u8 + len u16 + payload) per
// binary WebSocket message; the dialing side masks.

// Subprotocol is the Sec-WebSocket-Protocol of a link.
const Subprotocol = "relnet-cluster-relay.v1"

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA
)

const (
	frameHeader = 3
	maxPayload  = 0xffff
	maxMessage  = frameHeader + maxPayload
	maxControl  = 125
)

var errProtocol = errors.New("relaymesh: protocol error")

func protoErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errProtocol, fmt.Sprintf(format, a...))
}

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// UpgradeKey checks a link's upgrade request (GET, HTTP/1.1, WebSocket 13,
// subprotocol relnet-cluster-relay.v1) and returns its key.
func UpgradeKey(r *http.Request) (string, bool) {
	if r.ProtoMajor != 1 || r.Method != http.MethodGet ||
		!headerHas(r.Header, "Connection", "upgrade") || !headerHas(r.Header, "Upgrade", "websocket") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" || !headerHas(r.Header, "Sec-WebSocket-Protocol", Subprotocol) {
		return "", false
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if b, err := base64.StdEncoding.DecodeString(key); err != nil || len(b) != 16 {
		return "", false
	}
	return key, true
}

func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for t := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// readWS reads one WebSocket frame (FIN, no RSV, binary/close/ping/pong,
// masked exactly when wantMask) into buf when it fits.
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
		maskBytes(payload, key)
	}
	return op, payload, nil
}

func maskBytes(p []byte, key [4]byte) {
	for i := range p {
		p[i] ^= key[i%4]
	}
}

// wsWriter writes WebSocket frames to a bufio.Writer, masking (with a
// non-cryptographic key: masking only matters to intermediaries) when it
// is the dialing side.
type wsWriter struct {
	bw      *bufio.Writer
	mask    bool
	scratch []byte
}

func (w *wsWriter) write(op byte, p []byte) {
	var h [14]byte
	h[0] = 0x80 | op
	var m byte
	if w.mask {
		m = 0x80
	}
	n := 2
	switch l := len(p); {
	case l < 126:
		h[1] = m | byte(l)
	case l <= 0xffff:
		h[1] = m | 126
		binary.BigEndian.PutUint16(h[2:], uint16(l))
		n = 4
	default:
		h[1] = m | 127
		binary.BigEndian.PutUint64(h[2:], uint64(l))
		n = 10
	}
	if !w.mask {
		w.bw.Write(h[:n])
		w.bw.Write(p)
		return
	}
	var key [4]byte
	binary.BigEndian.PutUint32(key[:], rand.Uint32())
	copy(h[n:], key[:])
	w.bw.Write(h[:n+4])
	w.scratch = append(w.scratch[:0], p...)
	maskBytes(w.scratch, key)
	w.bw.Write(w.scratch)
}

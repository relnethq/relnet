package relay_test

// M3 F0 spike SP3 (P2 = WebSocket): a stdlib-only
// RFC 6455 handshake and binary frames over an HTTP/1.1 Upgrade on a TLS
// server that also offers h2. The client pins ALPN to http/1.1 (an h2
// connection cannot be upgraded), gets 101, the server hijacks, and 10k
// binary messages round-trip. Throwaway code: stream A writes the real one.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const spikeWSGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func spikeAccept(key string) string {
	h := sha1.Sum([]byte(key + spikeWSGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// spikeWrite writes one FIN binary frame, masked if mask.
func spikeWrite(w io.Writer, p []byte, mask bool) error {
	hdr := []byte{0x82, 0}
	switch n := len(p); {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 0xffff:
		hdr[1] = 126
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(n))
	default:
		hdr[1] = 127
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	if mask {
		hdr[1] |= 0x80
		var k [4]byte
		_, _ = rand.Read(k[:])
		hdr = append(hdr, k[:]...)
		p = bytes.Clone(p)
		for i := range p {
			p[i] ^= k[i%4]
		}
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}

// spikeRead reads one frame; wantMask enforces the RFC 6455 masking rule.
func spikeRead(r io.Reader, wantMask bool) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != 0x82 {
		return nil, fmt.Errorf("want a FIN binary frame, got %#x", h[0])
	}
	if masked := h[1]&0x80 != 0; masked != wantMask {
		return nil, errors.New("masking rule violated")
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > 1<<17 {
		return nil, errors.New("frame too large")
	}
	var k [4]byte
	if wantMask {
		if _, err := io.ReadFull(r, k[:]); err != nil {
			return nil, err
		}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, err
	}
	if wantMask {
		for i := range p {
			p[i] ^= k[i%4]
		}
	}
	return p, nil
}

func TestSpikeSP3WebSocketUpgradeOverH2TLS(t *testing.T) {
	const proto = "relnet-relay.v1"
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
			r.Header.Get("Sec-WebSocket-Protocol") != proto || r.Header.Get("Sec-WebSocket-Version") != "13" {
			http.Error(w, "upgrade required", http.StatusUpgradeRequired)
			return
		}
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer c.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\n\r\n", spikeAccept(r.Header.Get("Sec-WebSocket-Key")), proto)
		if err := rw.Flush(); err != nil {
			return
		}
		for { // echo
			p, err := spikeRead(rw, true)
			if err != nil {
				return
			}
			if err := spikeWrite(rw, p, false); err != nil {
				return
			}
			if err := rw.Flush(); err != nil {
				return
			}
		}
	}))
	srv.EnableHTTP2 = true
	// Like a real http.Server with TLS (httptest alone would offer only h2).
	srv.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	srv.StartTLS()
	defer srv.Close()

	// The server really offers h2: a default client negotiates it.
	h2 := srv.Client()
	resp, err := h2.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("server does not offer h2 (got %s); the spike would prove nothing", resp.Proto)
	}

	// Client pinned to HTTP/1.1 by ALPN, and the default h2-capable client:
	// net/http sends requests carrying Upgrade over a fresh HTTP/1-only
	// connection (no ALPN offered), so both must work.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	tr.ForceAttemptHTTP2 = false
	for name, hc := range map[string]*http.Client{"pinned": {Transport: tr}, "default-h2": srv.Client()} {
		t.Run(name, func(t *testing.T) { spikeRoundTrip(t, hc, srv.URL, proto) })
	}
	_ = tls.VersionTLS13
}

func spikeRoundTrip(t *testing.T, hc *http.Client, base, proto string) {
	var kb [16]byte
	_, _ = rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	req, _ := http.NewRequest("GET", base+"/v1/relay", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Protocol", proto)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %s (%s)", resp.Status, resp.Proto)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != spikeAccept(key) || resp.Header.Get("Sec-WebSocket-Protocol") != proto {
		t.Fatalf("bad handshake headers %v", resp.Header)
	}
	if cs := resp.TLS; cs == nil || cs.NegotiatedProtocol == "h2" {
		t.Fatalf("ALPN: %+v", cs)
	}
	conn, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatalf("101 body is not a ReadWriteCloser: %T", resp.Body)
	}
	defer conn.Close()

	br := bufio.NewReader(conn)
	const n = 10000
	errc := make(chan error, 1)
	go func() { // writer runs ahead of the reader: full duplex
		for i := range n {
			p := make([]byte, 3+i%1400)
			binary.BigEndian.PutUint16(p, uint16(i))
			if err := spikeWrite(conn, p, true); err != nil {
				errc <- err
				return
			}
		}
		errc <- nil
	}()
	for i := range n {
		p, err := spikeRead(br, false)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if len(p) != 3+i%1400 || binary.BigEndian.Uint16(p) != uint16(i) {
			t.Fatalf("frame %d: len %d seq %d", i, len(p), binary.BigEndian.Uint16(p))
		}
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	t.Logf("%d messages round-tripped (%s, ALPN %q)", n, resp.Proto, resp.TLS.NegotiatedProtocol)
}

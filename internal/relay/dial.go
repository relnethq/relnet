package relay

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ClientIdle is how long a client connection may go without any frame
// from the server (which pings every PingEvery) before it is considered
// dead and closed. Real time.
var ClientIdle = 3 * PingEvery

// CloseError is the error Recv returns after the server closed the
// connection with a close frame; Reason is one of the Close* constants.
type CloseError struct{ Reason int }

func (e *CloseError) Error() string {
	name := map[int]string{CloseReplaced: "replaced", CloseRemoved: "removed", CloseIdle: "idle",
		CloseShutdown: "shutdown", CloseDenied: "denied"}[e.Reason]
	if name == "" {
		name = fmt.Sprint(e.Reason)
	}
	return "relay: closed by the server: " + name
}

// Dial opens a relay connection to url (http or https, GET /v1/relay) with
// nodeKey. It always speaks HTTP/1.1 (ALPN http/1.1: an h2 connection
// cannot be upgraded) and never follows redirects (the node key must not
// travel to another origin). A 401 is ErrUnauthorized (wrapped): retrying
// cannot fix it. hc nil = http.DefaultClient; its Timeout does not apply
// (ctx bounds the handshake only).
func Dial(ctx context.Context, hc *http.Client, url, nodeKey string) (Conn, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	c := *hc
	c.Timeout = 0
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var t1 *http.Transport
	if tr, ok := c.Transport.(*http.Transport); ok {
		t1 = tr.Clone()
	} else if c.Transport == nil {
		t1 = http.DefaultTransport.(*http.Transport).Clone()
	}
	if t1 != nil {
		t1.ForceAttemptHTTP2 = false
		t1.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		if t1.TLSClientConfig != nil {
			t1.TLSClientConfig = t1.TLSClientConfig.Clone()
		} else {
			t1.TLSClientConfig = &tls.Config{}
		}
		t1.TLSClientConfig.NextProtos = []string{"http/1.1"}
		var p http.Protocols
		p.SetHTTP1(true)
		t1.Protocols = &p
		c.Transport = t1
		defer t1.CloseIdleConnections()
	}

	var kb [16]byte
	_, _ = rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	// The upgraded connection must outlive ctx: the request runs on a
	// context that ctx cancels only until Do returns.
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, cancel)
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("relay: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+nodeKey)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Protocol", Subprotocol)
	resp, err := c.Do(req)
	if !stop() {
		if err == nil {
			resp.Body.Close()
		}
		cancel()
		return nil, fmt.Errorf("relay: %w", context.Cause(ctx))
	}
	if err != nil {
		cancel()
		return nil, fmt.Errorf("relay: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer cancel()
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("%w (%s)", ErrUnauthorized, strings.TrimSpace(string(body)))
		}
		return nil, fmt.Errorf("relay: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	switch {
	case !ok:
		resp.Body.Close()
		cancel()
		return nil, errors.New("relay: 101 without a connection")
	case !headerHas(resp.Header, "Upgrade", "websocket") || resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) ||
		resp.Header.Get("Sec-WebSocket-Protocol") != Subprotocol:
		rwc.Close()
		cancel()
		return nil, errors.New("relay: bad WebSocket handshake")
	}
	cc := &client{
		rwc:    rwc,
		br:     bufio.NewReaderSize(rwc, 32<<10),
		in:     make(chan packet, 64),
		done:   make(chan struct{}),
		cancel: cancel,
	}
	cc.idle = time.AfterFunc(ClientIdle, func() { cc.fail(errors.New("relay: no traffic from the server")) })
	go cc.readLoop()
	return cc, nil
}

type packet struct {
	src [32]byte
	pkt []byte
}

// client is the agent side of a relay connection.
type client struct {
	rwc    io.ReadWriteCloser
	br     *bufio.Reader
	in     chan packet
	idle   *time.Timer
	cancel context.CancelFunc

	wmu sync.Mutex // serializes writes

	once sync.Once
	done chan struct{}
	err  error // why it ended; set before done closes
}

func (c *client) Send(dst [32]byte, pkt []byte) error {
	if len(pkt) > MaxPayload-32 {
		return fmt.Errorf("relay: packet of %d bytes is too large", len(pkt))
	}
	select {
	case <-c.done:
		return c.err
	default:
	}
	return c.write(opBinary, appendFrame(make([]byte, 0, frameHeader+32+len(pkt)), FrameSend, dst[:], pkt))
}

// write sends one masked WebSocket message.
func (c *client) write(op byte, p []byte) error {
	m := appendWS(make([]byte, 0, len(p)+14), op, p, true)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if _, err := c.rwc.Write(m); err != nil {
		c.fail(fmt.Errorf("relay: %w", err))
		return c.err
	}
	return nil
}

func (c *client) Recv() ([32]byte, []byte, error) {
	select {
	case p := <-c.in:
		return p.src, p.pkt, nil
	case <-c.done:
		return [32]byte{}, nil, c.err
	}
}

func (c *client) Close() error {
	c.fail(net.ErrClosed)
	return nil
}

// fail ends the connection with err (the first error wins).
func (c *client) fail(err error) {
	c.once.Do(func() {
		c.err = err
		close(c.done)
		c.idle.Stop()
		c.rwc.Close()
		c.cancel()
	})
}

func (c *client) readLoop() {
	var buf []byte // fresh per message: Recv hands packets out
	for {
		op, m, err := readWS(c.br, false, buf)
		if err != nil {
			c.fail(fmt.Errorf("relay: %w", err))
			return
		}
		c.idle.Reset(ClientIdle)
		switch op {
		case opPing:
			_ = c.write(opPong, m)
			continue
		case opPong:
			continue
		case opClose:
			_ = c.write(opClose, closePayload(false))
			c.fail(fmt.Errorf("relay: %w", net.ErrClosed))
			return
		}
		typ, p, err := parseFrame(m)
		if err == nil {
			err = c.handle(typ, p)
		}
		if err != nil {
			if errors.Is(err, errProtocol) {
				_ = c.write(opClose, closePayload(true))
			}
			c.fail(err)
			return
		}
	}
}

func (c *client) handle(typ byte, p []byte) error {
	switch typ {
	case FrameRecv:
		if len(p) < 32 {
			return protoErr("recv of %d bytes", len(p))
		}
		select {
		case c.in <- packet{[32]byte(p[:32]), p[32:]}:
		case <-c.done:
		}
	case FramePing:
		if len(p) != 8 {
			return protoErr("ping of %d bytes", len(p))
		}
		return c.write(opBinary, appendFrame(nil, FramePong, p))
	case FramePong:
		if len(p) != 8 {
			return protoErr("pong of %d bytes", len(p))
		}
	case FramePeerGone:
		if len(p) != 33 {
			return protoErr("peer_gone of %d bytes", len(p))
		}
	case FrameClose:
		if len(p) != 1 {
			return protoErr("close of %d bytes", len(p))
		}
		return &CloseError{Reason: int(p[0])}
	default:
		return protoErr("frame type %d from the server", typ)
	}
	return nil
}

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"sync"
	"time"

	"relnet/internal/pathbind"
	"relnet/internal/sockopt"
)

// M5: Deps.Bypass applied to relnet's own sockets, and the control
// server's addresses (resolved once, then kept).

// ctrlAddrs are the control server's addresses: the host of the control
// URL, resolved (through the bypass when there is one) and kept, so the
// agent keeps reaching the control when the resolver does not answer, as
// with -exit-node-strict and a dead exit node. They are also what an
// accepted route must never cover (translate, identity.Underlay).
type ctrlAddrs struct {
	host     string // "" = the URL has an IP or no host
	resolver *net.Resolver

	mu    sync.Mutex
	ips   []netip.Addr
	tried time.Time // last mayRetry that said yes
}

// mayRetry rate-limits lookups made from the agent's loop (one every
// 30 s while nothing is known).
func (c *ctrlAddrs) mayRetry(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.host == "" || now.Sub(c.tried) < 30*time.Second {
		return false
	}
	c.tried = now
	return true
}

func newCtrlAddrs(controlURL string, bypass sockopt.Bypass) *ctrlAddrs {
	c := &ctrlAddrs{resolver: net.DefaultResolver}
	u, err := url.Parse(controlURL)
	if err != nil || u.Hostname() == "" {
		return c
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		c.ips = []netip.Addr{ip.Unmap()}
		return c
	}
	c.host = u.Hostname()
	if bypass != nil && runtime.GOOS == "linux" {
		// The Go resolver with its own sockets marked: DNS of the
		// control never goes through the exit node. (macOS keeps the
		// system resolver: the kept addresses cover it.)
		d := &net.Dialer{Timeout: 10 * time.Second, Control: bypass}
		c.resolver = &net.Resolver{PreferGo: true, Dial: d.DialContext}
	}
	return c
}

// lookup resolves host: fresh when the resolver answers (and kept), the
// last good answer when it does not.
func (c *ctrlAddrs) lookup(ctx context.Context) ([]netip.Addr, error) {
	if c.host == "" {
		return c.addrs(), nil
	}
	ips, err := c.resolver.LookupNetIP(ctx, "ip", c.host)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil && len(ips) > 0 {
		c.ips = c.ips[:0]
		for _, ip := range ips {
			c.ips = append(c.ips, ip.Unmap())
		}
		return slices.Clone(c.ips), nil
	}
	if len(c.ips) > 0 {
		return slices.Clone(c.ips), nil
	}
	if err == nil {
		err = fmt.Errorf("no address for %s", c.host)
	}
	return nil, err
}

// addrs are the addresses known now (no lookup).
func (c *ctrlAddrs) addrs() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.ips)
}

// dial connects to addr; for the control's host it dials its kept
// addresses in order, so a dead resolver does not cut the control off.
func (c *ctrlAddrs) dial(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || c.host == "" || host != c.host {
			return d.DialContext(ctx, network, addr)
		}
		ips, err := c.lookup(ctx)
		if err != nil {
			return nil, err
		}
		var errs []error
		for _, ip := range ips {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			errs = append(errs, err)
		}
		return nil, errors.Join(errs...)
	}
}

// bypassHTTP returns a copy of hc (nil = http.DefaultClient) whose
// connections are dialed with bypass as Control, so the control API and
// the relay never go through an exit node; the control's host is dialed
// at ctrl's addresses (TLS still checks the name of the URL).
func bypassHTTP(hc *http.Client, bypass sockopt.Bypass, ctrl *ctrlAddrs) *http.Client {
	out := &http.Client{}
	if hc != nil {
		*out = *hc
	}
	var tr *http.Transport
	if t, ok := out.Transport.(*http.Transport); ok {
		tr = t.Clone()
	} else {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: bypass}
	t := &connTracker{conns: map[*trackedConn]struct{}{}}
	tr.DialContext = t.dial(ctrl.dial(d))
	out.Transport = tr
	trackers.Store(tr, t)
	return out
}

// M6 (X3, Q21): a bypassed connection is bound (IP_BOUND_IF) to the
// interface of the default route when it was dialed; after a network
// change it is dead, even the long-poll in flight. bypassHTTP's dialer
// tracks its connections (those of relay.Dial too: it clones the
// transport, dialer included) so netChanged can close them all and the
// next request dials again, bound to the new interface.

// trackers maps a bypassHTTP transport to its connections.
var trackers sync.Map // *http.Transport → *connTracker

type connTracker struct {
	mu    sync.Mutex
	conns map[*trackedConn]struct{}
}

type trackedConn struct {
	net.Conn
	t    *connTracker
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.t.mu.Lock()
		delete(c.t.conns, c)
		c.t.mu.Unlock()
	})
	return c.Conn.Close()
}

func (t *connTracker) dial(next func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := next(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tc := &trackedConn{Conn: c, t: t}
		t.mu.Lock()
		t.conns[tc] = struct{}{}
		t.mu.Unlock()
		return tc, nil
	}
}

func (t *connTracker) closeAll() int {
	t.mu.Lock()
	cs := make([]*trackedConn, 0, len(t.conns))
	for c := range t.conns {
		cs = append(cs, c)
	}
	t.mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
	}
	return len(cs)
}

// closeBypassConns drops hc's connections after a network change: all of
// them for a bypassHTTP client (bound to the old interface), the idle
// ones otherwise. Requests in flight on a closed one fail and are retried
// by their callers (the netmap poll, the relay loop).
func closeBypassConns(hc *http.Client) int {
	if hc == nil {
		return 0
	}
	hc.CloseIdleConnections()
	if tr, ok := hc.Transport.(*http.Transport); ok {
		if t, ok := trackers.Load(tr); ok {
			return t.(*connTracker).closeAll()
		}
	}
	return 0
}

// forgetBypassHTTP drops hc's tracker (the agent stopped).
func forgetBypassHTTP(hc *http.Client) {
	if hc == nil {
		return
	}
	if tr, ok := hc.Transport.(*http.Transport); ok {
		trackers.Delete(tr)
	}
}

// bypassListen is pathbind's socket (WireGuard, STUN, probes) opened with
// bypass as Control: one dual-stack UDP socket (no GSO while an exit node
// is possible).
func bypassListen(bypass sockopt.Bypass) pathbind.ListenFunc {
	return func(port uint16) (net.PacketConn, error) {
		lc := net.ListenConfig{Control: bypass}
		return lc.ListenPacket(context.Background(), "udp", fmt.Sprintf(":%d", port))
	}
}

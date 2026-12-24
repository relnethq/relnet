package filter_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"relnet/internal/filter"
	"relnet/internal/wg"
	"relnet/internal/wg/wgnetstack"
)

type node struct {
	priv, pub [32]byte
	ip        netip.Addr
	port      int
	dev       wg.Device
	net       *netstack.Net
	filter    filter.Filter
}

func newNode(t *testing.T, ip string, filtered bool) *node {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{ip: netip.MustParseAddr(ip)}
	copy(n.priv[:], k.Bytes())
	copy(n.pub[:], k.PublicKey().Bytes())
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n.port = c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	tdev, tnet, err := wgnetstack.New(n.ip, 1280)
	if err != nil {
		t.Fatal(err)
	}
	n.net = tnet
	if filtered {
		tdev, n.filter = filter.Wrap(tdev, nil)
	}
	n.dev, err = wg.NewUserspace(tdev, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.dev.Close() })
	return n
}

func link(t *testing.T, a, b *node) {
	t.Helper()
	cfg := func(self, peer *node) wg.Config {
		return wg.Config{PrivateKey: self.priv, ListenPort: self.port, Peers: []wg.Peer{{
			PublicKey:  peer.pub,
			Endpoint:   netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(peer.port)),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(peer.ip, 32)},
			Keepalive:  time.Second,
		}}}
	}
	if err := a.dev.Apply(cfg(a, b)); err != nil {
		t.Fatal(err)
	}
	if err := b.dev.Apply(cfg(b, a)); err != nil {
		t.Fatal(err)
	}
	waitHandshake(t, a, b)
}

// waitHandshake waits until both ends have a WireGuard session, so the
// filter assertions that follow measure the filter and not the handshake.
//
// Without it the test was flaky under load (H28): the end with the higher
// public key defers its keepalive (wg.deferKeepalives), but the first dial
// right after link makes it initiate anyway, and its initiation crosses the
// one the other end sent on Apply. wireguard-go then rejects both responses
// (each end overwrote its own handshake state when it consumed the other's
// initiation) and only retries after REKEY_TIMEOUT (5 s + jitter); two
// crossings in a row exceeded the 10 s dial timeout. The handshake itself
// is WireGuard's business (internal/wg), not the filter's.
func waitHandshake(t *testing.T, ends ...*node) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second) // several REKEY_TIMEOUTs even on a loaded machine
	for _, n := range ends {
		for {
			st, err := n.dev.Status()
			if err != nil {
				t.Fatal(err)
			}
			if len(st) == 1 && !st[0].LastHandshake.IsZero() {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%v: no WireGuard handshake after 60 s", n.ip)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func (n *node) listen(t *testing.T, port uint16) {
	t.Helper()
	ln, err := n.net.ListenTCPAddrPort(netip.AddrPortFrom(n.ip, port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
}

func dial(from, to *node, port uint16, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return from.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to.ip, port))
}

func roundTrip(c net.Conn, timeout time.Duration) error {
	_ = c.SetDeadline(time.Now().Add(timeout))
	msg := []byte("hello")
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != string(msg) {
		return errors.New("echo mismatch")
	}
	return nil
}

// db (filtered) grants app access to :5432 only; app is unfiltered.
func TestNetstackFilterPortGrant(t *testing.T) {
	app, db := newNode(t, "100.64.0.1", false), newNode(t, "100.64.0.2", true)
	if err := db.filter.Set(db.ip, []filter.Rule{{Src: app.ip, Ports: []uint16{5432}}}); err != nil {
		t.Fatal(err)
	}
	link(t, app, db)
	db.listen(t, 5432)
	db.listen(t, 22)
	app.listen(t, 8080)

	c, err := dial(app, db, 5432, 10*time.Second)
	if err != nil {
		t.Fatalf("dial :5432: %v", err)
	}
	defer c.Close()
	if err := roundTrip(c, 5*time.Second); err != nil {
		t.Fatalf(":5432 echo: %v", err)
	}
	if c22, err := dial(app, db, 22, 2*time.Second); err == nil {
		c22.Close()
		t.Fatal(":22 reachable")
	}
	// Outbound from db is allowed and its replies come back via conntrack.
	co, err := dial(db, app, 8080, 5*time.Second)
	if err != nil {
		t.Fatalf("db→app: %v", err)
	}
	if err := roundTrip(co, 5*time.Second); err != nil {
		t.Fatalf("db→app echo: %v", err)
	}
	co.Close()

	// Revocation cuts the open :5432 connection.
	if err := db.filter.Set(db.ip, nil); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(c, 2*time.Second); err == nil {
		t.Fatal("open connection survived revocation")
	}
}

package pathbind_test

// M3 F0 spike SP1: wireguard-go accepts a custom
// conn.Bind whose peers live at synthetic ULA endpoints; the session starts
// over a "relay" (an in-memory channel), switches to direct UDP without a
// new handshake, TCP keeps flowing, and roaming never overwrites the
// virtual endpoint because Receive only ever reports the virtual one.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"relnet/internal/wg/wgnetstack"
)

var spikeVirtual = netip.MustParseAddrPort("[fd52:4c4e:6574::1]:1")

type spikeEP struct{ ap netip.AddrPort }

func (e spikeEP) ClearSrc()           {}
func (e spikeEP) SrcToString() string { return "" }
func (e spikeEP) DstToString() string { return e.ap.String() }
func (e spikeEP) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e spikeEP) DstIP() netip.Addr   { return e.ap.Addr() }
func (e spikeEP) SrcIP() netip.Addr   { return netip.Addr{} }

// spikeBind has one peer, always reported at spikeVirtual. Sends go to the
// relay channel or, once direct is set, by UDP to peerReal.
type spikeBind struct {
	relayOut chan<- []byte
	relayIn  <-chan []byte

	direct   atomic.Bool
	peerReal atomic.Pointer[netip.AddrPort]
	relayed  atomic.Int64 // packets sent through the relay
	udpSent  atomic.Int64

	mu     sync.Mutex
	udp    *net.UDPConn
	closed chan struct{}
	port   uint16
}

func (b *spikeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.udp, b.closed = u, make(chan struct{})
	b.port = uint16(u.LocalAddr().(*net.UDPAddr).Port)
	closed := b.closed
	recvUDP := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, _, err := u.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, net.ErrClosed
		}
		sizes[0], eps[0] = n, spikeEP{spikeVirtual} // never the real source
		return 1, nil
	}
	recvRelay := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-closed:
			return 0, net.ErrClosed
		case p := <-b.relayIn:
			sizes[0], eps[0] = copy(packets[0], p), spikeEP{spikeVirtual}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recvUDP, recvRelay}, b.port, nil
}

func (b *spikeBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp != nil {
		b.udp.Close()
		close(b.closed)
		b.udp = nil
	}
	return nil
}

func (b *spikeBind) SetMark(uint32) error { return nil }
func (b *spikeBind) BatchSize() int       { return 1 }

func (b *spikeBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	return spikeEP{ap}, err
}

func (b *spikeBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if ep.(spikeEP).ap != spikeVirtual {
		return errors.New("spike: send to a non-virtual endpoint")
	}
	for _, buf := range bufs {
		if b.direct.Load() {
			b.mu.Lock()
			u := b.udp
			b.mu.Unlock()
			if u == nil {
				return net.ErrClosed
			}
			if _, err := u.WriteToUDPAddrPort(buf, *b.peerReal.Load()); err != nil {
				return err
			}
			b.udpSent.Add(1)
			continue
		}
		select {
		case b.relayOut <- append([]byte(nil), buf...):
			b.relayed.Add(1)
		default: // relay queue full: drop, like a real relay
		}
	}
	return nil
}

func TestSpikeSP1RelayToDirectKeepsSession(t *testing.T) {
	ab, ba := make(chan []byte, 256), make(chan []byte, 256)
	type side struct {
		priv *ecdh.PrivateKey
		addr netip.Addr
		bind *spikeBind
		dev  *device.Device
		tnet *netstack.Net
	}
	mk := func(ip string, out chan<- []byte, in <-chan []byte) *side {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &side{priv: k, addr: netip.MustParseAddr(ip), bind: &spikeBind{relayOut: out, relayIn: in}}
	}
	a, b := mk("100.64.0.1", ab, ba), mk("100.64.0.2", ba, ab)
	start := func(self, peer *side) {
		tdev, tnet, err := wgnetstack.New(self.addr, 1280)
		if err != nil {
			t.Fatal(err)
		}
		self.tnet = tnet
		self.dev = device.NewDevice(tdev, self.bind, device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(self.dev.Close)
		cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=1\n",
			hex.EncodeToString(self.priv.Bytes()), hex.EncodeToString(peer.priv.PublicKey().Bytes()), spikeVirtual, peer.addr)
		if err := self.dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := self.dev.Up(); err != nil {
			t.Fatal(err)
		}
	}
	start(a, b)
	start(b, a)

	// TCP echo server on b, continuous client on a.
	ln, err := b.tnet.ListenTCPAddrPort(netip.AddrPortFrom(b.addr, 8080))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	// Both ends start with persistent keepalives, so their first
	// initiations may cross and cost a 5 s REKEY_TIMEOUT; with the whole
	// suite (-race, other packages) the first dial took longer than 10 s
	//: what this spike checks is the switch, not the dial.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dialStart := time.Now()
	c, err := a.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(b.addr, 8080))
	if err != nil {
		t.Fatalf("dial over relay: %v", err)
	}
	t.Logf("first TCP connection over the relay after %s", time.Since(dialStart).Round(time.Millisecond))
	defer c.Close()

	var (
		mu     sync.Mutex
		maxGap time.Duration
		echoes int
	)
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		last := time.Now()
		buf := make([]byte, 32)
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := fmt.Sprintf("ping %08d", i)
			if _, err := c.Write([]byte(msg)); err != nil {
				done <- err
				return
			}
			if _, err := io.ReadFull(c, buf[:len(msg)]); err != nil || string(buf[:len(msg)]) != msg {
				done <- fmt.Errorf("echo %d: %q %v", i, buf[:len(msg)], err)
				return
			}
			now := time.Now()
			mu.Lock()
			maxGap, echoes = max(maxGap, now.Sub(last)), echoes+1
			mu.Unlock()
			last = now
			time.Sleep(10 * time.Millisecond)
		}
	}()

	time.Sleep(1500 * time.Millisecond)
	hsA, hsB := handshake(t, a.dev), handshake(t, b.dev)
	if hsA.IsZero() || hsB.IsZero() || a.bind.relayed.Load() == 0 {
		t.Fatalf("no handshake over the relay (a=%v b=%v relayed=%d)", hsA, hsB, a.bind.relayed.Load())
	}
	// Switch both sides to direct UDP (b first: a's next packets arrive
	// directly while a still sends by relay, as during a real promotion).
	pa, pb := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), a.bind.port),
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), b.bind.port)
	b.bind.peerReal.Store(&pa)
	a.bind.peerReal.Store(&pb)
	b.bind.direct.Store(true)
	time.Sleep(50 * time.Millisecond)
	a.bind.direct.Store(true)
	relayedAtSwitch := a.bind.relayed.Load() + b.bind.relayed.Load()
	time.Sleep(2 * time.Second)
	close(stop)
	if err := <-done; err != nil {
		t.Fatalf("TCP echo broke: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	t.Logf("echoes=%d maxGap=%s relayed=%d udp=%d/%d", echoes, maxGap, relayedAtSwitch, a.bind.udpSent.Load(), b.bind.udpSent.Load())
	// A session lost in the switch costs a REKEY_TIMEOUT (5 s); under a
	// loaded -race suite a healthy switch has shown gaps above 1 s.
	if maxGap > 3*time.Second {
		t.Errorf("TCP stalled %s across the switch", maxGap)
	}
	if a.bind.udpSent.Load() == 0 || b.bind.udpSent.Load() == 0 {
		t.Errorf("nothing went direct")
	}
	if got := a.bind.relayed.Load() + b.bind.relayed.Load(); got != relayedAtSwitch {
		t.Errorf("relay still used after the switch: %d -> %d", relayedAtSwitch, got)
	}
	if h := handshake(t, a.dev); !h.Equal(hsA) {
		t.Errorf("a re-handshook: %v -> %v", hsA, h)
	}
	if h := handshake(t, b.dev); !h.Equal(hsB) {
		t.Errorf("b re-handshook: %v -> %v", hsB, h)
	}
	for _, d := range []*device.Device{a.dev, b.dev} {
		if ep := uapiValue(t, d, "endpoint"); ep != spikeVirtual.String() {
			t.Errorf("roaming replaced the virtual endpoint: %s", ep)
		}
	}
}

func uapiValue(t *testing.T, d *device.Device, key string) string {
	t.Helper()
	s, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return v
		}
	}
	return ""
}

func handshake(t *testing.T, d *device.Device) time.Time {
	sec, nsec := uapiValue(t, d, "last_handshake_time_sec"), uapiValue(t, d, "last_handshake_time_nsec")
	var s, n int64
	fmt.Sscan(sec, &s)
	fmt.Sscan(nsec, &n)
	if s == 0 && n == 0 {
		return time.Time{}
	}
	return time.Unix(s, n)
}

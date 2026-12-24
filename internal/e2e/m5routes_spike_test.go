package e2e

// M5 F0 spike SP8: can gVisor's netstack act as a
// subnet router without root? A "router" stack has two NICs, mesh
// (100.64.0.1) and LAN (10.20.0.1), with IPv4 forwarding on; a LAN stack
// hosts 10.20.0.5:5432 and :22; a client (100.64.0.2) dials through it,
// first over a plain channel link, then over real wireguard-go devices
// (client on wgnetstack, router on a tun.Device over its mesh NIC) as in
// the e2e harness. A drop hook in the router's tun Write, where filter.Wrap
// sits, stands in for the forward filter (Rule.Dst, stream F): today's
// engine drops every packet not addressed to self (H18), which the last
// subtest shows. Masquerade uses gVisor's own iptables NAT table.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"relnet/internal/filter"
	"relnet/internal/wg/wgnetstack"
)

var (
	sp8Client  = netip.MustParseAddr("100.64.0.2")
	sp8RtrMesh = netip.MustParseAddr("100.64.0.1")
	sp8RtrLAN  = netip.MustParseAddr("10.20.0.1")
	sp8DB      = netip.MustParseAddr("10.20.0.5")
)

const sp8MTU = 1280

func sp8Addr(a netip.Addr) tcpip.Address { return tcpip.AddrFromSlice(a.AsSlice()) }

func sp8Subnet(p string) tcpip.Subnet {
	pp := netip.MustParsePrefix(p)
	return tcpip.AddressWithPrefix{Address: sp8Addr(pp.Addr()), PrefixLen: pp.Bits()}.Subnet()
}

// sp8SkipRace keeps the spike out of the -race run of the whole suite: it
// passes there (28 s with -race -run SP8 alone, F0), but its blocked dials
// cost 10 s each and gVisor under tsan competes with the M3/M4 scenarios
// for CPU. Stream E turns it into the M5b harness (E1).
func sp8SkipRace(t *testing.T) {
	if raceSlowdown > 1 && os.Getenv("RELNET_SP8_RACE") == "" {
		t.Skip("SP8 spike skipped with -race (RELNET_SP8_RACE=1 runs it)")
	}
}

func sp8Stack(t *testing.T) *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
		HandleLocal:        true,
	})
	t.Cleanup(s.Close)
	return s
}

func sp8NIC(t *testing.T, s *stack.Stack, id tcpip.NICID, name string, ep stack.LinkEndpoint, addr netip.Addr, routes ...string) {
	t.Helper()
	if err := s.CreateNICWithOptions(id, ep, stack.NICOptions{Name: name}); err != nil {
		t.Fatalf("CreateNIC %s: %v", name, err)
	}
	pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: sp8Addr(addr).WithPrefix()}
	if err := s.AddProtocolAddress(id, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress %s: %v", name, err)
	}
	for _, r := range routes {
		s.AddRoute(tcpip.Route{Destination: sp8Subnet(r), NIC: id})
	}
}

// sp8DstPort is the TCP destination port of an IPv4 packet (0 if none).
func sp8DstPort(p []byte) uint16 {
	if len(p) < 20 || p[0]>>4 != 4 || p[9] != 6 {
		return 0
	}
	ihl := int(p[0]&0xf) * 4
	if len(p) < ihl+4 {
		return 0
	}
	return binary.BigEndian.Uint16(p[ihl+2:])
}

// sp8Pump copies packets read from one channel endpoint into the other
// (a point-to-point link without link-layer headers). drop, if set,
// discards packets in transit. mu, if set, is held while injecting into to
// (its stack takes packets from one NIC at a time).
func sp8Pump(ctx context.Context, from, to *channel.Endpoint, drop func([]byte) bool, mu *sync.Mutex) {
	for {
		pkt := from.ReadContext(ctx)
		if pkt == nil {
			return
		}
		// Copy before DecRef: the view's bytes go back to gVisor's pool
		// with the packet (using them after was a data race under -race).
		v := pkt.ToView()
		b := append([]byte(nil), v.AsSlice()...)
		v.Release()
		pkt.DecRef()
		if drop != nil && drop(b) {
			continue
		}
		nb := inboundPkt(b)
		if mu != nil {
			mu.Lock()
		}
		to.InjectInbound(header.IPv4ProtocolNumber, nb)
		if mu != nil {
			mu.Unlock()
		}
		nb.DecRef()
	}
}

func sp8Link(t *testing.T, a, b *channel.Endpoint, drop func([]byte) bool) {
	sp8LinkInto(t, a, b, drop, nil, nil)
}

// sp8LinkInto is sp8Link holding muA while injecting into a and muB into b.
func sp8LinkInto(t *testing.T, a, b *channel.Endpoint, drop func([]byte) bool, muA, muB *sync.Mutex) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go sp8Pump(ctx, a, b, drop, muB)
	go sp8Pump(ctx, b, a, drop, muA)
}

// chanTun is a tun.Device over a channel endpoint of a stack (what
// wireguard-go's netstack does, but on a stack we own, so it can have a
// second NIC). drop, if set, discards packets wireguard-go writes (peer →
// stack), the place filter.Wrap sits in the agent.
type chanTun struct {
	ep     *channel.Endpoint
	events chan tun.Event
	in     chan []byte
	drop   func([]byte) bool
	cancel context.CancelFunc
	once   sync.Once
	mu     *sync.Mutex // if set, held while injecting into the stack
}

func newChanTun(ep *channel.Endpoint, drop func([]byte) bool) *chanTun {
	ctx, cancel := context.WithCancel(context.Background())
	ct := &chanTun{ep: ep, events: make(chan tun.Event, 1), in: make(chan []byte, 256), drop: drop, cancel: cancel}
	ct.events <- tun.EventUp
	go func() {
		defer close(ct.in)
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			b := append([]byte(nil), v.AsSlice()...)
			v.Release()
			pkt.DecRef()
			select {
			case ct.in <- b:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ct
}

func (c *chanTun) File() *os.File           { return nil }
func (c *chanTun) MTU() (int, error)        { return sp8MTU, nil }
func (c *chanTun) Name() (string, error)    { return "sp8", nil }
func (c *chanTun) Events() <-chan tun.Event { return c.events }
func (c *chanTun) BatchSize() int           { return 1 }
func (c *chanTun) Close() error {
	c.once.Do(func() { c.cancel(); close(c.events) })
	return nil
}

func (c *chanTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	b, ok := <-c.in
	if !ok {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], b)
	return 1, nil
}

func (c *chanTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := b[offset:]
		if len(p) == 0 || p[0]>>4 != 4 || (c.drop != nil && c.drop(p)) {
			continue
		}
		pkb := inboundPkt(p)
		if c.mu != nil {
			c.mu.Lock()
		}
		c.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		if c.mu != nil {
			c.mu.Unlock()
		}
		pkb.DecRef()
	}
	return len(bufs), nil
}

// sp8Router builds the router stack (mesh NIC 1 = meshEP, LAN NIC 2) and
// the LAN stack with listeners on 10.20.0.5:5432 and :22 that report the
// source address they see.
type sp8Lab struct {
	router *stack.Stack
	seen   chan netip.Addr // remote address of each LAN accept
}

func sp8Build(t *testing.T, meshEP stack.LinkEndpoint, forwarding bool) *sp8Lab {
	t.Helper()
	r := sp8Stack(t)
	lanR := channel.New(512, sp8MTU, "")
	sp8NIC(t, r, 1, "mesh", meshEP, sp8RtrMesh, "100.64.0.0/10")
	sp8NIC(t, r, 2, "lan", lanR, sp8RtrLAN, "10.20.0.0/24")
	if err := r.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, forwarding); err != nil {
		t.Fatal(err)
	}

	lan := sp8Stack(t)
	lanC := channel.New(512, sp8MTU, "")
	sp8NIC(t, lan, 1, "eth0", lanC, sp8DB, "0.0.0.0/0") // default route = the router
	sp8Link(t, lanR, lanC, nil)

	lab := &sp8Lab{router: r, seen: make(chan netip.Addr, 16)}
	for _, port := range []uint16{5432, 22} {
		ln, err := gonet.ListenTCP(lan, tcpip.FullAddress{NIC: 1, Addr: sp8Addr(sp8DB), Port: port}, ipv4.ProtocolNumber)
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
				if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
					select {
					case lab.seen <- ap.Addr():
					default:
					}
				}
				go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
			}
		}()
	}
	return lab
}

// sp8Masquerade installs NAT POSTROUTING -o lan -j MASQUERADE on s.
func sp8Masquerade(s *stack.Stack) {
	accept := func() stack.Rule {
		return stack.Rule{Filter: stack.EmptyFilter4(), Target: &stack.AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}}
	}
	masq := stack.EmptyFilter4()
	masq.OutputInterface = "lan"
	masq.OutputInterfaceMask = "\xff\xff\xff"
	tbl := stack.Table{
		Rules: []stack.Rule{
			accept(), // 0 prerouting
			accept(), // 1 input
			accept(), // 2 output
			{Filter: masq, Target: &stack.MasqueradeTarget{NetworkProtocol: header.IPv4ProtocolNumber}}, // 3 postrouting
			accept(), // 4 postrouting underflow
			{Filter: stack.EmptyFilter4(), Target: &stack.ErrorTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
		},
		BuiltinChains: [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: 3},
		Underflows:    [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: 4},
	}
	s.IPTables().ReplaceTable(stack.NATID, tbl, false)
}

type sp8Dialer func(ctx context.Context, port uint16) (net.Conn, error)

// sp8Echo dials 10.20.0.5:port and does one echo; it returns how long it
// took or the error.
func sp8Echo(dial sp8Dialer, port uint16, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	c, err := dial(ctx, port)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	msg := []byte("sp8 hello")
	if _, err := c.Write(msg); err != nil {
		return 0, err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return 0, err
	}
	if string(got) != string(msg) {
		return 0, fmt.Errorf("echo %q", got)
	}
	return time.Since(start), nil
}

func sp8MustBlock(t *testing.T, dial sp8Dialer, port uint16, d time.Duration) {
	t.Helper()
	if _, err := sp8Echo(dial, port, d); err == nil {
		t.Fatalf("port %d reachable, want blocked", port)
	} else if !errors.Is(err, context.DeadlineExceeded) && !os.IsTimeout(err) {
		t.Logf("port %d blocked: %v", port, err)
	}
}

func sp8Seen(t *testing.T, lab *sp8Lab, want netip.Addr) {
	t.Helper()
	select {
	case got := <-lab.seen:
		if got != want {
			t.Fatalf("LAN host saw source %v, want %v", got, want)
		}
	case <-time.After(echoTimeout):
		t.Fatal("LAN host saw no connection")
	}
}

// drop22 is the stand-in for the forward filter: rule ci → 10.20.0.5:5432.
func drop22(p []byte) bool { return sp8DstPort(p) == 22 }

// TestSP8ChannelLink: client and router stacks joined by a plain link.
func TestSP8ChannelLink(t *testing.T) {
	sp8SkipRace(t)
	t.Parallel()
	build := func(t *testing.T, forwarding bool, drop func([]byte) bool) (sp8Dialer, *sp8Lab) {
		meshR := channel.New(512, sp8MTU, "")
		lab := sp8Build(t, meshR, forwarding)
		cl := sp8Stack(t)
		meshC := channel.New(512, sp8MTU, "")
		sp8NIC(t, cl, 1, "mesh", meshC, sp8Client, "100.64.0.0/10", "10.20.0.0/24")
		sp8Link(t, meshC, meshR, drop)
		return func(ctx context.Context, port uint16) (net.Conn, error) {
			return gonet.DialContextTCP(ctx, cl, tcpip.FullAddress{Addr: sp8Addr(sp8DB), Port: port}, ipv4.ProtocolNumber)
		}, lab
	}
	t.Run("forwarding", func(t *testing.T) {
		t.Parallel()
		dial, lab := build(t, true, nil)
		d, err := sp8Echo(dial, 5432, convergeTimeout)
		if err != nil {
			t.Fatal(err)
		}
		sp8Seen(t, lab, sp8Client)
		t.Logf("client → router → 10.20.0.5:5432 echo in %v (no SNAT: LAN sees %v)", d, sp8Client)
	})
	t.Run("no-forwarding", func(t *testing.T) {
		t.Parallel()
		dial, _ := build(t, false, nil)
		sp8MustBlock(t, dial, 5432, blockedDial)
	})
	t.Run("drop-hook", func(t *testing.T) {
		t.Parallel()
		dial, _ := build(t, true, drop22)
		if _, err := sp8Echo(dial, 5432, convergeTimeout); err != nil {
			t.Fatal(err)
		}
		sp8MustBlock(t, dial, 22, blockedDial)
	})
	t.Run("masquerade", func(t *testing.T) {
		t.Parallel()
		dial, lab := build(t, true, nil)
		sp8Masquerade(lab.router)
		if _, err := sp8Echo(dial, 5432, convergeTimeout); err != nil {
			t.Fatal(err)
		}
		sp8Seen(t, lab, sp8RtrLAN)
	})
}

// TestSP8WireGuard: the client is a wgnetstack node as in the harness; the
// router's wireguard-go device writes into its mesh NIC through chanTun.
func TestSP8WireGuard(t *testing.T) {
	sp8SkipRace(t)
	t.Parallel()
	if testing.Short() {
		t.Skip("wireguard handshake; skipped with -short")
	}
	type side struct {
		priv []byte
		pub  []byte
		port int
	}
	mk := func() side {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return side{priv: k.Bytes(), pub: k.PublicKey().Bytes(), port: freeUDPPort(t)}
	}
	wgUp := func(t *testing.T, td tun.Device, self, peer side, allowed ...string) {
		dev := device.NewDevice(td, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=127.0.0.1:%d\npersistent_keepalive_interval=1\n",
			hex.EncodeToString(self.priv), self.port, hex.EncodeToString(peer.pub), peer.port)
		for _, a := range allowed {
			cfg += "allowed_ip=" + a + "\n"
		}
		if err := dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
	}
	build := func(t *testing.T, wrap func(tun.Device) tun.Device, drop func([]byte) bool) (sp8Dialer, *sp8Lab) {
		a, b := mk(), mk()
		meshR := channel.New(512, sp8MTU, "")
		lab := sp8Build(t, meshR, true)
		var rt tun.Device = newChanTun(meshR, drop)
		if wrap != nil {
			rt = wrap(rt)
		}
		wgUp(t, rt, b, a, sp8Client.String()+"/32")

		ctd, cnet, err := wgnetstack.New(sp8Client, sp8MTU)
		if err != nil {
			t.Fatal(err)
		}
		// AllowedIPs of the router peer = its /32 + the approved route
		// (what Peer.routes becomes in translate, stream C).
		wgUp(t, ctd, a, b, sp8RtrMesh.String()+"/32", "10.20.0.0/24")
		return func(ctx context.Context, port uint16) (net.Conn, error) {
			return cnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(sp8DB, port))
		}, lab
	}
	t.Run("forward-and-hook", func(t *testing.T) {
		t.Parallel()
		dial, lab := build(t, nil, drop22)
		d, err := sp8Echo(dial, 5432, convergeTimeout)
		if err != nil {
			t.Fatal(err)
		}
		sp8Seen(t, lab, sp8Client)
		d2, err := sp8Echo(dial, 5432, convergeTimeout)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("wg client → router → 10.20.0.5:5432: first echo %v (handshake), next %v", d, d2)
		sp8MustBlock(t, dial, 22, blockedDial)
	})
	t.Run("masquerade", func(t *testing.T) {
		t.Parallel()
		dial, lab := build(t, nil, nil)
		sp8Masquerade(lab.router)
		if _, err := sp8Echo(dial, 5432, convergeTimeout); err != nil {
			t.Fatal(err)
		}
		sp8Seen(t, lab, sp8RtrLAN)
	})
	// H18: today's userspace engine, even with an all-ports rule for the
	// client, drops forwarded packets (dst != self). Stream F (F2) must
	// accept them when a Rule.Dst covers the destination.
	t.Run("engine-drops-forwarded-H18", func(t *testing.T) {
		t.Parallel()
		wrap := func(td tun.Device) tun.Device {
			w, f := filter.Wrap(td, nil)
			if err := f.Set(sp8RtrMesh, []filter.Rule{{Src: sp8Client, All: true}}); err != nil {
				t.Fatal(err)
			}
			return w
		}
		dial, _ := build(t, wrap, nil)
		sp8MustBlock(t, dial, 5432, blockedDial)
	})
}

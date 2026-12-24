package wgnetstack_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"relnet/internal/wg/wgnetstack"
)

// M2 F0 dependency spike: two wireguard-go devices on netstack TUNs complete
// a real handshake over UDP 127.0.0.1 and carry a TCP echo. No root needed.
func TestSpikeTwoNetstackDevicesTCPEcho(t *testing.T) {
	type side struct {
		priv *ecdh.PrivateKey
		addr netip.Addr
		port int
	}
	mk := func(ip string) side {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return side{priv: k, addr: netip.MustParseAddr(ip), port: freeUDPPort(t)}
	}
	a, b := mk("100.64.0.1"), mk("100.64.0.2")

	start := func(self, peer side) *netstack.Net {
		tdev, tnet, err := wgnetstack.New(self.addr, 1280)
		if err != nil {
			t.Fatal(err)
		}
		dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\npersistent_keepalive_interval=1\n",
			hex.EncodeToString(self.priv.Bytes()), self.port,
			hex.EncodeToString(peer.priv.PublicKey().Bytes()), peer.port, peer.addr)
		if err := dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
		return tnet
	}
	na := start(a, b)
	nb := start(b, a)

	ln, err := nb.ListenTCPAddrPort(netip.AddrPortFrom(b.addr, 8080))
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := na.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(b.addr, 8080))
	if err != nil {
		t.Fatalf("dial through tunnel: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("hello over wireguard")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo %q", got)
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

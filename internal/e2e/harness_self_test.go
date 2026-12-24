package e2e

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"relnet/internal/agent"
	"relnet/internal/wg/wgnetstack"
)

// TestHarnessSelfCheck exercises the traffic helpers on two wireguard-go
// devices configured by hand (no agent, no control server), so the harness
// is known to work before the streams land: connect, blocked, waitCut and
// eventuallyBlocked behave as the milestone scenarios expect.
func TestHarnessSelfCheck(t *testing.T) {
	e := &env{t: t, log: &tlog{t: t}}
	t.Cleanup(e.log.close)

	type side struct {
		n    *node
		priv *ecdh.PrivateKey
		dev  *device.Device
	}
	mk := func(name, ip string) *side {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		addr := netip.MustParseAddr(ip)
		tdev, tnet, err := wgnetstack.New(addr, agent.DefaultMTU)
		if err != nil {
			t.Fatal(err)
		}
		dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		n := &node{e: e, name: name, port: freeUDPPort(t), ip: addr, tnet: tnet,
			ready: make(chan struct{}), done: make(chan struct{})}
		close(n.ready)
		return &side{n: n, priv: k, dev: dev}
	}
	a, b := mk("a", "100.64.0.1"), mk("b", "100.64.0.2")
	peer := func(other *side) string {
		return fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\n",
			hex.EncodeToString(other.priv.PublicKey().Bytes()), other.n.port, other.n.ip)
	}
	for _, s := range [][2]*side{{a, b}, {b, a}} {
		self, other := s[0], s[1]
		cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(self.priv.Bytes()), self.n.port) + peer(other)
		if err := self.dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := self.dev.Up(); err != nil {
			t.Fatal(err)
		}
	}

	b.n.listen(8080)
	c := a.n.connect(b.n, 8080)
	a.n.blocked(b.n, 22) // nobody listens: refused

	// Removing the peer on b drops a's packets silently, like the filter.
	if err := b.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", hex.EncodeToString(a.priv.PublicKey().Bytes()))); err != nil {
		t.Fatal(err)
	}
	waitCut(t, c, "peer removed")
	a.n.eventuallyBlocked(b.n, 8080)
}

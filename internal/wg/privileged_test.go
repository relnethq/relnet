//go:build privileged

package wg_test

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
	"relnet/internal/netcfg"
	"relnet/internal/wg"
)

// Root-only tests: run with `sudo -E go test -tags privileged ./internal/wg/`.

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

func testIfname() string {
	if runtime.GOOS == "darwin" {
		return "utun"
	}
	return "relnettest0"
}

func TestPrivilegedUserspaceIfaceLifecycle(t *testing.T) {
	requireRoot(t)
	tdev, ifname, err := wg.OpenTUN(testIfname(), 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := wg.NewUserspace(tdev, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var priv, pub [32]byte
	copy(priv[:], k.Bytes())
	copy(pub[:], p.PublicKey().Bytes())
	if err := dev.Apply(wg.Config{PrivateKey: priv, Peers: []wg.Peer{{
		PublicKey: pub, Endpoint: netip.MustParseAddrPort("192.0.2.1:51820"),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.127.0.2/32")},
	}}}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	nc := netcfg.New(execx.New())
	if err := nc.Up(ctx, ifname, netip.MustParsePrefix("100.127.0.1/32"), 1280); err != nil {
		t.Fatal(err)
	}
	if err := nc.SetRoutes(ctx, ifname, []netip.Prefix{netip.MustParsePrefix("100.127.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		t.Fatal(err)
	}
	addrs, _ := ifi.Addrs()
	if !strings.Contains(fmt.Sprint(addrs), "100.127.0.1") {
		t.Fatalf("address not set: %v", addrs)
	}
	if err := nc.Down(ctx, ifname); err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	waitGone(t, ifname)
}

// TestPrivilegedIfaceDiesWithKill9 re-executes the test binary as a child that
// opens a TUN and blocks; after kill -9 the interface must be gone.
func TestPrivilegedIfaceDiesWithKill9(t *testing.T) {
	if os.Getenv("RELNET_TUN_CHILD") == "1" {
		tdev, name, err := wg.OpenTUN(testIfname(), 1280)
		if err != nil {
			fmt.Println("ERR", err)
			os.Exit(1)
		}
		_, _ = wg.NewUserspace(tdev, nil)
		fmt.Println("IFACE", name)
		select {}
	}
	requireRoot(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestPrivilegedIfaceDiesWithKill9$")
	cmd.Env = append(os.Environ(), "RELNET_TUN_CHILD=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(out)
	var ifname string
	for sc.Scan() {
		if n, ok := strings.CutPrefix(sc.Text(), "IFACE "); ok {
			ifname = n
			break
		}
		if strings.HasPrefix(sc.Text(), "ERR") {
			t.Fatal(sc.Text())
		}
	}
	if ifname == "" {
		t.Fatal("child did not report an interface")
	}
	if _, err := net.InterfaceByName(ifname); err != nil {
		t.Fatalf("child interface missing: %v", err)
	}
	_ = cmd.Process.Kill() // SIGKILL
	_ = cmd.Wait()
	waitGone(t, ifname)
}

func waitGone(t *testing.T, ifname string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := net.InterfaceByName(ifname); err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("interface %s still exists", ifname)
}

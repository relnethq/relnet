//go:build privileged && linux

package filter_test

// SP4 as a test (PROTOCOL-M6 §4): LAN → mesh through relnet's
// own router code (filter.NewNFT or filter.Wrap + SetForward + fwd +
// filter.NewLANIngress) on a real kernel, both backends. Same lab as
// TestPrivilegedRouter; here "client" plays the mesh node the LAN reaches
// (db) and lan (10.20.0.5, 10.20.0.6) opens the connections:
//
//	scripts/dev-linux.sh go test -tags privileged -run TestPrivilegedLANIngress -v ./internal/filter/

import (
	"context"
	"encoding/base64"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/wg"
)

func TestPrivilegedLANIngress(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	x := execx.New()
	ctx := context.Background()
	if ok, err := wg.KernelAvailable(ctx, x); !ok {
		t.Skipf("kernel WireGuard (client end) unavailable: %v", err)
	}
	for _, backend := range []string{"kernel", "userspace"} {
		t.Run(backend, func(t *testing.T) {
			if _, err := x.Run(ctx, "sysctl", "-qw", "net.ipv4.ip_forward=0"); err != nil {
				t.Fatal(err)
			}
			before := routerState(t, x)
			l := topology(t, x)
			priv, pub, _ := genKey(t)
			var r routerEnd
			switch backend {
			case "kernel":
				dev, name, err := wg.NewKernel(ctx, x, "relnetr2", t.Logf)
				if err != nil {
					t.Fatal(err)
				}
				f, cleanup, err := filter.NewNFT(ctx, x, name, nil)
				if err != nil {
					t.Fatal(err)
				}
				r = routerEnd{dev, f, name, func() { _ = dev.Close(); _ = cleanup() }}
			default:
				tdev, name, err := wg.OpenTUN("relnetr3", 1280)
				if err != nil {
					t.Fatal(err)
				}
				ft, f := filter.Wrap(tdev, nil)
				dev, err := wg.NewUserspace(ft, t.Logf)
				if err != nil {
					t.Fatal(err)
				}
				r = routerEnd{dev, f, name, func() { _ = dev.Close() }}
			}
			closed := false
			closeRouter := func() {
				if !closed {
					closed = true
					r.close()
				}
			}
			t.Cleanup(closeRouter)
			const port = 51903
			cpub := l.clientWG(pub, port)
			ckey, _ := base64.StdEncoding.DecodeString(cpub)
			var ck [32]byte
			copy(ck[:], ckey)
			if err := r.dev.Apply(wg.Config{PrivateKey: priv, ListenPort: port, Peers: []wg.Peer{{
				PublicKey: ck, AllowedIPs: []netip.Prefix{netip.PrefixFrom(clientIP, 32)}, Keepalive: time.Second,
			}}}); err != nil {
				t.Fatal(err)
			}
			l.run("ip", "addr", "add", "100.64.0.2/32", "dev", r.ifname)
			l.run("ip", "link", "set", r.ifname, "mtu", "1280", "up")
			l.run("ip", "route", "add", "100.64.0.1/32", "dev", r.ifname)
			// db (the client) serves 8080 (allowed) and 8081 (not).
			l.serve("client", "0.0.0.0:8081")
			// The LAN routes the mesh through the router; a second address.
			l.ns("lan", "ip", "route", "add", "100.64.0.0/10", "via", "10.20.0.1")
			l.ns("lan", "ip", "addr", "add", "10.20.0.6/24", "dev", "eth0")

			self := []filter.Rule{{Src: clientIP, Ports: []uint16{9}}}
			if err := r.f.Set(selfIP, self); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(30 * time.Second)
			for {
				if _, err := x.Run(ctx, "ip", "netns", "exec", "fwr-client", "ping", "-c1", "-W1", "100.64.0.2"); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("no tunnel client → router after 30 s")
				}
			}
			if err := filter.SetForward(r.f, filter.ForwardConfig{On: true, Exit: true, Routes: privAllRoutes}); err != nil {
				t.Fatal(err)
			}
			dockerForward(t, x)
			fw := fwd.New(x)
			if err := fw.Up(ctx, r.ifname, true); err != nil {
				t.Fatal(err)
			}
			fwdUp := true
			t.Cleanup(func() {
				if fwdUp {
					_ = fw.Down(ctx)
				}
			})
			dialFrom := func(src, addr string) (string, error) {
				out, err := l.helperFrom("lan", src, "dial", addr).Output()
				return string(out), err
			}

			// M5: no LAN ingress, the LAN never opens into the mesh (H7).
			if _, err := dialFrom("10.20.0.5", "100.64.0.1:8080"); err == nil {
				t.Fatal("LAN → mesh without LAN ingress")
			}

			lan, remove, err := filter.NewLANIngress(ctx, x, r.ifname, nil)
			if err != nil {
				t.Fatal(err)
			}
			removed := false
			t.Cleanup(func() {
				if !removed {
					_ = remove()
				}
			})
			if _, err := dialFrom("10.20.0.5", "100.64.0.1:8080"); err == nil {
				t.Fatal("LAN → mesh with an empty LAN ingress")
			}
			rule := filter.Rule{FromLAN: true, SrcPrefix: netip.MustParsePrefix("10.20.0.5/32"), Src: clientIP, Ports: []uint16{8080}}
			if err := lan.Set([]filter.Rule{rule}); err != nil {
				t.Fatal(err)
			}
			if seen, err := dialFrom("10.20.0.5", "100.64.0.1:8080"); err != nil || seen != "100.64.0.2" {
				t.Fatalf("lan → db:8080: saw %q, %v (want the router's mesh IP: SNAT)", seen, err)
			}
			if _, err := dialFrom("10.20.0.5", "100.64.0.1:8081"); err == nil {
				t.Fatal("lan → db:8081 (no rule) reachable")
			}
			if _, err := dialFrom("10.20.0.6", "100.64.0.1:8080"); err == nil {
				t.Fatal("another LAN address reached db:8080")
			}
			// The mesh still cannot open towards the LAN (no Dst rule).
			if l.reach("client", "10.20.0.5:5432") {
				t.Fatal("db opened a connection into the LAN")
			}

			// Revocation cuts an open flow.
			hold := l.helperFrom("lan", "10.20.0.5", "hold", "100.64.0.1:8080", "2s")
			var out strings.Builder
			hold.Stdout = &out
			if err := hold.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(700 * time.Millisecond)
			if err := lan.Set(nil); err != nil {
				t.Fatal(err)
			}
			_ = hold.Wait()
			if got := out.String(); got != "100.64.0.2 ERR" {
				t.Fatalf("open flow after revocation: %q (want it cut)", got)
			}
			if _, err := dialFrom("10.20.0.5", "100.64.0.1:8080"); err == nil {
				t.Fatal("lan → db:8080 after revocation")
			}

			// Expiry closes without the agent.
			rule.Expires = time.Now().Add(3 * time.Second)
			if err := lan.Set([]filter.Rule{rule}); err != nil {
				t.Fatal(err)
			}
			if _, err := dialFrom("10.20.0.5", "100.64.0.1:8080"); err != nil {
				t.Fatalf("lan → db:8080 while the rule lives: %v", err)
			}
			time.Sleep(time.Until(rule.Expires) + time.Second)
			if _, err := dialFrom("10.20.0.5", "100.64.0.1:8080"); err == nil {
				t.Fatal("lan → db:8080 after the rule expired")
			}

			// Down: LAN ingress, forwarding, router mode, table.
			if err := remove(); err != nil {
				t.Fatal(err)
			}
			removed = true
			if err := fw.Down(ctx); err != nil {
				t.Fatal(err)
			}
			fwdUp = false
			if err := filter.SetForward(r.f, filter.ForwardConfig{}); err != nil {
				t.Fatal(err)
			}
			closeRouter()
			if after := routerState(t, x); after != before {
				t.Fatalf("leftovers:\n%s\nwant:\n%s", after, before)
			}
		})
	}
}

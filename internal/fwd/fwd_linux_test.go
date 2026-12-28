package fwd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"relnet/internal/execx/fake"
)

const masq = `nft add table ip relnet_nat_relnet0; delete table ip relnet_nat_relnet0; add table ip relnet_nat_relnet0; ` +
	`add chain ip relnet_nat_relnet0 postrouting { type nat hook postrouting priority srcnat; policy accept; }; ` +
	`add rule ip relnet_nat_relnet0 postrouting iifname "relnet0" oifname != "relnet0" masquerade`

func newRunner(t *testing.T, ipForward string) *fake.Runner {
	t.Helper()
	stateDir = t.TempDir()
	hasTool = func(string) bool { return false } // iptables: firewall_linux_test.go
	return &fake.Runner{Responses: map[string]fake.Response{"sysctl -n net.ipv4.ip_forward": {Out: []byte(ipForward + "\n")}}}
}

func check(t *testing.T, r *fake.Runner, want ...string) {
	t.Helper()
	if got := r.Argvs(); !slices.Equal(got, want) {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	r.Reset()
}

func TestFWForwarderGolden(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		prev     string
		snat     bool
		up, down []string
	}{
		{"off, snat", "0", true,
			[]string{"sysctl -n net.ipv4.ip_forward", masq, "sysctl -w net.ipv4.ip_forward=1"},
			[]string{"sysctl -w net.ipv4.ip_forward=0", "nft delete table ip relnet_nat_relnet0"}},
		// Docker and netns inherit 1: never assume 0, leave it at 1.
		{"already on, snat", "1", true,
			[]string{"sysctl -n net.ipv4.ip_forward", masq},
			[]string{"nft delete table ip relnet_nat_relnet0"}},
		{"off, no snat", "0", false,
			[]string{"sysctl -n net.ipv4.ip_forward", "sysctl -w net.ipv4.ip_forward=1"},
			[]string{"sysctl -w net.ipv4.ip_forward=0"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRunner(t, c.prev)
			f := New(r)
			if err := f.Up(ctx, "relnet0", c.snat); err != nil {
				t.Fatal(err)
			}
			check(t, r, c.up...)
			if b, err := os.ReadFile(filepath.Join(stateDir, "ip_forward.relnet0")); err != nil || string(b) != c.prev+"\n" {
				t.Fatalf("saved value %q %v", b, err)
			}
			if err := f.Down(ctx); err != nil {
				t.Fatal(err)
			}
			check(t, r, c.down...)
			if _, err := os.Stat(filepath.Join(stateDir, "ip_forward.relnet0")); !os.IsNotExist(err) {
				t.Fatalf("saved value left behind: %v", err)
			}
			// Down again (and without Up): nothing.
			if err := f.Down(ctx); err != nil {
				t.Fatal(err)
			}
			check(t, r)
		})
	}
}

// After a crash ip_forward reads 1, but the saved original was 0: Down
// restores 0.
func TestFWForwarderCrashRecovery(t *testing.T) {
	r := newRunner(t, "1")
	if err := os.WriteFile(filepath.Join(stateDir, "ip_forward.relnet0"), []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := New(r)
	ctx := context.Background()
	if err := f.Up(ctx, "relnet0", false); err != nil {
		t.Fatal(err)
	}
	check(t, r, "sysctl -n net.ipv4.ip_forward", "sysctl -w net.ipv4.ip_forward=1")
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r, "sysctl -w net.ipv4.ip_forward=0")
}

func TestFWForwarderUpErrors(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")

	r := newRunner(t, "0")
	r.Responses["sysctl -n net.ipv4.ip_forward"] = fake.Response{Err: boom}
	if New(r).Up(ctx, "relnet0", true) == nil {
		t.Fatal("unreadable sysctl accepted")
	}
	check(t, r, "sysctl -n net.ipv4.ip_forward")

	r = newRunner(t, "2")
	if New(r).Up(ctx, "relnet0", true) == nil {
		t.Fatal("odd sysctl value accepted")
	}

	// nft missing: nothing else happens, forwarding stays off.
	r = newRunner(t, "0")
	r.Responses[masq] = fake.Response{Err: errors.New(`exec: "nft": executable file not found in $PATH`)}
	if err := New(r).Up(ctx, "relnet0", true); err == nil || !strings.Contains(err.Error(), "nftables") {
		t.Fatalf("got %v", err)
	}
	check(t, r, "sysctl -n net.ipv4.ip_forward", masq)

	// The sysctl write fails: the masquerade goes again.
	r = newRunner(t, "0")
	r.Responses["sysctl -w net.ipv4.ip_forward=1"] = fake.Response{Err: boom}
	f := New(r)
	if f.Up(ctx, "relnet0", true) == nil {
		t.Fatal("failed sysctl write accepted")
	}
	check(t, r, "sysctl -n net.ipv4.ip_forward", masq, "sysctl -w net.ipv4.ip_forward=1", "nft delete table ip relnet_nat_relnet0")
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r) // never up

	if New(r).Up(ctx, "bad name", true) == nil || New(r).Up(ctx, "-x", true) == nil {
		t.Fatal("bad ifname accepted")
	}
	check(t, r)

	r = newRunner(t, "0")
	f = New(r)
	if err := f.Up(ctx, "relnet0", false); err != nil {
		t.Fatal(err)
	}
	if f.Up(ctx, "relnet0", false) == nil {
		t.Fatal("second Up accepted")
	}
}

// A failed Down step is retried by the next Down; the done ones are not.
func TestFWForwarderDownRetry(t *testing.T) {
	ctx := context.Background()
	r := newRunner(t, "0")
	f := New(r)
	if err := f.Up(ctx, "relnet0", true); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	r.Responses["nft delete table ip relnet_nat_relnet0"] = fake.Response{Err: errors.New("busy")}
	if f.Down(ctx) == nil {
		t.Fatal("failed Down reported nil")
	}
	check(t, r, "sysctl -w net.ipv4.ip_forward=0", "nft delete table ip relnet_nat_relnet0")
	delete(r.Responses, "nft delete table ip relnet_nat_relnet0")
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r, "nft delete table ip relnet_nat_relnet0")
}

func TestFWNatTableName(t *testing.T) {
	if got := natTable("wg-mesh.1"); got != "relnet_nat_wg_mesh_1" {
		t.Fatal(got)
	}
}

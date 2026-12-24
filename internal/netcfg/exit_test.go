package netcfg

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/execx/fake"
)

// M5 stream C: exit-node routing, golden argv for Linux and macOS (both run
// on any OS).

const svmRead = "sysctl -n net.ipv4.conf.all.src_valid_mark"

var linuxExitOn = []string{
	svmRead,
	"sysctl -qw net.ipv4.conf.all.src_valid_mark=1",
	"nft -f -",
	"cat /proc/net/tcp /proc/net/tcp6",
	"ip -4 route replace 0.0.0.0/0 dev relnet0 table 51820",
	"ip -4 rule add table main suppress_prefixlength 0 pref 5208",
	"ip -4 rule add not fwmark 0xca6c table 51820 pref 5209",
	"ip -6 route replace ::/0 dev relnet0 table 51820",
	"ip -6 rule add table main suppress_prefixlength 0 pref 5208",
	"ip -6 rule add not fwmark 0xca6c table 51820 pref 5209",
}

var linuxExitOff = []string{
	"ip -6 rule del not fwmark 0xca6c table 51820 pref 5209",
	"ip -6 rule del table main suppress_prefixlength 0 pref 5208",
	"ip -6 route del ::/0 dev relnet0 table 51820",
	"ip -4 rule del not fwmark 0xca6c table 51820 pref 5209",
	"ip -4 rule del table main suppress_prefixlength 0 pref 5208",
	"ip -4 route del 0.0.0.0/0 dev relnet0 table 51820",
	"nft delete table inet relnet_exit_relnet0",
	"sysctl -qw net.ipv4.conf.all.src_valid_mark=0",
}

func svm(v string) map[string]fake.Response {
	return map[string]fake.Response{svmRead: {Out: []byte(v + "\n")}}
}

func golden(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestCL_SetExitLinuxGolden(t *testing.T) {
	r := &fake.Runner{Responses: svm("0")}
	c := newFor("linux", r)
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark)) // already on: nothing
	golden(t, r.Argvs(), linuxExitOn)
	r.Reset()
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark)) // already off: nothing
	golden(t, r.Argvs(), linuxExitOff)
}

// src_valid_mark already 1 (or wg-quick's): left alone both ways.
func TestCL_SetExitLinuxKeepsSysctl(t *testing.T) {
	r := &fake.Runner{Responses: svm("1")}
	c := newFor("linux", r)
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	for _, a := range r.Argvs() {
		if strings.HasPrefix(a, "sysctl -qw") {
			t.Fatalf("wrote the sysctl: %q", r.Argvs())
		}
	}
	// A previous value of 2 is restored as 2.
	r = &fake.Runner{Responses: svm("2")}
	c = newFor("linux", r)
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	if got := r.Argvs(); got[len(got)-1] != "sysctl -qw net.ipv4.conf.all.src_valid_mark=2" {
		t.Fatalf("got %q", got)
	}
}

// Down with the exit node on removes it first, then routes and address:
// nothing of relnet stays.
func TestCL_DownUndoesExitLinux(t *testing.T) {
	r := &fake.Runner{Responses: svm("0")}
	c := newFor("linux", r)
	must(t, c.Up(ctx, "relnet0", netip.MustParsePrefix("100.64.0.1/32"), 1280))
	must(t, c.SetRoutes(ctx, "relnet0", routes("10.20.0.0/24", "100.64.0.2/32")))
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	r.Reset()
	must(t, c.Down(ctx, "relnet0"))
	want := append(slices.Clone(linuxExitOff),
		"ip route del 10.20.0.0/24 dev relnet0",
		"ip route del 100.64.0.2/32 dev relnet0",
		"ip address del 100.64.0.1/32 dev relnet0",
		"ip link set dev relnet0 down",
	)
	golden(t, r.Argvs(), want)
	// After Down, off has nothing left to do.
	r.Reset()
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	if len(r.Calls()) != 0 {
		t.Fatalf("ran %q", r.Argvs())
	}
}

// A failure half way undoes what was done, in reverse: the tables end as
// they were and the error is returned.
func TestCL_SetExitLinuxFailureUndoes(t *testing.T) {
	resp := svm("0")
	resp["ip -4 rule add not fwmark 0xca6c table 51820 pref 5209"] = fake.Response{Out: []byte("RTNETLINK answers: boom"), Err: errors.New("exit 2")}
	r := &fake.Runner{Responses: resp}
	c := newFor("linux", r)
	if err := c.SetExit(ctx, "relnet0", true, ExitMark); err == nil {
		t.Fatal("expected error")
	}
	golden(t, r.Argvs(), append(slices.Clone(linuxExitOn[:7]),
		"ip -4 rule del table main suppress_prefixlength 0 pref 5208",
		"ip -4 route del 0.0.0.0/0 dev relnet0 table 51820",
		"nft delete table inet relnet_exit_relnet0",
		"sysctl -qw net.ipv4.conf.all.src_valid_mark=0",
	))
	r.Reset()
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	if len(r.Calls()) != 0 {
		t.Fatalf("off after a failed on ran %q", r.Argvs())
	}
}

// Leftovers of a crashed agent ("File exists") count as ours; what is
// already gone on the way down is not an error. A kernel without IPv6 skips
// the IPv6 half (nothing can leak).
func TestCL_SetExitLinuxTolerates(t *testing.T) {
	resp := svm("0")
	resp["ip -4 rule add table main suppress_prefixlength 0 pref 5208"] = fake.Response{Out: []byte("RTNETLINK answers: File exists"), Err: errors.New("exit 2")}
	resp["ip -6 route replace ::/0 dev relnet0 table 51820"] = fake.Response{Out: []byte("RTNETLINK answers: Address family not supported by protocol"), Err: errors.New("exit 2")}
	r := &fake.Runner{Responses: resp}
	c := newFor("linux", r)
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	r.Reset()
	r.Responses = map[string]fake.Response{
		"ip -4 route del 0.0.0.0/0 dev relnet0 table 51820":           {Out: []byte("RTNETLINK answers: No such process"), Err: errors.New("exit 2")},
		"ip -4 rule del table main suppress_prefixlength 0 pref 5208": {Out: []byte("RTNETLINK answers: No such file or directory"), Err: errors.New("exit 2")},
	}
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	golden(t, r.Argvs(), linuxExitOff[3:])
}

// An undo that fails for real is reported and retried by the next off.
func TestCL_SetExitLinuxOffRetries(t *testing.T) {
	r := &fake.Runner{Responses: svm("1")}
	c := newFor("linux", r)
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	r.Responses = map[string]fake.Response{"ip -4 rule del not fwmark 0xca6c table 51820 pref 5209": {Out: []byte("boom"), Err: errors.New("exit 2")}}
	if err := c.SetExit(ctx, "relnet0", false, ExitMark); err == nil {
		t.Fatal("expected error")
	}
	r.Reset()
	r.Responses = nil
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	if len(r.Calls()) == 0 {
		t.Fatal("second off did nothing")
	}
}

func TestCL_SetExitRejects(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		r := &fake.Runner{}
		c := newFor(goos, r)
		for _, ifn := range []string{"", "-x", "a b", "a;b", "aaaaaaaaaaaaaaaa"} {
			if c.SetExit(ctx, ifn, true, ExitMark) == nil || c.SetExit(ctx, ifn, false, ExitMark) == nil {
				t.Errorf("%s: accepted ifname %q", goos, ifn)
			}
		}
		if c.SetExit(ctx, "relnet0", true, 0) == nil {
			t.Errorf("%s: accepted mark 0", goos)
		}
		if len(r.Calls()) != 0 {
			t.Errorf("%s: ran %q", goos, r.Argvs())
		}
	}
}

// Kernel WireGuard: its fwmark goes on before the policy routing and off
// after it (and back off if the routing fails).
func TestCL_KernelWireGuardMark(t *testing.T) {
	r := &fake.Runner{Responses: svm("1")}
	c := KernelWireGuard(newFor("linux", r), r)
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	got := r.Argvs()
	if got[0] != "wg set relnet0 fwmark 0xca6c" || got[1] != svmRead {
		t.Fatalf("on: %q", got)
	}
	r.Reset()
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	got = r.Argvs()
	if got[len(got)-1] != "wg set relnet0 fwmark 0" || !strings.HasPrefix(got[0], "ip -6 rule del") {
		t.Fatalf("off: %q", got)
	}

	r = &fake.Runner{Responses: map[string]fake.Response{svmRead: {Err: errors.New("no sysctl")}}}
	c = KernelWireGuard(newFor("linux", r), r)
	if c.SetExit(ctx, "relnet0", true, ExitMark) == nil {
		t.Fatal("expected error")
	}
	golden(t, r.Argvs(), []string{"wg set relnet0 fwmark 0xca6c", svmRead, "wg set relnet0 fwmark 0"})
	r = &fake.Runner{Responses: map[string]fake.Response{"wg set relnet0 fwmark 0xca6c": {Err: errors.New("no wg")}}}
	c = KernelWireGuard(newFor("linux", r), r)
	if c.SetExit(ctx, "relnet0", true, ExitMark) == nil || len(r.Calls()) != 1 {
		t.Fatalf("routing went on without the fwmark: %q", r.Argvs())
	}
}

func TestCL_WithoutExit(t *testing.T) {
	r := &fake.Runner{}
	why := errors.New("needs a relay")
	c := WithoutExit(newFor("linux", r), why)
	if err := c.SetExit(ctx, "relnet0", true, ExitMark); !errors.Is(err, why) {
		t.Fatalf("got %v", err)
	}
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	if len(r.Calls()) != 0 {
		t.Fatalf("ran %q", r.Argvs())
	}
}

// wg setconf (key rotation) clears the fwmark: Reapply sets it again
// while the exit node is on, and does nothing otherwise.
func TestCL_KernelWireGuardReapply(t *testing.T) {
	r := &fake.Runner{Responses: svm("1")}
	c := KernelWireGuard(newFor("linux", r), r)
	must(t, c.Reapply(ctx, "relnet0"))
	if len(r.Calls()) != 0 {
		t.Fatalf("ran %q", r.Argvs())
	}
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	r.Reset()
	must(t, c.Reapply(ctx, "relnet0"))
	golden(t, r.Argvs(), []string{"wg set relnet0 fwmark 0xca6c"})
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	r.Reset()
	must(t, c.Reapply(ctx, "relnet0"))
	if len(r.Calls()) != 0 {
		t.Fatalf("ran %q", r.Argvs())
	}
}

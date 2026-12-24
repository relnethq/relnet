package netcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/execx/fake"
)

// procHex writes an address as /proc/net/tcp does on this machine.
func procHex(ap string) string {
	a := netip.MustParseAddrPort(ap)
	var s string
	b := a.Addr().AsSlice()
	for i := 0; i < len(b); i += 4 {
		s += fmt.Sprintf("%08X", binary.NativeEndian.Uint32(b[i:]))
	}
	return fmt.Sprintf("%s:%04X", s, a.Port())
}

func procLine(local, remote, state string) string {
	return "   0: " + procHex(local) + " " + procHex(remote) + " " + state + " 00000000:00000000 00:00000000 00000000 0 0 1\n"
}

func TestInboundAcceptedTCP(t *testing.T) {
	proc := "  sl  local_address rem_address   st tx_queue\n" +
		procLine("0.0.0.0:22", "0.0.0.0:0", "0A") +
		procLine("203.0.113.10:22", "198.51.100.7:50000", "01") + // SSH
		procLine("203.0.113.10:22", "198.51.100.8:50001", "06") + // TIME_WAIT
		procLine("203.0.113.10:41000", "198.51.100.9:443", "01") + // opened here
		procLine("127.0.0.1:22", "127.0.0.1:50002", "01") +
		procLine("[::]:443", "[::]:0", "0A") +
		procLine("[::ffff:203.0.113.10]:443", "[::ffff:198.51.100.7]:50003", "01") + // IPv4 on an IPv6 socket
		procLine("[2001:db8::1]:443", "[2001:db8::9]:50004", "08") +
		"garbage\n 1: zz:1 00000000:0000 01\n"
	var got []string
	for _, c := range acceptedTCP(proc) {
		got = append(got, c[0].String()+" "+c[1].String())
	}
	golden(t, got, []string{
		"203.0.113.10:22 198.51.100.7:50000",
		"203.0.113.10:443 198.51.100.7:50003",
		"[2001:db8::1]:443 [2001:db8::9]:50004",
	})

	r := &fake.Runner{Responses: svm("1")}
	r.Responses["cat /proc/net/tcp /proc/net/tcp6"] = fake.Response{Out: []byte(proc), Err: errors.New("no tcp6")}
	must(t, newFor("linux", r).SetExit(ctx, "wg-a.b", true, ExitMark))
	var in []string
	for _, c := range r.Calls() {
		if c.Name == "nft" {
			in = append(in, string(c.Stdin))
		}
	}
	if len(in) != 2 || !strings.Contains(in[0], `iifname "wg-a.b" return`) || !strings.Contains(in[0], "ct direction reply meta mark set 0xca6c") {
		t.Fatalf("nft: %q", in)
	}
	if want := "add element inet relnet_exit_wg_a_b open4 { 203.0.113.10 . 22 . 198.51.100.7 . 50000, 203.0.113.10 . 443 . 198.51.100.7 . 50003 }\n" +
		"add element inet relnet_exit_wg_a_b open6 { 2001:db8::1 . 443 . 2001:db8::9 . 50004 }\n"; in[1] != want {
		t.Fatalf("elements:\n%s\nwant:\n%s", in[1], want)
	}
}

// Without nftables the exit node works as before, and the warning says
// what does not.
func TestInboundWithoutNFT(t *testing.T) {
	r := &fake.Runner{Responses: svm("0")}
	r.Responses["nft -f -"] = fake.Response{Err: errors.New("nft: not found")}
	c := KernelWireGuard(newFor("linux", r), r)
	if w := InboundWarning(c, "relnet0"); w != "" {
		t.Fatalf("before: %q", w)
	}
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	if w := InboundWarning(c, "relnet0"); !strings.Contains(w, "SSH") || !strings.Contains(w, "not found") {
		t.Fatalf("warning %q", w)
	}
	r.Reset()
	must(t, c.SetExit(ctx, "relnet0", false, ExitMark))
	if slices.ContainsFunc(r.Argvs(), func(a string) bool { return strings.HasPrefix(a, "nft") }) || InboundWarning(c, "relnet0") != "" {
		t.Fatalf("off: %q", r.Argvs())
	}
}

// Leftovers go, unless another agent is using the (shared) rules.
func TestInboundRemoveLeftovers(t *testing.T) {
	r := &fake.Runner{Responses: map[string]fake.Response{"ip -6 route show table 51820": {Out: []byte("default dev relnet9 metric 1024 pref medium\n")},
		"nft list table inet relnet_exit_relnet0": {Out: []byte("table inet relnet_exit_relnet0 {\n\tchain src_valid_mark_was_0 {\n\t}\n}\n")}}}
	RemoveExitLeftovers(ctx, r, "relnet0")
	golden(t, r.Argvs(), []string{
		"nft list table inet relnet_exit_relnet0",
		"sysctl -qw net.ipv4.conf.all.src_valid_mark=0",
		"nft delete table inet relnet_exit_relnet0",
		"ip -4 route show table 51820",
		"ip -4 rule del table main suppress_prefixlength 0 pref 5208",
		"ip -4 rule del not fwmark 0xca6c table 51820 pref 5209",
		"ip -6 route show table 51820",
	})
}

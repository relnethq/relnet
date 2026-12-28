package fwd

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"relnet/internal/execx/fake"
)

// withIptables makes iptables look installed and the jump and the chain
// missing, as on a clean host.
func withIptables(r *fake.Runner) {
	hasTool = func(string) bool { return true }
	for _, tool := range []string{"iptables", "ip6tables"} {
		r.Responses[tool+" -w 5 -C FORWARD -j relnet-relnet0"] = fake.Response{Err: errors.New("no rule")}
		r.Responses[tool+" -w 5 -S relnet-relnet0"] = fake.Response{Err: errors.New("no chain")}
	}
}

func fwCalls(r *fake.Runner) (out []string) {
	for _, c := range r.Calls() {
		if strings.Contains(c.Name, "tables") {
			out = append(out, c.Argv()+string(c.Stdin))
		}
	}
	r.Reset()
	return out
}

func fwOn(tool string, ifs ...string) []string {
	s := tool + "-restore -w 5 --noflush*filter\n:relnet-relnet0 - [0:0]\n"
	for _, i := range ifs {
		s += "-A relnet-relnet0 -i " + i + " -j ACCEPT\n-A relnet-relnet0 -o " + i + " -j ACCEPT\n"
	}
	return []string{s + "COMMIT\n", tool + " -w 5 -C FORWARD -j relnet-relnet0", tool + " -w 5 -I FORWARD 1 -j relnet-relnet0"}
}

func fwOff(tool string) []string {
	p := tool + " -w 5 "
	return []string{p + "-D FORWARD -j relnet-relnet0", p + "-F relnet-relnet0", p + "-X relnet-relnet0", p + "-S relnet-relnet0"}
}

func wantCalls(t *testing.T, got []string, want ...[]string) {
	t.Helper()
	if w := slices.Concat(want...); !slices.Equal(got, w) {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(w, "\n"))
	}
}

func TestFirewallGolden(t *testing.T) {
	ctx := context.Background()
	r := newRunner6(t, "0", "0", "1")
	withIptables(r)
	f := New(r).(ForwarderV4)
	if err := f.UpWith(ctx, Config{Ifname: "relnet0", SNAT: true}); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, fwCalls(r), fwOn("iptables", "relnet0"))
	// The translator turns IPv6 forwarding on: both families, both interfaces.
	if err := f.SetVia(ctx, "relnet0v"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, fwCalls(r), fwOn("iptables", "relnet0", "relnet0v"), fwOn("ip6tables", "relnet0", "relnet0v"))
	if err := f.SetVia(ctx, ""); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, fwCalls(r), fwOn("iptables", "relnet0"), fwOff("ip6tables"))
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, fwCalls(r), fwOff("iptables"))
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, fwCalls(r))
}

// iptables failing leaves a router that works on most hosts, and says so.
func TestFirewallFailureWarns(t *testing.T) {
	ctx := context.Background()
	r := newRunner(t, "0")
	withIptables(r)
	r.Responses["iptables -w 5 -I FORWARD 1 -j relnet-relnet0"] = fake.Response{Err: errors.New("boom")}
	f := New(r).(*forwarder)
	if err := f.Up(ctx, "relnet0", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.Warning(), "boom") {
		t.Fatalf("warning %q", f.Warning())
	}
	got := fwCalls(r)
	if n := len(got); n < 2 || got[n-1] != "iptables -w 5 -X relnet-relnet0" {
		t.Fatalf("the chain stays: %q", got)
	}
}

// A chain that cannot be removed is an error, and the next Down retries it.
func TestFirewallDownRetry(t *testing.T) {
	ctx := context.Background()
	r := newRunner(t, "1")
	withIptables(r)
	f := New(r)
	if err := f.Up(ctx, "relnet0", false); err != nil {
		t.Fatal(err)
	}
	fwCalls(r)
	gone := r.Responses["iptables -w 5 -S relnet-relnet0"]
	delete(r.Responses, "iptables -w 5 -S relnet-relnet0") // it answers: still there
	if f.Down(ctx) == nil {
		t.Fatal("a chain left behind reported nil")
	}
	fwCalls(r)
	r.Responses["iptables -w 5 -S relnet-relnet0"] = gone
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, fwCalls(r), fwOff("iptables"))
}

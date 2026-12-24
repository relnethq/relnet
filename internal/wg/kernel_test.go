package wg

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

var errExit = errors.New("exit status 1")

func TestKernelAvailable(t *testing.T) {
	r := &fake.Runner{}
	ok, err := kernelAvailable(context.Background(), r)
	if !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	want := []string{
		"ip -V", "wg --version", "nft --version",
		"ip link del dev relnet-probe",
		"ip link add dev relnet-probe type wireguard",
		"ip link del dev relnet-probe",
	}
	if got := r.Argvs(); !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}

	r = &fake.Runner{Responses: map[string]fake.Response{"nft --version": {Err: errExit}}}
	if ok, err := kernelAvailable(context.Background(), r); ok || err == nil || !strings.Contains(err.Error(), "nft") {
		t.Fatalf("missing nft: ok=%v err=%v", ok, err)
	}
	r = &fake.Runner{Responses: map[string]fake.Response{
		"ip link add dev relnet-probe type wireguard": {Out: []byte("Error: Unknown device type."), Err: errExit},
	}}
	if ok, err := kernelAvailable(context.Background(), r); ok || err == nil {
		t.Fatalf("no module: ok=%v err=%v", ok, err)
	}
}

func TestNewKernelReplacesStaleIface(t *testing.T) {
	r := &fake.Runner{}
	var logs []string
	_, name, err := newKernel(context.Background(), r, "", func(f string, a ...any) { logs = append(logs, f) })
	if err != nil || name != "relnet0" {
		t.Fatal(name, err)
	}
	want := []string{"ip link show dev relnet0", "ip link del dev relnet0", "ip link add dev relnet0 type wireguard"}
	if got := r.Argvs(); !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	if len(logs) != 1 {
		t.Fatalf("logs %q", logs)
	}

	r = &fake.Runner{Responses: map[string]fake.Response{"ip link show dev wg7": {Err: errExit}}}
	if _, _, err := newKernel(context.Background(), r, "wg7", nil); err != nil {
		t.Fatal(err)
	}
	if got := r.Argvs(); !slices.Equal(got, []string{"ip link show dev wg7", "ip link add dev wg7 type wireguard"}) {
		t.Fatalf("got %q", got)
	}
	if _, _, err := newKernel(context.Background(), r, "-x", nil); err == nil {
		t.Fatal("bad ifname accepted")
	}
}

func TestKernelApplyGolden(t *testing.T) {
	r := &fake.Runner{Responses: map[string]fake.Response{"ip link show dev relnet0": {Err: errExit}}}
	dev, _, err := newKernel(context.Background(), r, "relnet0", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Reset()
	c := baseConfig()
	if err := dev.Apply(c); err != nil {
		t.Fatal(err)
	}
	calls := r.Calls()
	if len(calls) != 1 || calls[0].Argv() != "wg setconf relnet0 /dev/stdin" {
		t.Fatalf("calls %q", r.Argvs())
	}
	wantConf := "[Interface]\nPrivateKey = " + b64(key(0xaa)) + "\nListenPort = 51820\n" +
		"\n[Peer]\nPublicKey = " + b64(key(1)) + "\nEndpoint = 192.0.2.1:51820\nPersistentKeepalive = 25\nAllowedIPs = 100.64.0.1/32\n" +
		"\n[Peer]\nPublicKey = " + b64(key(2)) + "\nEndpoint = 192.0.2.2:51820\nPersistentKeepalive = 25\nAllowedIPs = 100.64.0.2/32\n"
	if string(calls[0].Stdin) != wantConf {
		t.Fatalf("setconf stdin:\n%s\nwant:\n%s", calls[0].Stdin, wantConf)
	}

	// Same config: nothing runs (a roamed endpoint is left alone).
	r.Reset()
	if err := dev.Apply(baseConfig()); err != nil {
		t.Fatal(err)
	}
	if n := len(r.Calls()); n != 0 {
		t.Fatalf("no-op apply ran %q", r.Argvs())
	}

	// Delta: remove 1, change 2's allowed IPs and keepalive, add 3.
	next := baseConfig()
	next.Peers = []Peer{
		{PublicKey: key(2), Endpoint: ep2, AllowedIPs: pfx("100.64.0.2/32", "100.64.0.9/32")},
		{PublicKey: key(3), Endpoint: ep3, AllowedIPs: pfx("100.64.0.3/32"), Keepalive: 25 * time.Second},
	}
	r.Reset()
	if err := dev.Apply(next); err != nil {
		t.Fatal(err)
	}
	// 3 is new and our public key sorts above it: its keepalive is
	// deferred (deferKeepalives) and enabled by a later `wg set`.
	want := "wg set relnet0 peer " + b64(key(1)) + " remove" +
		" peer " + b64(key(2)) + " persistent-keepalive off allowed-ips 100.64.0.2/32,100.64.0.9/32" +
		" peer " + b64(key(3)) + " endpoint 198.51.100.7:4000 allowed-ips 100.64.0.3/32"
	if got := r.Argvs(); len(got) != 1 || got[0] != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for _, c := range r.Calls() {
		if strings.Contains(c.Argv(), b64(key(0xaa))) {
			t.Fatal("private key in argv")
		}
	}

	// A failed apply forces a full setconf next time.
	r.Reset()
	r.Responses = map[string]fake.Response{}
	r.Func = func(fake.Call) ([]byte, error) { return nil, errExit }
	bad := baseConfig()
	if err := dev.Apply(bad); err == nil {
		t.Fatal("expected error")
	}
	r.Func = nil
	r.Reset()
	if err := dev.Apply(bad); err != nil {
		t.Fatal(err)
	}
	if got := r.Argvs(); len(got) != 1 || got[0] != "wg setconf relnet0 /dev/stdin" {
		t.Fatalf("after error: %q", got)
	}

	r.Reset()
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if got := r.Argvs(); !slices.Equal(got, []string{"ip link del dev relnet0"}) {
		t.Fatalf("close: %q", got)
	}
	if dev.Apply(bad) == nil {
		t.Fatal("apply after close")
	}
}

func TestKernelStatusParsesDump(t *testing.T) {
	dump := b64(key(0xaa)) + "\t" + b64(key(0xbb)) + "\t51820\toff\n" +
		b64(key(1)) + "\t(none)\t192.0.2.1:51820\t100.64.0.1/32\t1700000000\t20\t10\t25\n" +
		b64(key(2)) + "\t(none)\t(none)\t100.64.0.2/32\t0\t0\t0\toff\n"
	r := &fake.Runner{Responses: map[string]fake.Response{"wg show relnet0 dump": {Out: []byte(dump)}}}
	k := &kernel{x: r, ifname: "relnet0"}
	st, err := k.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != 2 {
		t.Fatalf("%d peers", len(st))
	}
	if st[0].PublicKey != key(1) || st[0].Endpoint != ep1 || st[0].LastHandshake != time.Unix(1700000000, 0) ||
		st[0].RxBytes != 20 || st[0].TxBytes != 10 {
		t.Fatalf("peer 1: %+v", st[0])
	}
	if st[1].Endpoint.IsValid() || !st[1].LastHandshake.IsZero() {
		t.Fatalf("peer 2: %+v", st[1])
	}
}

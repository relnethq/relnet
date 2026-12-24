package fwd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"relnet/internal/execx/fake"
)

// M6 stream X (X1): the macOS forwarder, golden argv against a fake
// runner. Nothing here touches the real pf or sysctl.

const applePFConf = "scrub-anchor \"com.apple/*\"\nnat-anchor \"com.apple/*\"\nrdr-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"

const (
	argvSharing   = "pgrep -x InternetSharing"
	argvSharingPF = "pfctl -a com.apple/internet-sharing -sn"
	argvRead      = "sysctl -n net.inet.ip.forwarding"
	argvOn        = "sysctl -w net.inet.ip.forwarding=1"
	argvOff       = "sysctl -w net.inet.ip.forwarding=0"
	argvEnable    = "pfctl -E"
	argvLoad      = "pfctl -a com.apple/relnet -f -"
	argvFlush     = "pfctl -a com.apple/relnet -F all"
)

// macEnv points the package at a temp state dir and pf.conf, an uplink
// and a runner with forwarding = fwdVal and pfctl -E → token 4242.
func macEnv(t *testing.T, fwdVal string) *fake.Runner {
	t.Helper()
	dir := t.TempDir()
	oldDir, oldConf, oldUp, oldAlive, oldEUID := darwinStateDir, pfConfPath, defaultUplink, pidAlive, euid
	darwinStateDir = filepath.Join(dir, "state")
	pfConfPath = filepath.Join(dir, "pf.conf")
	defaultUplink = func() (string, error) { return "en0", nil }
	pidAlive = func(int) bool { return false }
	euid = func() int { return 0 }
	t.Cleanup(func() {
		darwinStateDir, pfConfPath, defaultUplink, pidAlive, euid = oldDir, oldConf, oldUp, oldAlive, oldEUID
	})
	if err := os.WriteFile(pfConfPath, []byte(applePFConf), 0o644); err != nil {
		t.Fatal(err)
	}
	return &fake.Runner{Responses: map[string]fake.Response{
		argvRead:   {Out: []byte(fwdVal + "\n")},
		argvEnable: {Out: []byte("No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 4242\n")},
	}}
}

func checkMac(t *testing.T, r *fake.Runner, want ...string) {
	t.Helper()
	if got := r.Argvs(); !slices.Equal(got, want) {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	r.Reset()
}

func readMacState(t *testing.T) (darwinState, bool) {
	t.Helper()
	b, err := os.ReadFile(darwinStatePath())
	if errors.Is(err, os.ErrNotExist) {
		return darwinState{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var st darwinState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st, true
}

// Up: checks, NAT in the anchor, forwarding last. Down: forwarding first,
// then the anchor and the pf reference. Nothing left in fwd.json.
func TestMAC_ForwarderGolden(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		prev     string
		snat     bool
		up, down []string
	}{
		{"off, snat", "0", true,
			[]string{argvSharing, argvSharingPF, argvRead, argvEnable, argvLoad, argvOn},
			[]string{argvOff, argvFlush, "pfctl -X 4242"}},
		{"already on, snat", "1", true,
			[]string{argvSharing, argvSharingPF, argvRead, argvEnable, argvLoad},
			[]string{argvFlush, "pfctl -X 4242"}},
		{"off, no snat: pf untouched", "0", false,
			[]string{argvSharing, argvSharingPF, argvRead, argvOn},
			[]string{argvOff}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := macEnv(t, c.prev)
			f := New(r).(ForwarderV2)
			if err := f.Up(ctx, "utun7", c.snat); err != nil {
				t.Fatal(err)
			}
			if c.snat {
				calls := r.Calls()
				load := calls[len(calls)-1]
				if c.prev == "0" {
					load = calls[len(calls)-2]
				}
				if want := "nat on en0 inet from 100.64.0.0/10 to any -> (en0)\n"; string(load.Stdin) != want {
					t.Fatalf("anchor rules %q, want %q", load.Stdin, want)
				}
			}
			checkMac(t, r, c.up...)
			st, ok := readMacState(t)
			if !ok || st.Prev != c.prev || st.Ifname != "utun7" || st.SNAT != c.snat || st.PID != os.Getpid() {
				t.Fatalf("state %+v %v", st, ok)
			}
			if c.snat && (st.Token != "4242" || st.Uplink != "en0") {
				t.Fatalf("state %+v", st)
			}
			if err := f.Down(ctx); err != nil {
				t.Fatal(err)
			}
			checkMac(t, r, c.down...)
			if _, ok := readMacState(t); ok {
				t.Fatal("fwd.json left behind")
			}
			if err := f.Down(ctx); err != nil {
				t.Fatal(err)
			}
			checkMac(t, r)
		})
	}
}

// Q18: never edit pf.conf; a ruleset without the com.apple NAT anchor or
// Internet Sharing on → refuse before changing anything.
func TestMAC_RefusesManagedPFAndSharing(t *testing.T) {
	ctx := context.Background()
	// Every subtest has its own state directory (macEnv): a refused Up
	// writes no state there. Never the real /Library/Application
	// Support/relnet, which may be root's.
	noState := func(t *testing.T) {
		t.Helper()
		if _, ok := readMacState(t); ok {
			t.Fatal("state written by a refused Up")
		}
	}
	t.Run("no anchor", func(t *testing.T) {
		r := macEnv(t, "0")
		if err := os.WriteFile(pfConfPath, []byte("# managed\nanchor \"corp/*\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(pfConfPath)
		if err := New(r).Up(ctx, "utun7", true); !errors.Is(err, ErrPFNotAnchored) {
			t.Fatalf("got %v", err)
		}
		checkMac(t, r, argvSharing, argvSharingPF)
		if after, _ := os.ReadFile(pfConfPath); string(after) != string(before) {
			t.Fatal("pf.conf changed")
		}
		noState(t)
		// Without SNAT pf is not used: the anchor does not matter.
		if err := New(r).Up(ctx, "utun7", false); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("sharing process", func(t *testing.T) {
		r := macEnv(t, "0")
		r.Responses[argvSharing] = fake.Response{Out: []byte("812\n")}
		if err := New(r).Up(ctx, "utun7", true); !errors.Is(err, ErrInternetSharing) {
			t.Fatalf("got %v", err)
		}
		checkMac(t, r, argvSharing)
		noState(t)
	})
	t.Run("sharing nat left", func(t *testing.T) {
		r := macEnv(t, "0")
		r.Responses[argvSharingPF] = fake.Response{Out: []byte("No ALTQ support in kernel\nnat on en0 inet from 192.168.2.0/24 to any -> (en0) round-robin\n")}
		if err := New(r).Up(ctx, "utun7", false); !errors.Is(err, ErrInternetSharing) {
			t.Fatalf("got %v", err)
		}
		checkMac(t, r, argvSharing, argvSharingPF)
		noState(t)
	})
	t.Run("ipv6", func(t *testing.T) {
		r := macEnv(t, "0")
		if err := New(r).(ForwarderV2).UpWith(ctx, Config{Ifname: "utun7", SNAT: true, IPv6: true}); err == nil {
			t.Fatal("IPv6 accepted")
		}
		checkMac(t, r)
		noState(t)
	})
}

// A crash leaves forwarding on, the anchor loaded and a pf reference: the
// next Up flushes and releases them and keeps the real original value, so
// its Down restores 0.
func TestMAC_CrashRecovery(t *testing.T) {
	ctx := context.Background()
	r := macEnv(t, "0")
	if err := New(r).Up(ctx, "utun7", true); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	// The process "dies" here. Next run: forwarding reads 1 and utun moved.
	r.Responses[argvRead] = fake.Response{Out: []byte("1\n")}
	r.Responses[argvEnable] = fake.Response{Out: []byte("pf enabled\nToken : 5555\n")}
	f := New(r)
	if err := f.Up(ctx, "utun3", true); err != nil {
		t.Fatal(err)
	}
	checkMac(t, r, argvSharing, argvSharingPF, argvFlush, "pfctl -X 4242", argvRead, argvEnable, argvLoad, argvOn)
	if st, _ := readMacState(t); st.Prev != "0" || st.Token != "5555" || st.Ifname != "utun3" {
		t.Fatalf("state %+v", st)
	}
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	checkMac(t, r, argvOff, argvFlush, "pfctl -X 5555")
}

// A live owner of fwd.json (another relnet router) is never touched.
func TestMAC_LiveOwnerRefused(t *testing.T) {
	ctx := context.Background()
	r := macEnv(t, "0")
	if err := os.MkdirAll(darwinStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(darwinState{PID: 1, Ifname: "utun1", Prev: "0", SNAT: true, Token: "9"})
	if err := os.WriteFile(darwinStatePath(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	pidAlive = func(pid int) bool { return pid == 1 }
	if err := New(r).Up(ctx, "utun7", true); err == nil || !strings.Contains(err.Error(), "pid 1") {
		t.Fatalf("got %v", err)
	}
	checkMac(t, r, argvSharing, argvSharingPF)
}

// A failure halfway rolls back what was done (no forwarding without NAT,
// no pf reference left) and removes fwd.json.
func TestMAC_UpRollback(t *testing.T) {
	ctx := context.Background()
	r := macEnv(t, "0")
	r.Responses[argvOn] = fake.Response{Err: errors.New("denied")}
	if err := New(r).Up(ctx, "utun7", true); err == nil {
		t.Fatal("Up succeeded")
	}
	checkMac(t, r, argvSharing, argvSharingPF, argvRead, argvEnable, argvLoad, argvOn, argvFlush, "pfctl -X 4242")
	if _, ok := readMacState(t); ok {
		t.Fatal("fwd.json left behind")
	}
	r2 := macEnv(t, "0")
	r2.Responses[argvEnable] = fake.Response{Out: []byte("pf enabled\n")}
	if err := New(r2).Up(ctx, "utun7", true); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("got %v", err)
	}
	checkMac(t, r2, argvSharing, argvSharingPF, argvRead, argvEnable, argvFlush)
}

// A failed Down step is retried alone.
func TestMAC_DownRetry(t *testing.T) {
	ctx := context.Background()
	r := macEnv(t, "0")
	f := New(r)
	if err := f.Up(ctx, "utun7", true); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	r.Responses[argvFlush] = fake.Response{Err: errors.New("busy")}
	if err := f.Down(ctx); err == nil {
		t.Fatal("Down succeeded")
	}
	checkMac(t, r, argvOff, argvFlush)
	if _, ok := readMacState(t); !ok {
		t.Fatal("state dropped before the anchor was flushed")
	}
	delete(r.Responses, argvFlush)
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	checkMac(t, r, argvFlush, "pfctl -X 4242")
}

// The uplink follows the default route: a new Wi-Fi/Ethernet reloads the
// anchor once; same interface or offline: nothing.
func TestMAC_RefreshUplink(t *testing.T) {
	ctx := context.Background()
	r := macEnv(t, "0")
	f := New(r).(*darwinForwarder)
	if u, err := f.RefreshUplink(ctx); u != "" || err != nil {
		t.Fatalf("before Up: %q %v", u, err)
	}
	if err := f.Up(ctx, "utun7", true); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if u, err := f.RefreshUplink(ctx); u != "" || err != nil {
		t.Fatalf("same uplink: %q %v", u, err)
	}
	defaultUplink = func() (string, error) { return "", nil }
	if u, err := f.RefreshUplink(ctx); u != "" || err != nil {
		t.Fatalf("offline: %q %v", u, err)
	}
	checkMac(t, r)
	defaultUplink = func() (string, error) { return "en7", nil }
	if u, err := f.RefreshUplink(ctx); u != "en7" || err != nil {
		t.Fatalf("new uplink: %q %v", u, err)
	}
	if c := r.Calls(); len(c) != 1 || string(c[0].Stdin) != "nat on en7 inet from 100.64.0.0/10 to any -> (en7)\n" {
		t.Fatalf("calls %+v", c)
	}
	checkMac(t, r, argvLoad)
	if st, _ := readMacState(t); st.Uplink != "en7" {
		t.Fatalf("state %+v", st)
	}
	defaultUplink = func() (string, error) { return "en0;x", nil }
	if _, err := f.RefreshUplink(ctx); err == nil {
		t.Fatal("bad interface name accepted")
	}
	checkMac(t, r)
	// A fixed uplink (Config.Uplink) never moves.
	r2 := macEnv(t, "0")
	g := New(r2).(*darwinForwarder)
	if err := g.UpWith(ctx, Config{Ifname: "utun7", SNAT: true, Uplink: "en1"}); err != nil {
		t.Fatal(err)
	}
	r2.Reset()
	defaultUplink = func() (string, error) { return "en9", nil }
	if u, _ := g.RefreshUplink(ctx); u != "" {
		t.Fatalf("fixed uplink moved to %q", u)
	}
	checkMac(t, r2)
}

// Without root nothing runs at all.
func TestMAC_NeedsRoot(t *testing.T) {
	r := macEnv(t, "0")
	euid = func() int { return 501 }
	if err := New(r).Up(context.Background(), "utun7", true); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("got %v", err)
	}
	checkMac(t, r)
}

func TestMAC_PFToken(t *testing.T) {
	for in, want := range map[string]string{
		"pf enabled\nToken : 18446744073709551615\n":               "18446744073709551615",
		"No ALTQ support in kernel\npf already enabled\nToken : 7": "7",
		"pf enabled\n":     "",
		"Token : ; rm -rf": "",
	} {
		if got := pfToken([]byte(in)); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

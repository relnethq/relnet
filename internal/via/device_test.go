package via

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

// pipeTUN is an in-memory TUN: in is what the kernel sends, out what it gets.
type pipeTUN struct {
	in, out chan []byte
	once    sync.Once
	dead    chan struct{}
}

func newPipeTUN() *pipeTUN {
	return &pipeTUN{in: make(chan []byte, 16), out: make(chan []byte, 16), dead: make(chan struct{})}
}

func (p *pipeTUN) Read(b []byte) (int, error) {
	select {
	case pkt := <-p.in:
		return copy(b, pkt), nil
	case <-p.dead:
		return 0, os.ErrClosed
	}
}

func (p *pipeTUN) Write(b []byte) (int, error) {
	p.out <- bytes.Clone(b)
	return len(b), nil
}

func (p *pipeTUN) Close() error { p.once.Do(func() { close(p.dead) }); return nil }

const delRule = "ip -4 rule del fwmark 0x5a lookup 90"

var devConfig = DeviceConfig{Config: Config{Via64: tVia64, Mesh64: tMesh64, Site: 8, MSS: MSS}, Mesh4: mesh4}

// runner answers rp_filter with rp and has stale rules of a crashed run.
func runner(rp string, stale int) *fake.Runner {
	r := &fake.Runner{}
	r.Func = func(c fake.Call) ([]byte, error) {
		switch c.Argv() {
		case "sysctl -n " + rpAll:
			return []byte(rp + "\n"), nil
		case delRule:
			if stale == 0 {
				return nil, errors.New("RTNETLINK answers: No such file or directory")
			}
			stale--
		case "ip -4 rule add fwmark 0x5a lookup 90 pref 5207":
			stale++
		}
		return nil, nil
	}
	return r
}

func TestVIA_DeviceRecipe(t *testing.T) {
	stateDir = t.TempDir()
	ctx := context.Background()
	up := []string{
		"sysctl -w net.ipv4.conf.relnet-via.rp_filter=0",
		"ip link set relnet-via mtu 1280 up",
		"ip -4 route replace 100.64.0.0/10 dev relnet-via table 90 mtu 1260",
		"ip -4 rule add fwmark 0x5a lookup 90 pref 5207",
		"ip -6 route replace fd7a:115c:a1e0:ffff:0:8::/96 dev relnet-via",
	}
	for _, c := range []struct {
		name, rp string
		stale    int
		crashed  string // rp_filter saved by a run that crashed
		off      bool   // all.rp_filter is written
		restore  string
	}{
		{name: "strict", rp: "1", off: true, restore: "1"},
		{name: "loose, two stale rules", rp: "2", stale: 2, off: true, restore: "2"},
		{name: "already off", rp: "0"},
		{name: "after a crash", rp: "0", stale: 1, crashed: "1", restore: "1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, tun := runner(c.rp, c.stale), newPipeTUN()
			if c.crashed != "" {
				os.WriteFile((&device{name: Ifname}).statePath(), []byte(c.crashed+"\n"), 0o600)
			}
			d, err := openDevice(ctx, r, devConfig, func(string) (io.ReadWriteCloser, error) { return tun, nil })
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"sysctl -n " + rpAll}
			if c.off {
				want = append(want, "sysctl -w "+rpAll+"=0")
			}
			want = append(want, up[0])
			for range c.stale + 1 {
				want = append(want, delRule)
			}
			want = append(want, up[1:]...)
			if got := r.Argvs(); !slices.Equal(got, want) {
				t.Fatalf("open ran\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			r.Reset()
			if err := d.Close(ctx); err != nil {
				t.Fatal(err)
			}
			want = []string{delRule}
			if c.restore != "" {
				want = append(want, "sysctl -w "+rpAll+"="+c.restore)
			}
			if got := r.Argvs(); !slices.Equal(got, want) {
				t.Fatalf("close ran %q, want %q", got, want)
			}
			if left, _ := os.ReadDir(stateDir); len(left) != 0 {
				t.Fatalf("state left behind: %v", left)
			}
			if r.Reset(); d.Close(ctx) != nil || len(r.Argvs()) != 0 {
				t.Fatal("a second Close did something")
			}
		})
	}
}

// Every command that fails closes the interface and undoes what was done.
func TestVIA_DeviceOpenFails(t *testing.T) {
	stateDir = t.TempDir()
	for _, bad := range []string{"sysctl -n", "sysctl -w net.ipv4.conf.all", "sysctl -w net.ipv4.conf.relnet-via", "ip link", "ip -4 route", "ip -4 rule add", "ip -6 route"} {
		r, tun := runner("1", 0), newPipeTUN()
		ok := r.Func
		r.Func = func(c fake.Call) ([]byte, error) {
			if strings.HasPrefix(c.Argv(), bad) && !strings.HasSuffix(c.Argv(), rpAll+"=1") {
				return nil, errors.New("boom")
			}
			return ok(c)
		}
		if d, err := openDevice(context.Background(), r, devConfig, func(string) (io.ReadWriteCloser, error) { return tun, nil }); err == nil || d != nil {
			t.Fatalf("%s: opened", bad)
		}
		select {
		case <-tun.dead:
		default:
			t.Errorf("%s: interface left open", bad)
		}
		calls := r.Argvs()
		last := func(prefix string) int {
			return slices.IndexFunc(calls, func(s string) bool { return strings.HasPrefix(s, prefix) })
		}
		if off := slices.Contains(calls, "sysctl -w "+rpAll+"=0") && !strings.HasPrefix(bad, "sysctl -w net.ipv4.conf.all"); off != slices.Contains(calls, "sysctl -w "+rpAll+"=1") {
			t.Errorf("%s: rp_filter not restored: %q", bad, calls)
		}
		if add := last("ip -4 rule add"); add >= 0 && bad != "ip -4 rule add" && calls[len(calls)-2] != delRule {
			t.Errorf("%s: rule left: %q", bad, calls)
		}
	}
	r := runner("1", 0)
	for name, f := range map[string]func(*DeviceConfig){
		"site 0":       func(c *DeviceConfig) { c.Site = 0 },
		"other mesh4":  func(c *DeviceConfig) { c.Mesh4 = tVia64 },
		"option as if": func(c *DeviceConfig) { c.Ifname = "-x" },
	} {
		c := devConfig
		f(&c)
		if _, err := openDevice(context.Background(), r, c, func(string) (io.ReadWriteCloser, error) { t.Fatal("interface created"); return nil, nil }); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if len(r.Argvs()) != 0 {
		t.Fatalf("ran %q", r.Argvs())
	}
}

// Packets go through, what is not ours gives nothing, and an interface
// that dies under us is reported.
func TestVIA_DeviceTranslates(t *testing.T) {
	stateDir = t.TempDir()
	tun := newPipeTUN()
	d, err := openDevice(context.Background(), runner("0", 0), devConfig, func(string) (io.ReadWriteCloser, error) { return tun, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(context.Background())
	get := func() []byte {
		select {
		case p := <-tun.out:
			return p
		case <-time.After(5 * time.Second):
			t.Fatal("nothing came out")
			return nil
		}
	}
	tun.in <- ip6pkt(client6, other6, 17, 64, fill(udpDgram(1, 2, nil), 17, client6, other6)) // site 7
	tun.in <- ip6pkt(client6, host6, 17, 64, fill(udpDgram(1, 2, nil), 17, client6, host6))
	addrs4(t, parse4(t, get()), client4, host4)
	tun.in <- ip4pkt(host4, client4, 6, 64, 0x4000, 1, nil, fill(tcpSeg(1, 2, 0x10, nil, make([]byte, 1400)), 6, host4, client4))
	if p := parse4(t, get()); p.proto != 1 || p.l4[0] != 3 || p.l4[1] != 4 {
		t.Fatalf("want frag-needed, got % x", p.b)
	}
	if c := d.Counts(); c["ok"] != 1 || c["not_our_site"] != 1 || c["too_big"] != 1 || len(c) != 3 {
		t.Fatalf("counts %v", c)
	}
	e := d.(interface{ Err() error })
	if e.Err() != nil {
		t.Fatal(e.Err())
	}
	tun.Close()
	for end := time.Now().Add(5 * time.Second); e.Err() == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a dead interface is not reported")
		}
	}
}

package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/execx"
	"relnet/internal/filter"
	filterfake "relnet/internal/filter/fake"
	"relnet/internal/fwd"
	fwdfake "relnet/internal/fwd/fake"
	"relnet/internal/via"
	viafake "relnet/internal/via/fake"
)

// viaNode is a router agent whose filter, forwarder and translator write
// what they do, in order, to ev.
type viaNode struct {
	*node
	s  *stub
	fw *viaFwd
	op *viaOpener
	ev *events
}

// viaFwd logs SetVia; failVia is its error.
type viaFwd struct {
	*fwdfake.Forwarder
	ev      *events
	mu      sync.Mutex
	failVia error
}

func (f *viaFwd) fail(err error) { f.mu.Lock(); defer f.mu.Unlock(); f.failVia = err }

func (f *viaFwd) SetVia(ctx context.Context, ifname string) error {
	f.mu.Lock()
	err := f.failVia
	f.mu.Unlock()
	if err != nil {
		return err
	}
	f.ev.add("setvia " + ifname)
	return f.Forwarder.SetVia(ctx, ifname)
}

func (f *viaFwd) Down(ctx context.Context) error { f.ev.add("down"); return f.Forwarder.Down(ctx) }

type viaOpener struct {
	viafake.Opener
	ev   *events
	mu   sync.Mutex
	err  error
	devs []*viaDev
}

type viaDev struct {
	via.Device
	ev  *events
	mu  sync.Mutex
	err error
}

func (d *viaDev) Close(ctx context.Context) error { d.ev.add("close"); return d.Device.Close(ctx) }
func (d *viaDev) Err() error                      { d.mu.Lock(); defer d.mu.Unlock(); return d.err }
func (d *viaDev) die(err error)                   { d.mu.Lock(); defer d.mu.Unlock(); d.err = err }
func (d *viaDev) Counts() map[string]uint64 {
	return map[string]uint64{"ok": 9, "not_our_site": 2}
}

func (o *viaOpener) fail(err error) { o.mu.Lock(); defer o.mu.Unlock(); o.err = err }

func (o *viaOpener) open(ctx context.Context, x execx.Runner, c via.DeviceConfig) (via.Device, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return nil, o.err
	}
	o.ev.add("open")
	d, err := o.Open(ctx, x, c)
	vd := &viaDev{Device: d, ev: o.ev}
	o.devs = append(o.devs, vd)
	return vd, err
}

func (o *viaOpener) last() *viaDev { o.mu.Lock(); defer o.mu.Unlock(); return o.devs[len(o.devs)-1] }

// viaFilter logs the /96 it is given; failVia refuses one.
type viaFilter struct {
	*filterfake.Filter
	ev   *events
	mu   sync.Mutex
	fail bool
}

func (f *viaFilter) refuse(on bool) { f.mu.Lock(); defer f.mu.Unlock(); f.fail = on }

func (f *viaFilter) SetForward(filter.ForwardConfig) error { return nil }

func (f *viaFilter) SetSelf(self filter.Self, rules []filter.Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail && self.Via.IsValid() {
		return errors.New("no via")
	}
	f.ev.add("filter via=" + map[bool]string{true: self.Via.String(), false: "-"}[self.Via.IsValid()])
	return f.Filter.SetSelf(self, rules)
}

func newViaNode(t *testing.T, o func(*Options)) (*viaNode, *viaFilter) {
	t.Helper()
	ev := &events{}
	n := &viaNode{s: newStub(t), ev: ev, fw: &viaFwd{Forwarder: &fwdfake.Forwarder{}, ev: ev}, op: &viaOpener{ev: ev}}
	opts := routerOpts(n.s.hs.URL)
	opts.AdvertiseRoutes, opts.AdvertiseExit = pfx("192.168.1.0/24"), false
	if o != nil {
		o(&opts)
	}
	f := &viaFilter{Filter: &filterfake.Filter{}, ev: ev}
	n.node = newNode(t, opts).start(fake.New(epoch), withRouterFilter(f), withForwarder(n.fw), withVia(n.op.open))
	return n, f
}

// publish sends a map with this router in site (0 = none), in one piece:
// the long poll never sees half of it.
func (n *viaNode) publish(version int64, site uint32) {
	var v *cc.NetMapVia
	if site != 0 {
		v = &cc.NetMapVia{Prefix: via64.String(), Site: site, Route: via.SitePrefix(via64, site).String()}
	}
	n.s.setVia(version, v)
}

func (n *viaNode) status() *StatusVia {
	st, _, err := ReadStatus(n.opts.StateDir)
	if err != nil || st == nil {
		return nil
	}
	return st.Via
}

// seen waits until the events from the first "filter via=" of a site on
// are want.
func (n *viaNode) seen(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	ok := func() bool {
		got = n.ev.get()
		if i := slices.IndexFunc(got, func(s string) bool { return strings.HasPrefix(s, "filter via=fd") }); i >= 0 {
			got = got[i:]
		}
		return slices.Equal(got, want)
	}
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("events\n%q\nwant\n%q\nlogs:\n%s", got, want, n.logs)
		}
	}
}

func site96(s uint32) string { return "filter via=" + via.SitePrefix(via64, s).String() }

// Filter → TUN → SetVia, and back to front; a new site is a new translator.
func TestVIA_RouterOrder(t *testing.T) {
	n, _ := newViaNode(t, nil)
	n.publish(1, 8)
	n.seen(t, site96(8), "open", "setvia relnet-via")
	eventually(t, 3*time.Second, "status", func() bool {
		s := n.status()
		return s != nil && s.Site == 8 && s.Ifname == via.Ifname && s.Error == "" && s.Dropped["not_our_site"] == 2 && len(s.Dropped) == 1
	})
	n.publish(2, 9)
	n.seen(t, site96(8), "open", "setvia relnet-via", site96(9), "setvia ", "close", "open", "setvia relnet-via")
	if c := n.op.Devices()[1].Config; c.Site != 9 {
		t.Fatalf("reopened with %+v", c)
	}
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	n.seen(t, site96(8), "open", "setvia relnet-via", site96(9), "setvia ", "close", "open", "setvia relnet-via",
		"setvia ", "close", "down")
}

// Whatever is missing, no translator runs, status says why and the next
// map tries again.
func TestVIA_RouterFailsClosed(t *testing.T) {
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		opts       func(*Options)
		break_, ok func(*viaNode, *viaFilter)
		why        string
	}{
		"open":      {nil, func(n *viaNode, _ *viaFilter) { n.op.fail(boom) }, func(n *viaNode, _ *viaFilter) { n.op.fail(nil) }, "boom"},
		"setvia":    {nil, func(n *viaNode, _ *viaFilter) { n.fw.fail(boom) }, func(n *viaNode, _ *viaFilter) { n.fw.fail(nil) }, "boom"},
		"filter":    {nil, func(_ *viaNode, f *viaFilter) { f.refuse(true) }, func(_ *viaNode, f *viaFilter) { f.refuse(false) }, "filter"},
		"no routes": {func(o *Options) { o.AdvertiseRoutes = nil }, func(*viaNode, *viaFilter) {}, nil, "advertises no routes"},
	} {
		t.Run(name, func(t *testing.T) {
			n, f := newViaNode(t, c.opts)
			c.break_(n, f)
			n.publish(1, 8)
			eventually(t, 5*time.Second, "the reason in status", func() bool {
				s := n.status()
				return s != nil && strings.Contains(s.Error, c.why) && s.Ifname == ""
			})
			for _, d := range n.op.Devices() {
				if !d.Closed() {
					t.Fatal("a translator was left running")
				}
			}
			if c.ok == nil {
				return
			}
			c.ok(n, f)
			n.publish(2, 8)
			eventually(t, 5*time.Second, "served after the next map", func() bool {
				s := n.status()
				return s != nil && s.Error == "" && s.Ifname == via.Ifname && n.fw.Via() == via.Ifname
			})
		})
	}
}

// A translator that died is opened again, and the forwarder is told on
// every map (it forgets when it restarts).
func TestVIA_RouterRecovers(t *testing.T) {
	n, _ := newViaNode(t, nil)
	n.publish(1, 8)
	n.seen(t, site96(8), "open", "setvia relnet-via")
	n.op.last().die(errors.New("file descriptor in bad state"))
	n.publish(2, 8)
	n.seen(t, site96(8), "open", "setvia relnet-via", "setvia ", "close", "open", "setvia relnet-via")
	// the forwarder restarts behind our back
	if err := n.fw.Forwarder.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := n.fw.UpWith(context.Background(), fwd.Config{Ifname: ifname}); err != nil {
		t.Fatal(err)
	}
	n.publish(3, 8)
	eventually(t, 3*time.Second, "SetVia repeated", func() bool { return n.fw.Via() == via.Ifname })
	if len(n.op.Devices()) != 2 {
		t.Fatal("the translator was opened again for nothing")
	}
}

// A client announces via6 and opens nothing.
func TestVIA_ClientOpensNothing(t *testing.T) {
	s := newStub(t)
	op := &viafake.Opener{}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch), withVia(op.Open))
	s.set(1)
	eventually(t, 3*time.Second, "map applied", func() bool { _, ok := n.dev.Last(); return ok })
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if len(op.Devices()) != 0 || !strings.Contains(s.registers[0], `"via6"`) {
		t.Fatalf("%d devices, register %s", len(op.Devices()), s.registers[0])
	}
}

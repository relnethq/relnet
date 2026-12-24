package via

// The translator on its own TUN (docs/PROTOCOL-M8.md "Router"): what does
// not depend on the system. tun_linux.go creates the interface and runs
// this; tests run it over a fake one.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relnet/internal/execx"
)

const (
	// rulePref puts the rule before the exit node's (5208, 5209): a router
	// that uses an exit node still answers its 4via6 clients.
	rulePref = 5207
	cmdTime  = 10 * time.Second
	rpAll    = "net.ipv4.conf.all.rp_filter"
)

// stateDir keeps rp_filter's value before Open (like fwd's ip_forward), so
// that a run after a crash restores the real one. Tests point it elsewhere.
var stateDir = "/run/relnet"

// Serve reads packets from f, translates them and writes the results (and
// any ICMP error for the sender) back to f until it is closed or fails.
// werrs counts the packets f did not take.
func Serve(f io.ReadWriter, t Translator, werrs *atomic.Uint64) error {
	buf := make([]byte, 65536)
	for {
		n, err := f.Read(buf)
		if err != nil {
			return err
		}
		fwd, back, _ := t.Translate(buf[:n])
		for _, p := range fwd {
			if _, err := f.Write(p); err != nil {
				werrs.Add(1)
			}
		}
		if back != nil {
			if _, err := f.Write(back); err != nil {
				werrs.Add(1)
			}
		}
	}
}

// device implements Device.
type device struct {
	x      execx.Runner
	name   string
	f      io.ReadWriteCloser
	t      *SIIT
	werrs  atomic.Uint64
	mu     sync.Mutex // Close
	rpPrev string     // all.rp_filter before Open ("" = untouched)
	ruled  bool
	closed bool
	done   chan struct{} // Serve returned
	err    error         // why, if nobody closed it (read after done)
}

// openDevice configures the interface openTUN creates and starts the
// translator. The site's /96 is routed into it last, when everything the
// answers need is in place. A failure undoes what was done.
func openDevice(ctx context.Context, x execx.Runner, c DeviceConfig, openTUN func(name string) (io.ReadWriteCloser, error)) (_ Device, err error) {
	if c.Ifname == "" {
		c.Ifname = Ifname
	}
	if err := execx.CheckIfname(c.Ifname); err != nil {
		return nil, fmt.Errorf("via: %w", err)
	}
	if c.Mesh4 != mesh4 {
		return nil, fmt.Errorf("via: the mesh is %s, not %s", mesh4, c.Mesh4)
	}
	t, err := New(c.Config)
	if err != nil {
		return nil, err
	}
	f, err := openTUN(c.Ifname)
	if err != nil {
		return nil, fmt.Errorf("via: creating %s: %w", c.Ifname, err)
	}
	d := &device{x: x, name: c.Ifname, f: f, t: t, done: make(chan struct{})}
	go func() {
		d.err = Serve(f, t, &d.werrs)
		close(d.done)
	}()
	defer func() {
		if err != nil {
			uctx, cancel := context.WithTimeout(context.Background(), cmdTime)
			defer cancel()
			_ = d.Close(uctx)
		}
	}()
	if err := d.reversePath(ctx); err != nil {
		return nil, err
	}
	table, mark := strconv.Itoa(Table), fmt.Sprintf("%#x", Mark)
	// Rules outlive a crashed run's interface: one is enough.
	for range 8 {
		if _, err := x.Run(ctx, "ip", "-4", "rule", "del", "fwmark", mark, "lookup", table); err != nil {
			break
		}
	}
	for _, argv := range [][]string{
		{"ip", "link", "set", c.Ifname, "mtu", strconv.Itoa(MTU), "up"},
		{"ip", "-4", "route", "replace", c.Mesh4.String(), "dev", c.Ifname, "table", table, "mtu", strconv.Itoa(RouteMTU4)},
		{"ip", "-4", "rule", "add", "fwmark", mark, "lookup", table, "pref", strconv.Itoa(rulePref)},
		{"ip", "-6", "route", "replace", SitePrefix(c.Via64, c.Site).String(), "dev", c.Ifname},
	} {
		if _, err := x.Run(ctx, argv[0], argv[1:]...); err != nil {
			return nil, fmt.Errorf("via: %w", err)
		}
		d.ruled = d.ruled || argv[2] == "rule"
	}
	return d, nil
}

// reversePath turns rp_filter off where the mesh's IPv4 comes out of the
// translator (its route back is the mesh interface). The kernel uses the
// stricter of "all" and the interface's.
func (d *device) reversePath(ctx context.Context) error {
	out, err := d.x.Run(ctx, "sysctl", "-n", rpAll)
	if err != nil {
		return fmt.Errorf("via: reading %s: %w", rpAll, err)
	}
	prev := strings.TrimSpace(string(out))
	if prev == "0" { // off, or left so by a run that crashed
		if b, err := os.ReadFile(d.statePath()); err == nil {
			prev = strings.TrimSpace(string(b))
		}
	} else if _, err := d.x.Run(ctx, "sysctl", "-w", rpAll+"=0"); err != nil {
		return fmt.Errorf("via: %w", err)
	}
	if prev == "1" || prev == "2" {
		d.rpPrev = prev
		if os.MkdirAll(stateDir, 0o700) == nil { // best effort
			_ = os.WriteFile(d.statePath(), []byte(prev+"\n"), 0o600)
		}
	}
	key := "net.ipv4.conf." + strings.ReplaceAll(d.name, ".", "/") + ".rp_filter"
	if _, err := d.x.Run(ctx, "sysctl", "-w", key+"=0"); err != nil {
		return fmt.Errorf("via: %w", err)
	}
	return nil
}

func (d *device) statePath() string { return filepath.Join(stateDir, "via_rp_filter."+d.name) }

func (d *device) Ifname() string { return d.name }

// Counts are the translator's plus "write_error": packets the kernel did
// not take back.
func (d *device) Counts() map[string]uint64 {
	c := maps.Clone(d.t.Counts())
	if n := d.werrs.Load(); n > 0 {
		c["write_error"] = n
	}
	return c
}

// Err is why the translator stopped by itself (somebody deleted the
// interface); nil while it runs.
func (d *device) Err() error {
	select {
	case <-d.done:
		return d.err
	default:
		return nil
	}
}

// Close: the interface goes first, with its routes, so nothing is
// translated while the rest is undone. What failed is retried by calling
// it again.
func (d *device) Close(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		_ = d.f.Close()
		<-d.done
	}
	var errs []error
	if d.ruled {
		if _, err := d.x.Run(ctx, "ip", "-4", "rule", "del", "fwmark", fmt.Sprintf("%#x", Mark), "lookup", strconv.Itoa(Table)); err != nil {
			errs = append(errs, fmt.Errorf("via: %w", err))
		} else {
			d.ruled = false
		}
	}
	if d.rpPrev != "" {
		if _, err := d.x.Run(ctx, "sysctl", "-w", rpAll+"="+d.rpPrev); err != nil {
			errs = append(errs, fmt.Errorf("via: %w", err))
		} else {
			d.rpPrev = ""
			_ = os.Remove(d.statePath())
		}
	}
	return errors.Join(errs...)
}

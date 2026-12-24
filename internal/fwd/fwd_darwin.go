package fwd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"relnet/internal/execx"
	"relnet/internal/sockopt"
)

// macOS router (M6, stream X; docs/PROTOCOL-M6.md "Router en macOS", Q17,
// Q18): net.inet.ip.forwarding (previous value saved and restored) and,
// with SNAT, NAT in pf's anchor com.apple/relnet only. /etc/pf.conf is
// never edited: Apple's ruleset already evaluates "com.apple/*" through
// nat-anchor; if it does not (managed pf) or Internet Sharing is on, Up
// refuses. pf is enabled with a reference (`pfctl -E` → token) that Down
// releases (`pfctl -X <token>`), so pf ends up as it was.
//
// Order: the filter (the userspace engine, default deny) is the agent's
// and is already in place; Up loads the NAT first and turns forwarding
// on last; Down restores forwarding first, then flushes the anchor and
// releases pf. What Up changed is written to fwd.json before it changes
// it, so the next Up after a crash undoes the leftovers (a single file:
// there is one com.apple/relnet anchor per Mac, so one macOS router).

var (
	// darwinStateDir holds fwd.json; tests point it elsewhere.
	darwinStateDir = "/Library/Application Support/relnet"
	// pfConfPath is Apple's main ruleset, only read.
	pfConfPath = "/etc/pf.conf"
	// defaultUplink is the interface of the default route ("" = none).
	defaultUplink = sockopt.DefaultInterface
	// euid: Up needs root before it runs anything (tests fake it).
	euid = os.Geteuid
	// pidAlive reports whether a process exists (a crashed owner's state
	// is recovered, a live one's is not touched).
	pidAlive = func(pid int) bool {
		if pid <= 0 {
			return false
		}
		err := syscall.Kill(pid, 0)
		return err == nil || errors.Is(err, syscall.EPERM)
	}
)

const (
	// Anchor is relnet's pf anchor on macOS (Q18).
	Anchor        = "com.apple/relnet"
	darwinSysctl  = "net.inet.ip.forwarding"
	meshPrefix4   = "100.64.0.0/10"
	darwinCmdTime = 10 * time.Second
)

// ErrPFNotAnchored: /etc/pf.conf does not evaluate the com.apple/* anchors
// (a managed pf): relnet does not route rather than edit it (Q18).
var ErrPFNotAnchored = errors.New(`fwd: /etc/pf.conf does not include nat-anchor "com.apple/*" (managed pf?); relnet never edits it, so this Mac cannot be a router`)

// ErrInternetSharing: macOS Internet Sharing is on; its NAT and forwarding
// would fight with relnet's (Q18).
var ErrInternetSharing = errors.New("fwd: macOS Internet Sharing is on; turn it off to use this Mac as a subnet router or exit node")

// New implements NewFunc: the macOS forwarder (sysctl, pfctl).
func New(x execx.Runner) Forwarder { return &darwinForwarder{x: x} }

type darwinForwarder struct {
	mu sync.Mutex
	x  execx.Runner
	up bool
	st darwinState
	// fixed: the uplink came from Config (RefreshUplink does not move it).
	fixed bool
}

var _ ForwarderV3 = (*darwinForwarder)(nil)

// darwinState is fwd.json: what Up changed, to undo it after a crash.
type darwinState struct {
	PID    int    `json:"pid"`
	Ifname string `json:"ifname"`
	Prev   string `json:"forwarding_prev"` // "0" or "1"
	SNAT   bool   `json:"snat"`
	Uplink string `json:"uplink,omitempty"`
	Token  string `json:"pf_token,omitempty"` // "" = pf not enabled by us (yet)
}

func darwinStatePath() string { return filepath.Join(darwinStateDir, "fwd.json") }

func (f *darwinForwarder) saveState() error {
	if err := os.MkdirAll(darwinStateDir, 0o700); err != nil {
		return fmt.Errorf("fwd: state: %w", err)
	}
	b, _ := json.Marshal(f.st)
	tmp := darwinStatePath() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("fwd: state: %w", err)
	}
	if err := os.Rename(tmp, darwinStatePath()); err != nil {
		return fmt.Errorf("fwd: state: %w", err)
	}
	return nil
}

func (f *darwinForwarder) Up(ctx context.Context, ifname string, snat bool) error {
	return f.UpWith(ctx, Config{Ifname: ifname, SNAT: snat})
}

// natRules is the anchor's ruleset: mesh sources leaving by the uplink
// take its address (the address follows the interface: "(<uplink>)").
func natRules(uplink string) []byte {
	return fmt.Appendf(nil, "nat on %s inet from %s to any -> (%s)\n", uplink, meshPrefix4, uplink)
}

func (f *darwinForwarder) UpWith(ctx context.Context, c Config) (err error) {
	if !c.SNATRoutes && slices.ContainsFunc(c.Routes, func(p netip.Prefix) bool { return p.IsValid() }) {
		return errNoKeepSrc
	}
	if c.IPv6 || c.Forward6 {
		return errors.New("fwd: IPv6 forwarding is not available on macOS (Linux only)")
	}
	if err := execx.CheckIfname(c.Ifname); err != nil {
		return fmt.Errorf("fwd: %w", err)
	}
	if euid() != 0 {
		return errors.New("fwd: routing on macOS needs root (sudo relnet up)")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.up {
		return fmt.Errorf("fwd: forwarding is already on for %s", f.st.Ifname)
	}
	if err := f.checkSharing(ctx); err != nil {
		return err
	}
	if c.SNAT {
		if err := checkPFConf(); err != nil {
			return err
		}
	}
	crashPrev, err := f.recover(ctx)
	if err != nil {
		return err
	}
	out, err := f.x.Run(ctx, "sysctl", "-n", darwinSysctl)
	if err != nil {
		return fmt.Errorf("fwd: reading %s: %w", darwinSysctl, err)
	}
	prev := strings.TrimSpace(string(out))
	if prev != "0" && prev != "1" {
		return fmt.Errorf("fwd: unexpected %s value %q", darwinSysctl, prev)
	}
	if crashPrev != "" {
		prev = crashPrev // the crashed run left 1: its saved value is the real original
	}
	uplink := c.Uplink
	if c.SNAT {
		if uplink == "" {
			if uplink, err = defaultUplink(); err != nil {
				return fmt.Errorf("fwd: default route: %w", err)
			}
			if uplink == "" {
				return errors.New("fwd: no default route: cannot pick the interface to NAT to")
			}
		}
		if err := execx.CheckIfname(uplink); err != nil {
			return fmt.Errorf("fwd: uplink: %w", err)
		}
	}
	f.st = darwinState{PID: os.Getpid(), Ifname: c.Ifname, Prev: prev, SNAT: c.SNAT, Uplink: uplink}
	if err := f.saveState(); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			uctx, cancel := context.WithTimeout(context.Background(), darwinCmdTime)
			defer cancel()
			f.undoPF(uctx)
			_ = os.Remove(darwinStatePath())
		}
	}()
	if c.SNAT {
		out, err := f.x.Run(ctx, "pfctl", "-E")
		if err != nil {
			return fmt.Errorf("fwd: enabling pf: %w", err)
		}
		tok := pfToken(out)
		if tok == "" {
			return fmt.Errorf("fwd: pfctl -E gave no token: %q", strings.TrimSpace(string(out)))
		}
		f.st.Token = tok
		if err := f.saveState(); err != nil {
			return err
		}
		if _, err := f.x.RunInput(ctx, natRules(uplink), "pfctl", "-a", Anchor, "-f", "-"); err != nil {
			return fmt.Errorf("fwd: loading pf anchor %s: %w", Anchor, err)
		}
	}
	if prev != "1" {
		if _, err := f.x.Run(ctx, "sysctl", "-w", darwinSysctl+"=1"); err != nil {
			return fmt.Errorf("fwd: enabling %s: %w", darwinSysctl, err)
		}
	}
	f.up, f.fixed = true, c.Uplink != ""
	return nil
}

// undoPF flushes the anchor and releases pf (best effort; rollback).
func (f *darwinForwarder) undoPF(ctx context.Context) {
	if !f.st.SNAT {
		return
	}
	_, _ = f.x.Run(ctx, "pfctl", "-a", Anchor, "-F", "all")
	if f.st.Token != "" {
		_, _ = f.x.Run(ctx, "pfctl", "-X", f.st.Token)
	}
}

// pfToken is the reference token in `pfctl -E`'s output ("Token : 123").
func pfToken(out []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(strings.ToLower(line), "token") {
			continue
		}
		fs := strings.Fields(line)
		tok := fs[len(fs)-1]
		if tok != "" && strings.Trim(tok, "0123456789") == "" {
			return tok
		}
	}
	return ""
}

// checkPFConf: Apple's ruleset evaluates the com.apple/* NAT anchors.
func checkPFConf() error {
	b, err := os.ReadFile(pfConfPath)
	if err != nil {
		return fmt.Errorf("%w (%v)", ErrPFNotAnchored, err)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if strings.Join(strings.Fields(line), " ") == `nat-anchor "com.apple/*"` {
			return nil
		}
	}
	return ErrPFNotAnchored
}

// checkSharing refuses when Internet Sharing runs or left its NAT.
func (f *darwinForwarder) checkSharing(ctx context.Context) error {
	if out, _ := f.x.Run(ctx, "pgrep", "-x", "InternetSharing"); len(bytes.TrimSpace(out)) > 0 {
		return ErrInternetSharing
	}
	out, _ := f.x.Run(ctx, "pfctl", "-a", "com.apple/internet-sharing", "-sn")
	for line := range strings.SplitSeq(string(out), "\n") {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "nat ") || strings.HasPrefix(l, "rdr ") {
			return ErrInternetSharing
		}
	}
	return nil
}

// recover undoes what a crashed run left (fwd.json of a dead process):
// the anchor flushed, its pf reference released. It returns that run's
// original forwarding value ("" = nothing to recover). A live owner (another
// relnet router on this Mac) is an error: one anchor, one router.
func (f *darwinForwarder) recover(ctx context.Context) (string, error) {
	b, err := os.ReadFile(darwinStatePath())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("fwd: state: %w", err)
	}
	var st darwinState
	if err := json.Unmarshal(b, &st); err != nil {
		_ = os.Remove(darwinStatePath()) // unreadable: nothing to undo with it
		return "", nil
	}
	if st.PID != os.Getpid() && pidAlive(st.PID) {
		return "", fmt.Errorf("fwd: another relnet router (pid %d) owns pf anchor %s", st.PID, Anchor)
	}
	old := f.st
	f.st = st
	f.undoPF(ctx)
	f.st = old
	if st.Prev != "0" && st.Prev != "1" {
		return "", nil
	}
	return st.Prev, nil
}

// Down restores forwarding first, then flushes the anchor and releases pf.
// Safe without Up; a retried Down only redoes what failed.
func (f *darwinForwarder) Down(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return nil
	}
	var errs []error
	if f.st.Prev != "1" {
		if _, err := f.x.Run(ctx, "sysctl", "-w", darwinSysctl+"="+f.st.Prev); err != nil {
			errs = append(errs, fmt.Errorf("fwd: restoring %s=%s: %w", darwinSysctl, f.st.Prev, err))
		} else {
			f.st.Prev = "1"
		}
	}
	if f.st.SNAT {
		if _, err := f.x.Run(ctx, "pfctl", "-a", Anchor, "-F", "all"); err != nil {
			errs = append(errs, fmt.Errorf("fwd: flushing pf anchor %s: %w", Anchor, err))
		} else if f.st.Token != "" {
			if _, err := f.x.Run(ctx, "pfctl", "-X", f.st.Token); err != nil {
				errs = append(errs, fmt.Errorf("fwd: releasing pf: %w", err))
			} else {
				f.st.SNAT = false
			}
		} else {
			f.st.SNAT = false
		}
	}
	if len(errs) == 0 {
		_ = os.Remove(darwinStatePath())
		f.up = false
	}
	return errors.Join(errs...)
}

// RefreshUplink (macOS) follows the default route: when its interface
// changed (another Wi-Fi, Ethernet), the anchor's NAT is reloaded for the
// new one. It returns the new uplink ("" = unchanged or nothing to do: not
// up, no SNAT, an uplink fixed by Config, or offline).
func (f *darwinForwarder) RefreshUplink(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up || !f.st.SNAT || f.fixed {
		return "", nil
	}
	u, err := defaultUplink()
	if err != nil || u == "" || u == f.st.Uplink {
		return "", err
	}
	if err := execx.CheckIfname(u); err != nil {
		return "", fmt.Errorf("fwd: uplink: %w", err)
	}
	if _, err := f.x.RunInput(ctx, natRules(u), "pfctl", "-a", Anchor, "-f", "-"); err != nil {
		return "", fmt.Errorf("fwd: reloading pf anchor %s for %s: %w", Anchor, u, err)
	}
	f.st.Uplink = u
	_ = f.saveState()
	return u, nil
}

// errNoKeepSrc: macOS routers always masquerade (Q14).
var errNoKeepSrc = errors.New("fwd: -snat-subnet-routes=false: only Linux routers keep the real source address (macOS always masquerades)")

// SetRoutes (M7): pf masquerades everything the mesh sends out by the
// uplink, routes or not (UpWith refuses SNATRoutes false), so there is
// nothing to change; it fails while forwarding is off, like Linux.
func (f *darwinForwarder) SetRoutes(ctx context.Context, routes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return errors.New("fwd: SetRoutes: forwarding is off")
	}
	return nil
}

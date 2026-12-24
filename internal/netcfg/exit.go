package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"relnet/internal/execx"
)

// Exit-node routing (M5 stream C; docs/PROTOCOL-M5.md §3.5).
//
// Linux, in the wg-quick style [SP6]: the default route goes to the mesh
// interface in table ExitTable, consulted by every packet without the
// mark; relnet's own traffic carries the mark (WireGuard's fwmark,
// sockopt.Bypass on the rest) and keeps the main table:
//
//	sysctl net.ipv4.conf.all.src_valid_mark=1    (saved, restored)
//	ip -4 route replace 0.0.0.0/0 dev <if> table 51820
//	ip -4 rule add table main suppress_prefixlength 0 pref 5208
//	ip -4 rule add not fwmark <mark> table 51820 pref 5209
//	ip -6 ... the same with ::/0 (Q19)
//
// Answers to connections opened from outside carry the mark too, so an
// exit node does not cut SSH or a published port (inbound.go).
//
// suppress_prefixlength 0 keeps every main-table route except the default
// one, so connected networks and accepted subnet routes win over the exit
// node. The IPv6 default route also goes to the interface, where WireGuard
// (no peer has ::/0) drops it: no global IPv6 while an exit node is in use,
// and the LAN's own IPv6 still works. Both table routes die with the
// interface, so a crashed agent leaves two rules that match nothing (the
// next one removes them: RemoveExitLeftovers).
//
// Every step that succeeded is remembered with its undo; off (and Down)
// undo them in reverse order, and a failure half way undoes what was done,
// so the tables end exactly as they were.

const (
	// ExitTable is the routing table of the exit node's default route
	// (Linux; wg-quick uses the same number for the same purpose).
	ExitTable = 51820
	// Rule priorities (Linux): suppress first, then the marked bypass.
	exitPrefSuppress = 5208
	exitPrefTable    = 5209

	srcValidMark = "net.ipv4.conf.all.src_valid_mark"
)

// step is one command and the command that undoes it.
// in/undoIn (M6, macOS): the stdin of do/undo (scutil), nil = none.
type step struct {
	do, undo   []string
	in, undoIn []byte
}

// exitState is what SetExit(on) changed on an interface.
type exitState struct {
	mark uint32
	done []step // in the order they ran
	// M6 (v6.go): the exit node carries IPv6 (SetExitWith V6). The OS
	// routing is the same either way (::/0 goes into the interface); only
	// WireGuard differs (the exit peer has ::/0 or nobody does).
	v6 bool
	// inbound is why inbound.go's table is missing (nil = it is loaded).
	inbound error
}

func (c *configurator) SetExit(ctx context.Context, ifname string, on bool, mark uint32) error {
	return c.SetExitWith(ctx, ifname, ExitConfig{On: on, Mark: mark})
}

// setExit is SetExitWith with c.mu held.
func (c *configurator) setExit(ctx context.Context, ifname string, x ExitConfig) error {
	on, mark := x.On, x.Mark
	st := c.state(ifname)
	if st.exit != nil {
		if on && st.exit.mark == mark {
			return st.exit.setV6(x.V6)
		}
		if err := c.exitOff(ctx, st); err != nil {
			return err
		}
	}
	if !on {
		return nil
	}
	var (
		done         []step
		err, inbound error
	)
	if c.darwin {
		done, err = c.exitOnDarwin(ctx, ifname)
	} else {
		done, inbound, err = c.exitOnLinux(ctx, ifname, mark)
	}
	if err != nil {
		undoErr := c.undo(ctx, done)
		return errors.Join(err, undoErr)
	}
	st.exit = &exitState{mark: mark, done: done, inbound: inbound}
	// The IPv4 exit stays on even if IPv6 cannot go through it.
	return st.exit.setV6(x.V6)
}

// exitOff undoes st's exit routing; st.exit stays if something could not
// be undone (a later off or Down tries again).
func (c *configurator) exitOff(ctx context.Context, st *ifState) error {
	if err := c.undo(ctx, st.exit.done); err != nil {
		return err
	}
	st.exit = nil
	return nil
}

// undo runs the undo of done in reverse order, best effort: it keeps going
// and returns every error. "Already gone" is not an error.
func (c *configurator) undo(ctx context.Context, done []step) error {
	var errs []error
	for i := len(done) - 1; i >= 0; i-- {
		argv := done[i].undo
		if argv == nil {
			continue
		}
		var out []byte
		var err error
		if done[i].undoIn != nil {
			out, err = c.r.RunInput(ctx, done[i].undoIn, argv[0], argv[1:]...)
		} else {
			out, err = c.r.Run(ctx, argv[0], argv[1:]...)
		}
		if err != nil && !gone(out) {
			errs = append(errs, fmt.Errorf("netcfg: %w", err))
		}
	}
	return errors.Join(errs...)
}

// gone: the thing to remove was not there (rule, route or interface).
func gone(out []byte) bool {
	s := string(out)
	for _, m := range []string{"No such file or directory", "No such process", "Cannot find device", "not in table"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// run runs s.do and appends s to done. On Linux "File exists" (a leftover
// of a crashed agent, identical to what we add) counts as done. On macOS it
// does not: our routes die with the utun, so an existing 0.0.0.0/1 is
// another VPN's, and deleting it later would break that VPN.
func (c *configurator) run(ctx context.Context, done *[]step, s step) error {
	var out []byte
	var err error
	if s.in != nil {
		out, err = c.r.RunInput(ctx, s.in, s.do[0], s.do[1:]...)
	} else {
		out, err = c.r.Run(ctx, s.do[0], s.do[1:]...)
	}
	if err != nil && (c.darwin || !strings.Contains(string(out), "File exists")) {
		return fmt.Errorf("netcfg: %w", err)
	}
	*done = append(*done, s)
	return nil
}

// exitOnLinux returns what it did. inbound is why connections from outside
// are not kept (no nftables...): the exit node works without it.
func (c *configurator) exitOnLinux(ctx context.Context, ifname string, mark uint32) (done []step, inbound, err error) {
	// src_valid_mark: the reverse-path check must see the mark, or replies
	// to WireGuard's marked packets are dropped (wg-quick does the same).
	const svm = srcValidMark
	out, err := c.r.Run(ctx, "sysctl", "-n", svm)
	if err != nil {
		return done, nil, fmt.Errorf("netcfg: %w", err)
	}
	prev := strings.TrimSpace(string(out))
	if _, err := strconv.Atoi(prev); err != nil {
		prev = "0" // unreadable: the kernel default
	}
	if prev != "1" {
		if err := c.run(ctx, &done, step{
			do:   []string{"sysctl", "-qw", svm + "=1"},
			undo: []string{"sysctl", "-qw", svm + "=" + prev},
		}); err != nil {
			return done, nil, err
		}
	}
	keep, inbound := c.keepInbound(ctx, ifname, mark, prev)
	if inbound == nil {
		done = append(done, keep)
	}
	table := strconv.Itoa(ExitTable)
	for _, fam := range []struct{ flag, def string }{{"-4", "0.0.0.0/0"}, {"-6", "::/0"}} {
		steps := []step{{
			do:   []string{"ip", fam.flag, "route", "replace", fam.def, "dev", ifname, "table", table},
			undo: []string{"ip", fam.flag, "route", "del", fam.def, "dev", ifname, "table", table},
		}}
		for _, rule := range exitRules(mark) {
			steps = append(steps, step{
				do:   append([]string{"ip", fam.flag, "rule", "add"}, rule...),
				undo: append([]string{"ip", fam.flag, "rule", "del"}, rule...),
			})
		}
		for i, s := range steps {
			out, err := c.r.Run(ctx, s.do[0], s.do[1:]...)
			if err != nil && fam.flag == "-6" && i == 0 && noIPv6(out) {
				break // IPv6 off in this kernel: nothing can leak
			}
			if err != nil && !strings.Contains(string(out), "File exists") {
				return done, nil, fmt.Errorf("netcfg: %w", err)
			}
			done = append(done, s)
		}
	}
	return done, inbound, nil
}

// noIPv6: the kernel has IPv6 disabled (no family, or disabled sysctl).
func noIPv6(out []byte) bool {
	s := string(out)
	return strings.Contains(s, "Address family not supported") || strings.Contains(s, "IPv6 is disabled")
}

// exitOnDarwin (SP7): two halves of the IPv4 space through the utun, more
// specific than the default route.
//
// On a real Mac (macOS 26): a socket bound with IP_BOUND_IF to
// the PRIMARY interface still follows unscoped routes such as 0/1, so
// sockopt.Bypass could not keep relnet's own sockets off the exit while
// en0 was primary (connect: network is unreachable). So the utun also
// becomes configd's primary service, as VPN clients do: the key
// State:/Network/Service/relnetexit-<if>/IPv4 with the interface's /32,
// Router and OverridePrimary. configd then moves the unscoped default
// route to the utun and keeps a scoped default (flag I) on the physical
// interface, which is what bound sockets use (Bypass binds to the first
// non-utun default route). The same service carries dnscfg's DNS through
// the exit (State:/.../relnetexit-<if>/DNS), which becomes the system's
// default resolver. The key goes first on off and Down; a key left by an
// agent that died is removed at the next exit on (its utun is gone).
// IPv6 the same way with ::/1 + 8000::/1: no peer has an IPv6 route, so
// WireGuard drops it (Q19). If the utun takes no IPv6 route, a reject
// route (via ::1) blocks global IPv6 instead. The routes through the utun
// go away with it if the agent dies; LAN routes are more specific and win.
func (c *configurator) exitOnDarwin(ctx context.Context, ifname string) ([]step, error) {
	var done []step
	for _, p := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := c.run(ctx, &done, step{
			do:   []string{"route", "-n", "add", "-inet", p, "-interface", ifname},
			undo: []string{"route", "-n", "delete", "-inet", p, "-interface", ifname},
		}); err != nil {
			return done, err
		}
	}
	for _, p := range []string{"::/1", "8000::/1"} {
		err := c.run(ctx, &done, step{
			do:   []string{"route", "-n", "add", "-inet6", p, "-interface", ifname},
			undo: []string{"route", "-n", "delete", "-inet6", p, "-interface", ifname},
		})
		if err == nil {
			continue
		}
		if err2 := c.run(ctx, &done, step{
			do:   []string{"route", "-n", "add", "-inet6", p, "::1", "-reject"},
			undo: []string{"route", "-n", "delete", "-inet6", p, "::1"},
		}); err2 != nil {
			return done, errors.Join(err, err2)
		}
	}
	st := c.state(ifname)
	if !st.addr.IsValid() {
		return done, nil // no Up (tests of the routes alone): no primary service
	}
	c.removePrimaryOrphans(ctx, ifname)
	a := st.addr.Addr().String()
	key := primaryKey(ifname)
	in := fmt.Sprintf("d.init\nd.add Addresses * %s\nd.add SubnetMasks * 255.255.255.255\n"+
		"d.add InterfaceName %s\nd.add Router %s\nd.add OverridePrimary # 1\nset %s\n", a, ifname, a, key)
	if err := c.run(ctx, &done, step{
		do: []string{"scutil"}, in: []byte(in),
		undo: []string{"scutil"}, undoIn: []byte("remove " + key + "\n"),
	}); err != nil {
		return done, err
	}
	return done, nil
}

// primaryPrefix is the configd service of a macOS exit node client; the
// same service id as dnscfg's DNS through the exit (scutilDefaultPrefix).
const primaryPrefix = "State:/Network/Service/relnetexit-"

func primaryKey(ifname string) string { return primaryPrefix + ifname + "/IPv4" }

// removePrimaryOrphans removes the primary-service keys of utuns that no
// longer exist (an agent killed with the exit on). Best effort.
func (c *configurator) removePrimaryOrphans(ctx context.Context, ifname string) {
	out, err := c.r.RunInput(ctx, []byte("list "+primaryPrefix+"[^/]+/IPv4\n"), "scutil")
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(out), "\n") {
		i := strings.Index(l, primaryPrefix)
		if i < 0 {
			continue
		}
		ifc, ok := strings.CutSuffix(strings.TrimSpace(l[i+len(primaryPrefix):]), "/IPv4")
		if !ok || ifc == ifname || execx.CheckIfname(ifc) != nil {
			continue
		}
		if _, err := net.InterfaceByName(ifc); err == nil {
			continue
		}
		_, _ = c.r.RunInput(ctx, []byte("remove "+primaryKey(ifc)+"\n"), "scutil")
	}
}

// KernelWireGuard wraps the Configurator of a kernel WireGuard interface
// (Linux): SetExit also sets the interface's fwmark (`wg set <if> fwmark`)
// before the policy routing goes on and clears it after it goes off, so
// WireGuard's own UDP keeps the main table. `wg setconf` (the kernel
// backend's first Apply and every key rotation) resets the fwmark: the
// device calls Reapply right after it.
func KernelWireGuard(c Configurator, r execx.Runner) *KernelWG {
	return &KernelWG{Configurator: c, r: r, marks: map[string]uint32{}}
}

// KernelWG is KernelWireGuard's Configurator.
type KernelWG struct {
	Configurator
	r     execx.Runner
	mu    sync.Mutex
	marks map[string]uint32 // fwmark in force per interface
}

func (k *KernelWG) SetExit(ctx context.Context, ifname string, on bool, mark uint32) error {
	if err := execx.CheckIfname(ifname); err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	if !on {
		err := k.Configurator.SetExit(ctx, ifname, false, mark)
		return errors.Join(err, k.fwmark(ctx, ifname, 0))
	}
	if mark == 0 {
		return errors.New("netcfg: exit node routing needs a non-zero mark")
	}
	if err := k.fwmark(ctx, ifname, mark); err != nil {
		return err
	}
	if err := k.Configurator.SetExit(ctx, ifname, true, mark); err != nil {
		return errors.Join(err, k.fwmark(ctx, ifname, 0))
	}
	return nil
}

// Reapply sets ifname's fwmark again if the exit node is on (nothing
// otherwise): call it after `wg setconf`.
func (k *KernelWG) Reapply(ctx context.Context, ifname string) error {
	k.mu.Lock()
	m := k.marks[ifname]
	k.mu.Unlock()
	if m == 0 {
		return nil
	}
	return k.fwmark(ctx, ifname, m)
}

func (k *KernelWG) fwmark(ctx context.Context, ifname string, mark uint32) error {
	v := "0"
	if mark != 0 {
		v = fmt.Sprintf("0x%x", mark)
	}
	if out, err := k.r.Run(ctx, "wg", "set", ifname, "fwmark", v); err != nil && !(mark == 0 && gone(out)) {
		return fmt.Errorf("netcfg: wireguard fwmark: %w", err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if mark == 0 {
		delete(k.marks, ifname)
	} else {
		k.marks[ifname] = mark
	}
	return nil
}

// WithoutExit wraps a Configurator whose WireGuard socket cannot be kept
// off the tunnel (userspace WireGuard without relnet's NAT traversal Bind,
// which is the socket sockopt.Bypass reaches): SetExit(on) fails with why,
// so the agent never loops its own traffic through the exit node.
func WithoutExit(c Configurator, why error) Configurator {
	return &withoutExit{Configurator: c, why: why}
}

type withoutExit struct {
	Configurator
	why error
}

func (w *withoutExit) SetExit(ctx context.Context, ifname string, on bool, mark uint32) error {
	if on {
		return w.why
	}
	return w.Configurator.SetExit(ctx, ifname, false, mark)
}

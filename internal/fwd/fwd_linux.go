package fwd

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"relnet/internal/execx"
	"relnet/internal/via"
)

// stateDir keeps the value ip_forward had before Up, so a run after a crash
// restores the real original instead of the 1 the crashed run left. It is
// on tmpfs: cleared at boot, like the sysctl. Best effort (not writable =
// no crash recovery); tests point it elsewhere.
var stateDir = "/run/relnet"

const (
	sysctlKey  = "net.ipv4.ip_forward"
	sysctlKey6 = "net.ipv6.conf.all.forwarding"
	cmdTime    = 10 * time.Second
)

// New implements NewFunc: IPv4 forwarding through sysctl and masquerade
// through an nftables table "relnet_nat_<ifname>" (ip family; the filter's
// table is inet). Linux only: elsewhere the sysctl does not exist and Up
// fails (only Linux routes in M5, Q15).
//
// M6 (UpWith with IPv6; docs/PROTOCOL-M6.md §7, SP7): also IPv6
// forwarding (net.ipv6.conf.all.forwarding, saved and restored like
// ip_forward), accept_ra=2 on the uplink when it was 1 (with forwarding on
// and accept_ra=1 the kernel ignores router advertisements: the exit would
// lose its IPv6 default route and SLAAC address within ~25 s, H19) set
// before forwarding goes on and restored after it goes off, and NAT66: a
// masquerade of what leaves ifname in an "ip6 relnet_nat6_<ifname>" table
// (always with IPv6: the mesh's unique local addresses cannot reach the
// Internet otherwise, Q27).
//
// M8 (docs/PROTOCOL-M8.md §7, §8.6): Forward6 forwards IPv6 without needing
// an uplink (an office with unique local addresses only, H30), NAT66 is
// split by the IPv6 routes like the IPv4 masquerade (H29), and SetVia adds
// the rules of the 4via6 translator's interface in a table of their own,
// "inet relnet_via_<ifname>". SetVia also turns IPv6 forwarding on when
// UpWith did not (a router with IPv4 routes only): the kernel would not
// pass the mesh on to the translator. That opens nothing: the filter's
// forward chain is there already.
func New(x execx.Runner) Forwarder { return &forwarder{x: x} }

var _ ForwarderV4 = (*forwarder)(nil)

type forwarder struct {
	mu     sync.Mutex
	x      execx.Runner
	up     bool
	ifname string
	snat   bool
	prev   string // ip_forward before Up: "0" or "1"
	// M6, IPv6 (UpWith): v6 while any of it is on.
	v6     bool
	prev6  string // all.forwarding before Up ("1" = nothing to restore)
	uplink string
	prevRA string // the uplink's accept_ra before Up ("" = untouched)
	nat6   bool
	// M7: the IPv4 subnet routes (Config.Routes, canonical, no nesting)
	// and whether traffic towards them is masqueraded too (SNATRoutes).
	// snat is "the NAT table is loaded"; snatAll is Config.SNAT.
	routes     []netip.Prefix
	snatAll    bool
	snatRoutes bool
	// M8: the IPv6 routes; exit6 is Config.IPv6 (NAT66 towards the
	// Internet); via the translator's interface ("" = none).
	routes6 []netip.Prefix
	exit6   bool
	via     string
	// fwd6Via: SetVia turned IPv6 forwarding on, for the translator alone
	// (v6 is false: no NAT66, no exit).
	fwd6Via bool
	// The chain in iptables / ip6tables is loaded (firewall_linux.go).
	fw4, fw6 bool
	warning  string
}

func natTable(ifname string) string {
	return "relnet_nat_" + strings.Map(func(r rune) rune {
		if r == '.' || r == '-' {
			return '_'
		}
		return r
	}, ifname)
}

func natTable6(ifname string) string {
	return "relnet_nat6_" + strings.TrimPrefix(natTable(ifname), "relnet_nat_")
}

func viaTableName(ifname string) string {
	return "relnet_via_" + strings.TrimPrefix(natTable(ifname), "relnet_nat_")
}

func statePath(ifname string) string  { return filepath.Join(stateDir, "ip_forward."+ifname) }
func statePath6(ifname string) string { return filepath.Join(stateDir, "ip6_forward."+ifname) }
func statePathRA(ifname string) string {
	return filepath.Join(stateDir, "accept_ra."+ifname)
}

// raKey is the accept_ra sysctl of an interface (dots in names are
// slashes in sysctl keys: eth0.10 → net.ipv6.conf.eth0/10.accept_ra).
func raKey(ifname string) string {
	return "net.ipv6.conf." + strings.ReplaceAll(ifname, ".", "/") + ".accept_ra"
}

func (f *forwarder) Up(ctx context.Context, ifname string, snat bool) error {
	return f.UpWith(ctx, Config{Ifname: ifname, SNAT: snat})
}

// UpWith is Up with the M6 options: c.IPv6 adds IPv6 forwarding, accept_ra
// on the uplink (c.Uplink, or the interface of the IPv6 default route) and
// NAT66. A failure undoes what was done. Uplink without IPv6 is unused
// (the IPv4 masquerade covers every interface but ifname). M8: c.Forward6
// alone is the same without the Internet's NAT66, and an uplink is only
// looked after if there is one.
func (f *forwarder) UpWith(ctx context.Context, c Config) (err error) {
	if err := execx.CheckIfname(c.Ifname); err != nil {
		return fmt.Errorf("fwd: %w", err)
	}
	if c.Uplink != "" {
		if err := execx.CheckIfname(c.Uplink); err != nil {
			return fmt.Errorf("fwd: uplink: %w", err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.up {
		return fmt.Errorf("fwd: forwarding is already on for %s", f.ifname)
	}
	f.routes, f.snatAll, f.snatRoutes = familyRoutes(c.Routes, false), c.SNAT, c.SNATRoutes
	f.routes6, f.exit6, f.via = familyRoutes(c.Routes, true), c.IPv6, ""
	if err := f.up4(ctx, c.Ifname, f.natWanted()); err != nil {
		f.routes, f.routes6 = nil, nil
		return err
	}
	if c.IPv6 || c.Forward6 {
		if err := f.up6(ctx, c.Ifname, c.Uplink); err != nil {
			dctx, cancel := context.WithTimeout(context.Background(), cmdTime)
			defer cancel()
			_ = f.down(dctx)
			return err
		}
	}
	f.syncFirewall(ctx)
	return nil
}

// readBool reads a 0/1 sysctl.
func (f *forwarder) readBool(ctx context.Context, key string) (string, error) {
	out, err := f.x.Run(ctx, "sysctl", "-n", key)
	if err != nil {
		return "", fmt.Errorf("fwd: reading %s: %w", key, err)
	}
	v := strings.TrimSpace(string(out))
	if v != "0" && v != "1" {
		return "", fmt.Errorf("fwd: unexpected %s value %q", key, v)
	}
	return v, nil
}

// saved is the value a crashed run saved in path, or v.
func saved(path, v string) string {
	if b, err := os.ReadFile(path); err == nil {
		if s := strings.TrimSpace(string(b)); s == "0" || s == "1" {
			return s
		}
	}
	return v
}

func save(path, v string) {
	if os.MkdirAll(stateDir, 0o700) == nil {
		_ = os.WriteFile(path, []byte(v+"\n"), 0o600)
	}
}

// natWanted reports whether the IPv4 NAT table has any rule (M7): with
// no routes, SNAT alone (M6); with routes, the masquerade towards
// everything else (the exit's Internet) follows SNAT and the one towards
// the routes SNATRoutes.
func (f *forwarder) natWanted() bool {
	return f.snatAll || (len(f.routes) > 0 && f.snatRoutes)
}

// nat6Wanted is natWanted for NAT66 (M8): the exit's Internet always, the
// IPv6 routes with SNATRoutes; nothing without IPv6 forwarding.
func (f *forwarder) nat6Wanted() bool {
	return f.v6 && (f.exit6 || (len(f.routes6) > 0 && f.snatRoutes))
}

// familyRoutes are the IPv4 (or IPv6) prefixes of rs, canonical, sorted and
// without one inside another (nft rejects overlapping intervals in a set).
// A default route is the exit's, which always masquerades: never a route.
func familyRoutes(rs []netip.Prefix, v6 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range rs {
		if r.IsValid() && r.Addr().Is6() == v6 && r.Bits() > 0 {
			out = append(out, r.Masked())
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var merged []netip.Prefix
	for _, p := range out {
		if n := len(merged); n > 0 && merged[n-1].Contains(p.Addr()) {
			continue
		}
		merged = append(merged, p)
	}
	return merged
}

func (f *forwarder) up4(ctx context.Context, ifname string, snat bool) (err error) {
	prev, err := f.readBool(ctx, sysctlKey)
	if err != nil {
		return err
	}
	// A previous run that crashed left forwarding on: its saved value is
	// the real original.
	prev = saved(statePath(ifname), prev)
	if snat {
		if err := f.masquerade(ctx, ifname); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				uctx, cancel := context.WithTimeout(context.Background(), cmdTime)
				defer cancel()
				_ = f.unmasquerade(uctx, ifname)
			}
		}()
	}
	save(statePath(ifname), prev)
	if prev != "1" {
		if _, err := f.x.Run(ctx, "sysctl", "-w", sysctlKey+"=1"); err != nil {
			_ = os.Remove(statePath(ifname))
			return fmt.Errorf("fwd: enabling %s: %w", sysctlKey, err)
		}
	}
	f.up, f.ifname, f.snat, f.prev = true, ifname, snat, prev
	return nil
}

// up6 runs after up4 (f.up): every step is recorded as it succeeds, so
// down undoes exactly what was done.
func (f *forwarder) up6(ctx context.Context, ifname, uplink string) error {
	f.v6, f.prev6 = true, "1"
	if uplink == "" {
		var err error
		// M8: only an exit node needs one (Q11).
		if uplink, err = f.defaultUplink6(ctx); err != nil && (f.exit6 || !errors.Is(err, errNoUplink6)) {
			return err
		}
	}
	if uplink != "" {
		if err := f.acceptRA(ctx, ifname, uplink); err != nil {
			return err
		}
	}
	if f.nat6Wanted() {
		if err := f.masquerade6(ctx, ifname); err != nil {
			return err
		}
		f.nat6 = true
	}
	return f.forwarding6(ctx, ifname)
}

// forwarding6 turns net.ipv6.conf.all.forwarding on and records its
// original value.
func (f *forwarder) forwarding6(ctx context.Context, ifname string) error {
	prev, err := f.readBool(ctx, sysctlKey6)
	if err != nil {
		return err
	}
	prev = saved(statePath6(ifname), prev)
	save(statePath6(ifname), prev)
	if prev != "1" {
		if _, err := f.x.Run(ctx, "sysctl", "-w", sysctlKey6+"=1"); err != nil {
			_ = os.Remove(statePath6(ifname))
			return fmt.Errorf("fwd: enabling %s: %w", sysctlKey6, err)
		}
	}
	f.prev6 = prev
	return nil
}

// via6On turns IPv6 forwarding on for the translator alone, as up6 without
// NAT66: an uplink is looked after if there is one.
func (f *forwarder) via6On(ctx context.Context) error {
	uplink, err := f.defaultUplink6(ctx)
	if err != nil && !errors.Is(err, errNoUplink6) {
		return err
	}
	f.fwd6Via, f.prev6 = true, "1"
	if uplink != "" {
		err = f.acceptRA(ctx, f.ifname, uplink)
	} else {
		err = nil
	}
	if err == nil {
		err = f.forwarding6(ctx, f.ifname)
	}
	if err != nil {
		uctx, cancel := context.WithTimeout(context.Background(), cmdTime)
		defer cancel()
		return errors.Join(err, f.via6Off(uctx))
	}
	return nil
}

// via6Off undoes via6On; what fails is left for the next call.
func (f *forwarder) via6Off(ctx context.Context) error {
	if !f.fwd6Via {
		return nil
	}
	if err := f.restore6(ctx); err != nil {
		return err
	}
	_ = os.Remove(statePath6(f.ifname))
	_ = os.Remove(statePathRA(f.ifname))
	f.fwd6Via = false
	return nil
}

// restore6 puts IPv6 forwarding back and then accept_ra; each is marked
// done as it succeeds.
func (f *forwarder) restore6(ctx context.Context) error {
	if f.prev6 != "1" {
		if _, err := f.x.Run(ctx, "sysctl", "-w", sysctlKey6+"="+f.prev6); err != nil {
			return fmt.Errorf("fwd: restoring %s=%s: %w", sysctlKey6, f.prev6, err)
		}
		f.prev6 = "1"
	}
	if f.prevRA != "" {
		if _, err := f.x.Run(ctx, "sysctl", "-w", raKey(f.uplink)+"="+f.prevRA); err != nil {
			return fmt.Errorf("fwd: restoring %s=%s: %w", raKey(f.uplink), f.prevRA, err)
		}
		f.prevRA = ""
	}
	return nil
}

// adopt6 takes over what a crashed run left of IPv6 in a run that never
// turned it on (its site or IPv6 routes are gone): Down restores it.
func (f *forwarder) adopt6() {
	f.prev6 = saved(statePath6(f.ifname), "1")
	if b, err := os.ReadFile(statePathRA(f.ifname)); err == nil {
		if u, v, ok := strings.Cut(strings.TrimSpace(string(b)), " "); ok && v == "1" && execx.CheckIfname(u) == nil {
			f.uplink, f.prevRA = u, v
		}
	}
}

// acceptRA keeps the uplink's router advertisements working; before
// forwarding goes on, which with accept_ra=1 drops them (H19).
func (f *forwarder) acceptRA(ctx context.Context, ifname, uplink string) error {
	f.uplink = uplink
	key := raKey(uplink)
	out, err := f.x.Run(ctx, "sysctl", "-n", key)
	if err != nil {
		return fmt.Errorf("fwd: reading %s: %w", key, err)
	}
	ra := strings.TrimSpace(string(out))
	if b, rerr := os.ReadFile(statePathRA(ifname)); rerr == nil { // a crashed run's original
		if u, v, ok := strings.Cut(strings.TrimSpace(string(b)), " "); ok && u == uplink && v == "1" && ra == "2" {
			ra = "1"
		}
	}
	if ra == "1" {
		save(statePathRA(ifname), uplink+" 1")
		if _, err := f.x.Run(ctx, "sysctl", "-w", key+"=2"); err != nil {
			_ = os.Remove(statePathRA(ifname))
			return fmt.Errorf("fwd: setting %s=2: %w", key, err)
		}
		f.prevRA = "1"
	}
	return nil
}

var errNoUplink6 = errors.New("fwd: no IPv6 default route: an IPv6 exit node needs one (its uplink)")

// defaultUplink6 is the interface of the IPv6 default route.
func (f *forwarder) defaultUplink6(ctx context.Context) (string, error) {
	out, err := f.x.Run(ctx, "ip", "-6", "route", "show", "default")
	if err != nil {
		return "", fmt.Errorf("fwd: reading the IPv6 default route: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" && execx.CheckIfname(fields[i+1]) == nil {
				return fields[i+1], nil
			}
		}
	}
	return "", errNoUplink6
}

// masquerade loads the NAT table in one nft transaction (the argv is one
// batch), replacing a table a crashed run left behind (or the previous one:
// SetRoutes). M6: everything ifname sends elsewhere is masqueraded. M7,
// with routes (docs/PROTOCOL-M7.md §4.2, SP2): the set @routes splits it,
// "ip daddr != @routes" (the exit's Internet, always with SNAT) and "ip
// daddr @routes" (the subnet routes, only with SNATRoutes).
func (f *forwarder) masquerade(ctx context.Context, ifname string) error {
	t := natTable(ifname)
	base := fmt.Sprintf("add rule ip %s postrouting iifname %q oifname != %q", t, ifname, ifname)
	cmds := []string{
		"add table ip " + t,
		"delete table ip " + t,
		"add table ip " + t,
		"add chain ip " + t + " postrouting { type nat hook postrouting priority srcnat; policy accept; }",
	}
	if len(f.routes) == 0 {
		cmds = append(cmds, base+" masquerade")
	} else {
		el := make([]string, len(f.routes))
		for i, r := range f.routes {
			el[i] = r.String()
		}
		cmds = append(cmds, "add set ip "+t+" routes { type ipv4_addr; flags interval; elements = { "+strings.Join(el, ", ")+" }; }")
		if f.snatAll {
			cmds = append(cmds, base+" ip daddr != @routes masquerade")
		}
		if f.snatRoutes {
			cmds = append(cmds, base+" ip daddr @routes masquerade")
		}
	}
	if _, err := f.x.Run(ctx, "nft", strings.Join(cmds, "; ")); err != nil {
		return fmt.Errorf("fwd: masquerade needs nftables (nft): %w", err)
	}
	return nil
}

// masquerade6 is masquerade for IPv6 (NAT66). M8: split by @routes6 in the
// same way; the first rule is the exit's, and only an exit's. What goes to
// the translator (SetVia) is never masqueraded: it needs the mesh source.
func (f *forwarder) masquerade6(ctx context.Context, ifname string) error {
	t := natTable6(ifname)
	out := fmt.Sprintf("%q", ifname)
	if f.via != "" {
		out = fmt.Sprintf("{ %q, %q }", ifname, f.via)
	}
	base := fmt.Sprintf("add rule ip6 %s postrouting iifname %q oifname != %s", t, ifname, out)
	cmds := []string{
		"add table ip6 " + t,
		"delete table ip6 " + t,
		"add table ip6 " + t,
		"add chain ip6 " + t + " postrouting { type nat hook postrouting priority srcnat; policy accept; }",
	}
	if len(f.routes6) == 0 {
		cmds = append(cmds, base+" masquerade")
	} else {
		el := make([]string, len(f.routes6))
		for i, r := range f.routes6 {
			el[i] = r.String()
		}
		cmds = append(cmds, "add set ip6 "+t+" routes6 { type ipv6_addr; flags interval; elements = { "+strings.Join(el, ", ")+" }; }")
		if f.exit6 {
			cmds = append(cmds, base+" ip6 daddr != @routes6 masquerade")
		}
		if f.snatRoutes {
			cmds = append(cmds, base+" ip6 daddr @routes6 masquerade")
		}
	}
	if _, err := f.x.Run(ctx, "nft", strings.Join(cmds, "; ")); err != nil {
		return fmt.Errorf("fwd: NAT66 needs nftables (nft): %w", err)
	}
	return nil
}

func (f *forwarder) unmasquerade6(ctx context.Context) error {
	if _, err := f.x.Run(ctx, "nft", "delete", "table", "ip6", natTable6(f.ifname)); err != nil {
		return fmt.Errorf("fwd: removing NAT66: %w", err)
	}
	return nil
}

// loadVia loads the translator's table (docs/PROTOCOL-M8.md §8.6). The ACL
// was already applied, in IPv6, on the way into the translator; this table
// only routes and hides:
//
//   - the LAN's answers go back into the translator and not into the mesh
//     interface: connections out of it carry via.Mark, which policy routing
//     (via.Open) sends to via.Table;
//   - what leaves it is masqueraded, whatever SNATRoutes says (Q12);
//   - IPv6 enters it only from the mesh interface, the one the filter
//     guards: a LAN host cannot use it with a forged mesh source;
//   - nothing it emits reaches this host itself: a peer never gets to the
//     router's own services through a route (M5, ForwardConfig.Local).
func (f *forwarder) loadVia(ctx context.Context, tun string) error {
	t := viaTableName(f.ifname)
	rule := "add rule inet " + t + " "
	chain := "add chain inet " + t + " "
	script := strings.Join([]string{
		"add table inet " + t,
		"delete table inet " + t,
		"add table inet " + t,
		chain + "prerouting { type filter hook prerouting priority mangle; policy accept; }",
		rule + fmt.Sprintf("prerouting meta nfproto ipv4 iifname %q ct mark set %#x", tun, via.Mark),
		rule + fmt.Sprintf("prerouting meta nfproto ipv4 ct mark %#x meta mark set ct mark", via.Mark),
		chain + "input { type filter hook input priority filter; policy accept; }",
		rule + fmt.Sprintf("input meta nfproto ipv4 iifname %q drop", tun),
		chain + "forward { type filter hook forward priority filter; policy accept; }",
		rule + fmt.Sprintf("forward meta nfproto ipv6 oifname %q iifname != %q drop", tun, f.ifname),
		chain + "postrouting { type nat hook postrouting priority srcnat; policy accept; }",
		rule + fmt.Sprintf("postrouting meta nfproto ipv4 iifname %q oifname != %q masquerade", tun, tun),
	}, "; ")
	if _, err := f.x.Run(ctx, "nft", script); err != nil {
		return fmt.Errorf("fwd: 4via6 needs nftables (nft): %w", err)
	}
	return nil
}

func (f *forwarder) unloadVia(ctx context.Context) error {
	if _, err := f.x.Run(ctx, "nft", "delete", "table", "inet", viaTableName(f.ifname)); err != nil {
		return fmt.Errorf("fwd: removing the 4via6 rules: %w", err)
	}
	return nil
}

// SetVia implements ForwarderV4. On: the rules, then NAT66 skips it, then
// IPv6 forwarding if it was off. Off: the other way round. On error a
// translator that could not be set up has no rules at all, and one that
// could not be removed keeps what is left for the next call.
func (f *forwarder) SetVia(ctx context.Context, tun string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return errors.New("fwd: SetVia: forwarding is off")
	}
	if tun == "" {
		return f.viaOff(ctx)
	}
	if tun == f.via && (f.v6 || f.fwd6Via) {
		return nil
	}
	if err := execx.CheckIfname(tun); err != nil {
		return fmt.Errorf("fwd: SetVia: %w", err)
	}
	if tun == f.ifname {
		return fmt.Errorf("fwd: SetVia: %s is the mesh interface", tun)
	}
	if err := f.loadVia(ctx, tun); err != nil {
		return err
	}
	f.via = tun
	var err error
	if f.nat6 {
		err = f.masquerade6(ctx, f.ifname)
	}
	if err == nil && !f.v6 && !f.fwd6Via {
		err = f.via6On(ctx)
	}
	if err != nil {
		uctx, cancel := context.WithTimeout(context.Background(), cmdTime)
		defer cancel()
		if uerr := f.unloadVia(uctx); uerr != nil {
			return errors.Join(err, uerr) // f.via stays: Down or SetVia("") removes it
		}
		f.via = ""
		return err
	}
	f.syncFirewall(ctx)
	return nil
}

func (f *forwarder) viaOff(ctx context.Context) error {
	if err := f.via6Off(ctx); err != nil {
		return err // its rules stay while anything is forwarded for it
	}
	if f.via == "" {
		return nil
	}
	if err := f.unloadVia(ctx); err != nil {
		return err
	}
	f.via = ""
	f.syncFirewall(ctx)
	if f.nat6 {
		return f.masquerade6(ctx, f.ifname)
	}
	return nil
}

func (f *forwarder) unmasquerade(ctx context.Context, ifname string) error {
	if _, err := f.x.Run(ctx, "nft", "delete", "table", "ip", natTable(ifname)); err != nil {
		return fmt.Errorf("fwd: removing masquerade: %w", err)
	}
	return nil
}

// Down restores ip_forward first and then removes the masquerade: the
// filter's forward chain, still in place, guards in between. IPv6 the
// same way: forwarding, then accept_ra, then NAT66.
func (f *forwarder) Down(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.down(ctx)
}

func (f *forwarder) down(ctx context.Context) error {
	if !f.up {
		return nil
	}
	// Each step is marked done as it succeeds: a retried Down only redoes
	// what failed.
	var errs []error
	if f.prev != "1" {
		if _, err := f.x.Run(ctx, "sysctl", "-w", sysctlKey+"="+f.prev); err != nil {
			errs = append(errs, fmt.Errorf("fwd: restoring %s=%s: %w", sysctlKey, f.prev, err))
		} else {
			f.prev = "1"
		}
	}
	if !f.v6 && !f.fwd6Via {
		f.adopt6()
	}
	if err := f.restore6(ctx); err != nil {
		errs = append(errs, err)
	}
	for _, t := range []struct {
		tool string
		on   *bool
	}{{"iptables", &f.fw4}, {"ip6tables", &f.fw6}} {
		if !*t.on {
			continue
		}
		if err := f.firewallOff(ctx, t.tool); err != nil {
			errs = append(errs, err)
		} else {
			*t.on = false
		}
	}
	if f.nat6 {
		if err := f.unmasquerade6(ctx); err != nil {
			errs = append(errs, err)
		} else {
			f.nat6 = false
		}
	}
	if f.via != "" { // M8: after forwarding, which it guards
		if err := f.unloadVia(ctx); err != nil {
			errs = append(errs, err)
		} else {
			f.via = ""
		}
	}
	if f.snat {
		if err := f.unmasquerade(ctx, f.ifname); err != nil {
			errs = append(errs, err)
		} else {
			f.snat = false
		}
	}
	if len(errs) == 0 {
		_ = os.Remove(statePath(f.ifname))
		_ = os.Remove(statePath6(f.ifname))
		_ = os.Remove(statePathRA(f.ifname))
		f.up, f.v6, f.fwd6Via = false, false, false
		f.routes, f.snatAll, f.snatRoutes = nil, false, false
		f.routes6, f.exit6 = nil, false
	}
	return errors.Join(errs...)
}

// SetRoutes (M7) replaces Config.Routes of a running forwarder (its
// approved routes changed): the NAT table is loaded again in one
// transaction (NAT bindings live in conntrack and survive it), or removed
// if no rule is left. M8: each family has its own table; on error the one
// that failed keeps its old table and routes, and the next call retries it.
func (f *forwarder) SetRoutes(ctx context.Context, routes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return errors.New("fwd: SetRoutes: forwarding is off")
	}
	set := func(cur *[]netip.Prefix, v6 bool, loaded *bool, wanted func() bool, load, unload func() error) error {
		old := *cur
		*cur = familyRoutes(routes, v6)
		if slices.Equal(old, *cur) {
			return nil
		}
		var err error
		switch {
		case wanted():
			err = load()
		case *loaded:
			err = unload()
		}
		if err != nil {
			*cur = old
			return err
		}
		*loaded = wanted()
		return nil
	}
	return errors.Join(
		set(&f.routes, false, &f.snat, f.natWanted,
			func() error { return f.masquerade(ctx, f.ifname) }, func() error { return f.unmasquerade(ctx, f.ifname) }),
		set(&f.routes6, true, &f.nat6, f.nat6Wanted,
			func() error { return f.masquerade6(ctx, f.ifname) }, func() error { return f.unmasquerade6(ctx) }))
}

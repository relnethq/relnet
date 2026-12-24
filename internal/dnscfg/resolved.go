package dnscfg

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"relnet/internal/execx"
)

// Linux: systemd-resolved, per interface (PROTOCOL-M4 §1.3; checked in
// SP2): `resolvectl dns <if> <ip>[:port]`, `resolvectl domain <if> ~<d>...`
// (routing-only domains) and `resolvectl default-route <if> false`, undone
// with `resolvectl revert <if>` (resolved also drops it with the link).
// M6 Settings.Default (DNS through the exit node, PROTOCOL-M6 5.3 [SP5]):
// the routing domain "~." and `default-route <if> true`, so every query
// goes to the link (0 out of the physical one); the other domains still
// win by the longest match.

// minPortVersion is the first systemd whose resolvectl takes ip:port.
const minPortVersion = 246

// detectResolved returns ModeResolved if resolved runs and the system asks
// it, else ModeNone with the reason.
func detectResolved(r execx.Runner, root string) Configurator {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := r.Run(ctx, "resolvectl", "status"); err != nil {
		return &none{why: "systemd-resolved is not running (resolvectl status failed)"}
	}
	if !usesResolved(root) {
		return &none{why: "systemd-resolved is running but this system does not ask it " +
			"(/etc/resolv.conf does not point at 127.0.0.53 and nsswitch.conf has no \"resolve\")"}
	}
	return &resolved{r: r}
}

// usesResolved reports whether programs go through resolved: resolv.conf
// is (a link to) the stub file or names the stub address, or nsswitch.conf
// sends hosts lookups to nss-resolve. A resolv.conf in "uplink" mode
// (/run/systemd/resolve/resolv.conf, the real upstream servers) bypasses
// resolved, so it does not count.
func usesResolved(root string) bool {
	rc := filepath.Join(root, "etc", "resolv.conf")
	if t, err := os.Readlink(rc); err == nil && filepath.Base(t) == "stub-resolv.conf" {
		return true
	}
	if b, err := os.ReadFile(rc); err == nil {
		for _, l := range lines(b) {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == "nameserver" && (f[1] == "127.0.0.53" || f[1] == "127.0.0.54") {
				return true
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "etc", "nsswitch.conf")); err == nil {
		for _, l := range lines(b) {
			f := strings.Fields(l)
			if len(f) > 0 && f[0] == "hosts:" && slices.ContainsFunc(f[1:], func(s string) bool { return strings.HasPrefix(s, "resolve") }) {
				return true
			}
		}
	}
	return false
}

// lines splits b into lines without comments.
func lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l, _, _ := strings.Cut(sc.Text(), "#")
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

type resolved struct {
	r execx.Runner

	mu      sync.Mutex
	version int       // systemd version (0 = not asked yet)
	applied *Settings // what is on the link (nil = nothing)
	warning string
}

func (*resolved) Mode() string { return ModeResolved }

// Set configures s.Iface. A domain another link already routes (another
// relnet agent with the same suffix, PROTOCOL-M4 Q8) is left out and
// reported by Warning; calling Set again takes it once that link lets go.
// Nothing runs when the outcome is what is already applied.
func (c *resolved) Set(ctx context.Context, s Settings) error {
	s, err := checkSettings(s)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.Server.Port() != 53 {
		if err := c.checkPortSupport(ctx); err != nil {
			return err
		}
	}
	mine := []string{s.Iface}
	if c.applied != nil {
		mine = append(mine, c.applied.Iface)
	}
	taken, searchers, err := c.otherLinks(ctx, mine)
	if err != nil {
		return err
	}
	want := s
	want.Domains, want.Search = nil, nil
	var skipped []string
	for _, d := range s.Domains {
		// A domain we already route stays ours even if another link adds
		// it later (two agents racing must not keep swapping it).
		held := c.applied != nil && c.applied.Iface == s.Iface && slices.Contains(c.applied.Domains, d)
		if l, ok := taken[d]; ok && !held {
			skipped = append(skipped, fmt.Sprintf("%s (routed to %s)", d, l))
			continue
		}
		want.Domains = append(want.Domains, d)
	}
	var warns []string
	if len(skipped) > 0 {
		warns = append(warns, fmt.Sprintf("left %s alone: another link already routes it, probably another relnet agent with the same suffix; "+
			"it is taken over when that link lets it go", strings.Join(skipped, ", ")))
	}
	// Short names (M5, Q10): only the first relnet network on the machine
	// gets them (resolved cannot order search domains across links, SP9),
	// and only for a domain this link routes. Once ours, kept.
	if len(s.Search) > 0 {
		held := c.applied != nil && c.applied.Iface == s.Iface && len(c.applied.Search) > 0
		if len(searchers) > 0 && !held {
			if searchers, err = c.meshLinks(ctx, searchers); err != nil {
				return err
			}
		}
		if len(searchers) > 0 && !held {
			warns = append(warns, fmt.Sprintf("short names left off: %s already has them (another relnet network); "+
				"only the first network on a machine gets short names", strings.Join(searchers, ", ")))
		} else {
			for _, d := range s.Search {
				if slices.Contains(want.Domains, d) {
					want.Search = append(want.Search, d)
				}
			}
		}
	}
	c.warning = strings.Join(warns, "; ")

	if c.applied != nil && sameSettings(*c.applied, want) {
		return nil
	}
	// A change of search domains starts from a reverted link: changing
	// only the domains leaves resolved's stub resolv.conf with the old
	// search line (SP9).
	searchChanged := c.applied != nil && !slices.Equal(c.applied.Search, want.Search)
	empty := len(want.Domains) == 0 && !want.Default
	if c.applied != nil && (c.applied.Iface != want.Iface || empty || searchChanged) {
		if err := c.revert(ctx, c.applied.Iface); err != nil {
			return err
		}
		c.applied = nil
	}
	if empty {
		return nil
	}
	srv := want.Server.Addr().String()
	if want.Server.Port() != 53 {
		srv = want.Server.String()
	}
	dom := []string{"domain", want.Iface}
	for _, d := range want.Domains {
		dom = append(dom, "~"+d)
	}
	dom = append(dom, want.Search...) // without "~": search and route (SP9)
	defRoute := "false"
	if want.Default {
		dom = append(dom, "~.") // M6: every other name too (SP5)
		defRoute = "true"
	}
	for _, argv := range [][]string{
		{"dns", want.Iface, srv},
		dom,
		{"default-route", want.Iface, defRoute},
	} {
		if _, err := c.r.Run(ctx, "resolvectl", argv...); err != nil {
			// Do not leave half a configuration behind.
			_ = c.revert(ctx, want.Iface)
			c.applied = nil
			return fmt.Errorf("dnscfg: %w", err)
		}
	}
	c.applied = &want
	return nil
}

// Clear reverts the link. Idempotent: without anything applied it runs
// nothing.
func (c *resolved) Clear(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.warning = ""
	if c.applied == nil {
		return nil
	}
	if err := c.revert(ctx, c.applied.Iface); err != nil {
		return err
	}
	c.applied = nil
	return nil
}

func (c *resolved) Warning() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.warning
}

func (c *resolved) Domains() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.applied == nil {
		return nil
	}
	return slices.Clone(c.applied.Domains)
}

func (c *resolved) Search() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.applied == nil {
		return nil
	}
	return slices.Clone(c.applied.Search)
}

// revert drops resolved's settings for iface. A link that no longer exists
// has none left (SP2), so "No such device" is success.
func (c *resolved) revert(ctx context.Context, iface string) error {
	out, err := c.r.Run(ctx, "resolvectl", "revert", iface)
	if err != nil {
		if strings.Contains(string(out), "No such device") || strings.Contains(err.Error(), "No such device") {
			return nil
		}
		return fmt.Errorf("dnscfg: %w", err)
	}
	return nil
}

// otherLinks parses `resolvectl domain` ("Link 12 (relnet0): ~mesh
// ~lab.mesh") and returns each domain routed by a link not in mine, with
// that link's name, and the links not in mine with a search domain (one
// without "~"; resolved shows "~mesh mesh" as just "mesh").
func (c *resolved) otherLinks(ctx context.Context, mine []string) (taken map[string]string, searchers []string, err error) {
	out, err := c.r.Run(ctx, "resolvectl", "domain")
	if err != nil {
		return nil, nil, fmt.Errorf("dnscfg: %w", err)
	}
	taken = map[string]string{}
	for _, l := range lines(out) {
		if !strings.HasPrefix(l, "Link ") {
			continue
		}
		head, doms, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		open, cls := strings.Index(head, "("), strings.LastIndex(head, ")")
		if open < 0 || cls < open {
			continue
		}
		name := head[open+1 : cls]
		if slices.Contains(mine, name) {
			continue
		}
		search := false
		for _, d := range strings.Fields(doms) {
			search = search || !strings.HasPrefix(d, "~")
			d = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(d, "~"), "."))
			if _, dup := taken[d]; d != "" && !dup {
				taken[d] = name
			}
		}
		if search {
			searchers = append(searchers, name)
		}
	}
	return taken, searchers, nil
}

// meshLinks keeps the links of names whose DNS server (`resolvectl dns`:
// "Link 12 (relnet0): 100.64.0.1:5353") is in the mesh range 100.64.0.0/10:
// another relnet agent. A search domain from DHCP or a corporate VPN
// does not count.
func (c *resolved) meshLinks(ctx context.Context, names []string) ([]string, error) {
	out, err := c.r.Run(ctx, "resolvectl", "dns")
	if err != nil {
		return nil, fmt.Errorf("dnscfg: %w", err)
	}
	var mesh []string
	for _, l := range lines(out) {
		head, srvs, ok := strings.Cut(l, ":")
		open, cls := strings.Index(head, "("), strings.LastIndex(head, ")")
		if !ok || !strings.HasPrefix(l, "Link ") || open < 0 || cls < open {
			continue
		}
		name := head[open+1 : cls]
		if !slices.Contains(names, name) {
			continue
		}
		for _, f := range strings.Fields(srvs) {
			f, _, _ = strings.Cut(f, "#") // ip[:port][%ifindex][#server name]
			f, _, _ = strings.Cut(f, "%")
			a, err := netip.ParseAddr(f)
			if err != nil {
				ap, perr := netip.ParseAddrPort(f)
				if perr != nil {
					continue
				}
				a = ap.Addr()
			}
			if meshRange.Contains(a.Unmap()) {
				mesh = append(mesh, name)
				break
			}
		}
	}
	return mesh, nil
}

// meshRange is relnet's address range: a link whose DNS server is in it
// belongs to a relnet agent.
var meshRange = netip.MustParsePrefix("100.64.0.0/10")

// checkPortSupport fails on a systemd too old for ip:port (< 246).
func (c *resolved) checkPortSupport(ctx context.Context) error {
	if c.version == 0 {
		out, err := c.r.Run(ctx, "resolvectl", "--version")
		if err != nil {
			return fmt.Errorf("dnscfg: %w", err)
		}
		f := strings.Fields(string(out))
		if len(f) < 2 || f[0] != "systemd" {
			return fmt.Errorf("dnscfg: unexpected resolvectl --version output %q", firstLine(out))
		}
		v, err := strconv.Atoi(f[1])
		if err != nil {
			return fmt.Errorf("dnscfg: unexpected resolvectl --version output %q", firstLine(out))
		}
		c.version = v
	}
	if c.version < minPortVersion {
		return fmt.Errorf("dnscfg: systemd-resolved %d cannot use a DNS server on a port other than 53 (needs %d or later)",
			c.version, minPortVersion)
	}
	return nil
}

func firstLine(b []byte) string {
	l, _, _ := strings.Cut(string(b), "\n")
	return l
}

func sameSettings(a, b Settings) bool {
	return a.Iface == b.Iface && a.Server == b.Server && slices.Equal(a.Domains, b.Domains) && slices.Equal(a.Search, b.Search) &&
		a.Default == b.Default
}

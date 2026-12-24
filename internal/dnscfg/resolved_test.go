package dnscfg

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
	"testing"

	"relnet/internal/execx/fake"
)

var ctx = context.Background()

// fakeResolved is a tiny systemd-resolved behind execx/fake: per-link DNS
// servers and domains, shared by every Configurator built on its Runner
// (two agents on one machine).
type fakeResolved struct {
	mu      sync.Mutex
	version string
	links   map[string]*fakeLink // existing links, by name
	order   []string
	run     *fake.Runner
}

type fakeLink struct {
	dns, domains []string
	defRoute     bool
}

func newFakeResolved(links ...string) *fakeResolved {
	f := &fakeResolved{version: "systemd 257 (257.13-1~deb13u1)\n+PAM +AUDIT", links: map[string]*fakeLink{}}
	for _, l := range links {
		f.addLink(l)
	}
	f.run = &fake.Runner{Func: f.do}
	return f
}

func (f *fakeResolved) addLink(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.links[name] = &fakeLink{defRoute: true}
	f.order = append(f.order, name)
}

func (f *fakeResolved) delLink(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.links, name)
	f.order = slices.DeleteFunc(f.order, func(s string) bool { return s == name })
}

func (f *fakeResolved) link(name string) fakeLink {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l := f.links[name]; l != nil {
		return *l
	}
	return fakeLink{}
}

func (f *fakeResolved) do(c fake.Call) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.Name != "resolvectl" || len(c.Args) == 0 {
		return nil, fmt.Errorf("unexpected %s", c.Argv())
	}
	a := c.Args
	switch {
	case a[0] == "status" && len(a) == 1:
		return []byte("Global\n  resolv.conf mode: stub\n"), nil
	case a[0] == "--version":
		return []byte(f.version), nil
	case a[0] == "domain" && len(a) == 1:
		var b strings.Builder
		b.WriteString("Global:\n")
		for i, n := range f.order {
			fmt.Fprintf(&b, "Link %d (%s):", i+2, n)
			doms := f.links[n].domains
			for _, d := range doms {
				// Like resolved: "~mesh mesh" shows as "mesh".
				if strings.HasPrefix(d, "~") && slices.Contains(doms, d[1:]) {
					continue
				}
				b.WriteString(" " + d)
			}
			b.WriteString("\n")
		}
		return []byte(b.String()), nil
	case a[0] == "dns" && len(a) == 1:
		var b strings.Builder
		b.WriteString("Global:\n")
		for i, n := range f.order {
			fmt.Fprintf(&b, "Link %d (%s): %s\n", i+2, n, strings.Join(f.links[n].dns, " "))
		}
		return []byte(b.String()), nil
	}
	if len(a) < 2 {
		return nil, fmt.Errorf("unexpected %s", c.Argv())
	}
	l := f.links[a[1]]
	if l == nil {
		msg := fmt.Sprintf("Failed to resolve interface %q: No such device", a[1])
		return []byte(msg), errors.New("exit status 1")
	}
	switch a[0] {
	case "dns":
		l.dns = slices.Clone(a[2:])
	case "domain":
		l.domains = slices.Clone(a[2:])
	case "default-route":
		l.defRoute = a[2] == "true"
	case "revert":
		*l = fakeLink{defRoute: true}
	default:
		return nil, fmt.Errorf("unexpected %s", c.Argv())
	}
	return nil, nil
}

// stubRoot is a root whose /etc/resolv.conf links to resolved's stub file.
func stubRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	must(t, os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(root, "etc", "resolv.conf")))
	return root
}

func newLinux(t *testing.T, f *fakeResolved) Configurator {
	t.Helper()
	c, err := newFor("linux", f.run, stubRoot(t), nil)
	must(t, err)
	if c.Mode() != ModeResolved {
		t.Fatalf("mode %s: %s", c.Mode(), Warning(c))
	}
	return c
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func settings(iface, server string, doms ...string) Settings {
	return Settings{Iface: iface, Server: netip.MustParseAddrPort(server), Domains: doms}
}

func TestResolvedGoldenArgv(t *testing.T) {
	f := newFakeResolved("eth0", "relnet0")
	c := newLinux(t, f)
	f.run.Reset()
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh", "lab.mesh")))
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:53", "MESH", "lab.mesh", "mesh"))) // same after normalizing: no-op
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:5353", "mesh", "lab.mesh")))       // fallback port
	must(t, c.Clear(ctx))
	must(t, c.Clear(ctx)) // idempotent: nothing runs
	want := []string{
		"resolvectl domain",
		"resolvectl dns relnet0 100.64.0.1",
		"resolvectl domain relnet0 ~mesh ~lab.mesh",
		"resolvectl default-route relnet0 false",
		"resolvectl domain",
		"resolvectl --version",
		"resolvectl domain",
		"resolvectl dns relnet0 100.64.0.1:5353",
		"resolvectl domain relnet0 ~mesh ~lab.mesh",
		"resolvectl default-route relnet0 false",
		"resolvectl revert relnet0",
	}
	if got := f.run.Argvs(); !slices.Equal(got, want) {
		t.Fatalf("argv:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if l := f.link("relnet0"); l.dns != nil || l.domains != nil || !l.defRoute {
		t.Fatalf("link not reverted: %+v", l)
	}
}

func searching(s Settings, search ...string) Settings {
	s.Search = search
	return s
}

// M5 (Q10, SP9): short names add the suffix without "~" to the link's
// domains, starting from a reverted link whenever the search set changes;
// turning them off goes back to exactly the M4 argv.
func TestResolvedSearchGoldenArgv(t *testing.T) {
	f := newFakeResolved("eth0", "relnet0")
	c := newLinux(t, f)
	base := settings("relnet0", "100.64.0.1:53", "mesh", "lab.mesh")
	must(t, c.Set(ctx, base))
	f.run.Reset()
	must(t, c.Set(ctx, searching(base, "MESH")))
	must(t, c.Set(ctx, searching(base, "mesh"))) // same: only the probe
	if got := f.link("relnet0").domains; !slices.Equal(got, []string{"~mesh", "~lab.mesh", "mesh"}) {
		t.Fatalf("link domains %v", got)
	}
	if got := Search(c); !slices.Equal(got, []string{"mesh"}) || Warning(c) != "" {
		t.Fatalf("Search %v warning %q", got, Warning(c))
	}
	must(t, c.Set(ctx, base)) // off again
	want := []string{
		"resolvectl domain",
		"resolvectl revert relnet0",
		"resolvectl dns relnet0 100.64.0.1",
		"resolvectl domain relnet0 ~mesh ~lab.mesh mesh",
		"resolvectl default-route relnet0 false",
		"resolvectl domain",
		"resolvectl domain",
		"resolvectl revert relnet0",
		"resolvectl dns relnet0 100.64.0.1",
		"resolvectl domain relnet0 ~mesh ~lab.mesh",
		"resolvectl default-route relnet0 false",
	}
	if got := f.run.Argvs(); !slices.Equal(got, want) {
		t.Fatalf("argv:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if Search(c) != nil {
		t.Fatalf("Search after off: %v", Search(c))
	}
	// A search domain this link does not route is never searched here.
	must(t, c.Set(ctx, searching(base, "other")))
	if got := f.link("relnet0").domains; !slices.Equal(got, []string{"~mesh", "~lab.mesh"}) {
		t.Fatalf("unrouted search domain applied: %v", got)
	}
	must(t, c.Clear(ctx))
	if Search(c) != nil {
		t.Fatal(Search(c))
	}
}

// Q10: with two relnet networks on one machine only the first gets short
// names; a plain search domain from DHCP on eth0 does not count. The
// second takes them over when the first goes.
func TestResolvedSearchOnlyFirstNetwork(t *testing.T) {
	f := newFakeResolved("eth0", "relnet0", "relnet1")
	// DHCP: a search domain too, but its DNS server is not in the mesh.
	f.links["eth0"].domains, f.links["eth0"].dns = []string{"lan"}, []string{"192.168.1.1"}
	a, b := newLinux(t, f), newLinux(t, f)
	must(t, a.Set(ctx, searching(settings("relnet0", "100.64.0.1:53", "mesh", "lab.mesh"), "mesh")))
	if got := Search(a); !slices.Equal(got, []string{"mesh"}) {
		t.Fatalf("first: %v (%q)", got, Warning(a))
	}
	must(t, b.Set(ctx, searching(settings("relnet1", "100.65.0.1:53", "corp", "prod.corp"), "corp")))
	if got := f.link("relnet1").domains; !slices.Equal(got, []string{"~corp", "~prod.corp"}) {
		t.Fatalf("second link %v", got)
	}
	if Search(b) != nil || !strings.Contains(Warning(b), "short names left off: relnet0") {
		t.Fatalf("second: Search %v warning %q", Search(b), Warning(b))
	}
	must(t, a.Clear(ctx))
	must(t, b.Set(ctx, searching(settings("relnet1", "100.65.0.1:53", "corp", "prod.corp"), "corp")))
	if got := f.link("relnet1").domains; !slices.Equal(got, []string{"~corp", "~prod.corp", "corp"}) || Warning(b) != "" {
		t.Fatalf("takeover: %v %q", got, Warning(b))
	}
	// The first one back does not steal them.
	must(t, a.Set(ctx, searching(settings("relnet0", "100.64.0.1:53", "mesh", "lab.mesh"), "mesh")))
	if Search(a) != nil || !slices.Equal(f.link("relnet0").domains, []string{"~mesh", "~lab.mesh"}) {
		t.Fatalf("first back: %v %v", Search(a), f.link("relnet0").domains)
	}
	if eth := f.link("eth0"); !slices.Equal(eth.domains, []string{"lan"}) {
		t.Fatalf("eth0 touched: %v", eth.domains)
	}
}

func TestResolvedState(t *testing.T) {
	f := newFakeResolved("eth0", "relnet0")
	c := newLinux(t, f)
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh", "lab.mesh")))
	l := f.link("relnet0")
	if !slices.Equal(l.dns, []string{"100.64.0.1"}) || !slices.Equal(l.domains, []string{"~mesh", "~lab.mesh"}) || l.defRoute {
		t.Fatalf("link: %+v", l)
	}
	if got := Domains(c); !slices.Equal(got, []string{"mesh", "lab.mesh"}) || Warning(c) != "" {
		t.Fatalf("domains %v warning %q", got, Warning(c))
	}
	if eth := f.link("eth0"); eth.dns != nil || eth.domains != nil {
		t.Fatalf("eth0 touched: %+v", eth)
	}
	must(t, c.Clear(ctx))
	if Domains(c) != nil {
		t.Fatal(Domains(c))
	}
}

// Two agents with the same suffix (PROTOCOL-M4 §1.3, Q8): the second only
// routes its <red>.<sufijo>, warns, and takes the suffix over once the
// first lets go. Neither touches the other's link.
func TestResolvedTwoAgentsSameSuffix(t *testing.T) {
	f := newFakeResolved("eth0", "relnet0", "relnet1")
	a, b := newLinux(t, f), newLinux(t, f)
	must(t, a.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh", "lab.mesh")))
	must(t, b.Set(ctx, settings("relnet1", "100.65.0.1:53", "mesh", "prod.mesh")))
	if got := f.link("relnet1").domains; !slices.Equal(got, []string{"~prod.mesh"}) {
		t.Fatalf("second agent domains: %v", got)
	}
	if w := Warning(b); !strings.Contains(w, "mesh (routed to relnet0)") {
		t.Fatalf("warning: %q", w)
	}
	if got := Domains(b); !slices.Equal(got, []string{"prod.mesh"}) {
		t.Fatalf("Domains: %v", got)
	}
	if got := f.link("relnet0").domains; !slices.Equal(got, []string{"~mesh", "~lab.mesh"}) {
		t.Fatalf("first agent changed: %v", got)
	}
	// Same map again: still taken, nothing rewritten.
	f.run.Reset()
	must(t, b.Set(ctx, settings("relnet1", "100.65.0.1:53", "mesh", "prod.mesh")))
	if got := f.run.Argvs(); !slices.Equal(got, []string{"resolvectl domain"}) {
		t.Fatalf("argv: %v", got)
	}
	// The first goes down: the second reclaims mesh on its next Set.
	must(t, a.Clear(ctx))
	must(t, b.Set(ctx, settings("relnet1", "100.65.0.1:53", "mesh", "prod.mesh")))
	if got := f.link("relnet1").domains; !slices.Equal(got, []string{"~mesh", "~prod.mesh"}) {
		t.Fatalf("reclaim: %v", got)
	}
	if Warning(b) != "" {
		t.Fatalf("warning after reclaim: %q", Warning(b))
	}
	// Now the first comes back and must not steal it.
	must(t, a.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh", "lab.mesh")))
	if got := f.link("relnet0").domains; !slices.Equal(got, []string{"~lab.mesh"}) {
		t.Fatalf("first agent back: %v", got)
	}
	must(t, a.Clear(ctx))
	must(t, b.Clear(ctx))
	for _, n := range []string{"relnet0", "relnet1"} {
		if l := f.link(n); l.domains != nil || l.dns != nil {
			t.Fatalf("%s left: %+v", n, l)
		}
	}
}

// Everything taken: nothing is configured on the link (no DNS server
// without domains), and an earlier configuration is reverted.
func TestResolvedAllDomainsTaken(t *testing.T) {
	f := newFakeResolved("relnet0", "relnet1")
	a, b := newLinux(t, f), newLinux(t, f)
	must(t, a.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh", "lab.mesh")))
	must(t, b.Set(ctx, settings("relnet1", "100.65.0.1:53", "prod.mesh")))
	must(t, b.Set(ctx, settings("relnet1", "100.65.0.1:53", "mesh", "lab.mesh")))
	if l := f.link("relnet1"); l.dns != nil || l.domains != nil || Domains(b) != nil {
		t.Fatalf("relnet1 should be reverted: %+v %v", l, Domains(b))
	}
	if !strings.Contains(Warning(b), "mesh (routed to relnet0)") || !strings.Contains(Warning(b), "lab.mesh (routed to relnet0)") {
		t.Fatalf("warning %q", Warning(b))
	}
	if got := f.link("relnet0").domains; !slices.Equal(got, []string{"~mesh", "~lab.mesh"}) {
		t.Fatalf("relnet0: %v", got)
	}
}

// A domain we already route stays ours when another link adds it later:
// two agents that raced must not keep swapping it on every map.
func TestResolvedKeepsHeldDomain(t *testing.T) {
	f := newFakeResolved("relnet0", "vpn0")
	c := newLinux(t, f)
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh")))
	f.mu.Lock()
	f.links["vpn0"].domains = []string{"~mesh"}
	f.mu.Unlock()
	f.run.Reset()
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh")))
	if got := f.run.Argvs(); !slices.Equal(got, []string{"resolvectl domain"}) || Warning(c) != "" {
		t.Fatalf("argv %v warning %q", got, Warning(c))
	}
}

func TestResolvedInterfaceGone(t *testing.T) {
	f := newFakeResolved("relnet0")
	c := newLinux(t, f)
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh")))
	f.delLink("relnet0") // resolved forgets it with the link (SP2)
	must(t, c.Clear(ctx))
	must(t, c.Clear(ctx))
}

func TestResolvedOldSystemdRejectsPort(t *testing.T) {
	f := newFakeResolved("relnet0")
	f.version = "systemd 245 (245.4-4ubuntu3)\n"
	c := newLinux(t, f)
	if err := c.Set(ctx, settings("relnet0", "100.64.0.1:5353", "mesh")); err == nil || !strings.Contains(err.Error(), "246") {
		t.Fatalf("got %v", err)
	}
	if l := f.link("relnet0"); l.dns != nil {
		t.Fatalf("configured anyway: %+v", l)
	}
	// Port 53 needs no version.
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh")))
}

func TestResolvedFailureLeavesNothing(t *testing.T) {
	f := newFakeResolved("relnet0")
	c := newLinux(t, f)
	f.run.Responses = map[string]fake.Response{
		"resolvectl default-route relnet0 false": {Err: errors.New("boom")},
	}
	if err := c.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh")); err == nil {
		t.Fatal("no error")
	}
	if l := f.link("relnet0"); l.dns != nil || l.domains != nil {
		t.Fatalf("half configured: %+v", l)
	}
	if Domains(c) != nil {
		t.Fatal(Domains(c))
	}
	f.run.Reset()
	must(t, c.Clear(ctx))
	if got := f.run.Argvs(); len(got) != 0 {
		t.Fatalf("Clear after failure ran %v", got)
	}
}

func TestResolvedIfaceChange(t *testing.T) {
	f := newFakeResolved("relnet0", "relnet1")
	c := newLinux(t, f)
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.1:53", "mesh")))
	must(t, c.Set(ctx, settings("relnet1", "100.64.0.1:53", "mesh")))
	if l := f.link("relnet0"); l.domains != nil {
		t.Fatalf("old link kept: %+v", l)
	}
	if l := f.link("relnet1"); !slices.Equal(l.domains, []string{"~mesh"}) {
		t.Fatalf("new link: %+v", l)
	}
}

func TestSettingsValidation(t *testing.T) {
	f := newFakeResolved("relnet0")
	c := newLinux(t, f)
	f.run.Reset()
	bad := []Settings{
		settings("-x", "100.64.0.1:53", "mesh"),
		settings("relnet0;id", "100.64.0.1:53", "mesh"),
		{Iface: "relnet0", Domains: []string{"mesh"}},
		settings("relnet0", "100.64.0.1:0", "mesh"),
		settings("relnet0", "0.0.0.0:53", "mesh"),
		settings("relnet0", "[fd00::1]:53", "mesh"),
		settings("relnet0", "100.64.0.1:53", "../etc"),
		settings("relnet0", "100.64.0.1:53", "a/b"),
		settings("relnet0", "100.64.0.1:53", "mesh."),
		settings("relnet0", "100.64.0.1:53", "-mesh"),
		settings("relnet0", "100.64.0.1:53", ""),
		settings("relnet0", "100.64.0.1:53", "a..mesh"),
		settings("relnet0", "100.64.0.1:53", "~mesh"),
		settings("relnet0", "100.64.0.1:53", strings.Repeat("a", 64)+".mesh"),
	}
	for _, s := range bad {
		if err := c.Set(ctx, s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	if got := f.run.Argvs(); len(got) != 0 {
		t.Fatalf("ran %v", got)
	}
}

func TestDetectLinux(t *testing.T) {
	type tc struct {
		name     string
		setup    func(t *testing.T, root string)
		statusOK bool
		want     string
	}
	write := func(rel, content string) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			p := filepath.Join(root, rel)
			must(t, os.MkdirAll(filepath.Dir(p), 0o755))
			must(t, os.WriteFile(p, []byte(content), 0o644))
		}
	}
	link := func(target string) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			must(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
			must(t, os.Symlink(target, filepath.Join(root, "etc", "resolv.conf")))
		}
	}
	for _, c := range []tc{
		{"stub symlink", link("/run/systemd/resolve/stub-resolv.conf"), true, ModeResolved},
		{"stub address", write("etc/resolv.conf", "# x\nnameserver 127.0.0.53\noptions edns0 trust-ad\n"), true, ModeResolved},
		{"nss-resolve", write("etc/nsswitch.conf", "passwd: files\nhosts: files resolve [!UNAVAIL=return] dns\n"), true, ModeResolved},
		{"uplink resolv.conf", link("/run/systemd/resolve/resolv.conf"), true, ModeNone},
		{"plain resolv.conf", write("etc/resolv.conf", "nameserver 1.1.1.1\n# nameserver 127.0.0.53\n"), true, ModeNone},
		{"resolved not running", link("/run/systemd/resolve/stub-resolv.conf"), false, ModeNone},
		{"nothing at all", func(*testing.T, string) {}, false, ModeNone},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			c.setup(t, root)
			r := &fake.Runner{}
			if !c.statusOK {
				r.Responses = map[string]fake.Response{"resolvectl status": {Err: errors.New("exec: \"resolvectl\": executable file not found in $PATH")}}
			}
			cfg, err := newFor("linux", r, root, nil)
			must(t, err)
			if cfg.Mode() != c.want {
				t.Fatalf("mode %s, want %s (%s)", cfg.Mode(), c.want, Warning(cfg))
			}
			if got := r.Argvs(); !slices.Equal(got, []string{"resolvectl status"}) {
				t.Fatalf("argv %v", got)
			}
			if c.want == ModeNone && Warning(cfg) == "" {
				t.Fatal("ModeNone without a warning")
			}
		})
	}
}

// Without resolved nothing is touched, and the warning says where the
// resolver is and what to do (Q1).
func TestNoneTouchesNothingAndWarns(t *testing.T) {
	r := &fake.Runner{Responses: map[string]fake.Response{"resolvectl status": {Err: errors.New("not found")}}}
	root := t.TempDir()
	c, err := newFor("linux", r, root, nil)
	must(t, err)
	if c.Mode() != ModeNone {
		t.Fatal(c.Mode())
	}
	r.Reset()
	must(t, c.Set(ctx, settings("relnet0", "100.64.0.7:5353", "mesh", "lab.mesh")))
	w := Warning(c)
	for _, s := range []string{"systemd-resolved is not running", "untouched", "100.64.0.7:5353", "dig @100.64.0.7 -p 5353 <name>.mesh", "mesh, lab.mesh", "stub-resolv.conf"} {
		if !strings.Contains(w, s) {
			t.Errorf("warning lacks %q: %s", s, w)
		}
	}
	must(t, c.Clear(ctx))
	must(t, c.Clear(ctx))
	if got := r.Argvs(); len(got) != 0 {
		t.Fatalf("ran %v", got)
	}
	if Domains(c) != nil {
		t.Fatal(Domains(c))
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("wrote under root: %v", entries)
	}
	if err := c.Set(ctx, settings("relnet0", "100.64.0.7:53", "../x")); err == nil {
		t.Fatal("none accepted an invalid domain")
	}
}

func TestNewOtherOSAndArgs(t *testing.T) {
	c, err := newFor("windows", &fake.Runner{}, "/", nil)
	must(t, err)
	if c.Mode() != ModeNone || !strings.Contains(Warning(c), "windows") {
		t.Fatalf("%s %q", c.Mode(), Warning(c))
	}
	if _, err := newFor("linux", nil, "/", nil); err == nil {
		t.Fatal("nil runner accepted")
	}
	if _, err := newFor("linux", &fake.Runner{}, "", nil); err == nil {
		t.Fatal("empty root accepted")
	}
}

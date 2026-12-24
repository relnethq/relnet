package dnscfg

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"relnet/internal/execx/fake"
)

// ifaces is the set of interfaces that "exist" for a test.
type ifaces struct {
	mu sync.Mutex
	m  map[string]bool
}

func newIfaces(names ...string) *ifaces {
	f := &ifaces{m: map[string]bool{}}
	for _, n := range names {
		f.m[n] = true
	}
	return f
}

func (f *ifaces) exists(n string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m[n]
}

func (f *ifaces) del(n string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, n)
}

func newMac(t *testing.T, root string, r *fake.Runner, ifs *ifaces) Configurator {
	t.Helper()
	c, err := newFor("darwin", r, root, ifs.exists)
	must(t, err)
	if c.Mode() != ModeResolverDir {
		t.Fatal(c.Mode())
	}
	return c
}

func resolverFile(t *testing.T, root, d string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "etc", "resolver", d))
	if os.IsNotExist(err) {
		return ""
	}
	must(t, err)
	return string(b)
}

func putFile(t *testing.T, root, d, content string) {
	t.Helper()
	dir := filepath.Join(root, "etc", "resolver")
	must(t, os.MkdirAll(dir, 0o755))
	must(t, os.WriteFile(filepath.Join(dir, d), []byte(content), 0o644))
}

func listResolver(t *testing.T, root string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(root, "etc", "resolver"))
	if os.IsNotExist(err) {
		return nil
	}
	must(t, err)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

var flushArgv = []string{"dscacheutil -flushcache", "killall -HUP mDNSResponder"}

func TestResolverDirGolden(t *testing.T) {
	root := t.TempDir()
	r := &fake.Runner{}
	c := newMac(t, root, r, newIfaces("utun7"))
	if got := r.Argvs(); len(got) != 0 {
		t.Fatalf("New ran %v", got)
	}
	must(t, c.Set(ctx, settings("utun7", "100.64.0.1:53", "mesh", "lab.mesh")))
	want := "# managed by relnet iface=utun7\nnameserver 100.64.0.1\nport 53\n"
	for _, d := range []string{"mesh", "lab.mesh"} {
		if got := resolverFile(t, root, d); got != want {
			t.Fatalf("%s:\n%s\nwant:\n%s", d, got, want)
		}
		fi, err := os.Stat(filepath.Join(root, "etc", "resolver", d))
		must(t, err)
		if fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode %v", d, fi.Mode())
		}
	}
	if got := Domains(c); !slices.Equal(got, []string{"mesh", "lab.mesh"}) || Warning(c) != "" {
		t.Fatalf("domains %v warning %q", got, Warning(c))
	}
	if got := r.Argvs(); !slices.Equal(got, flushArgv) {
		t.Fatalf("argv %v", got)
	}

	// Same settings: nothing written, no flush.
	r.Reset()
	must(t, c.Set(ctx, settings("utun7", "100.64.0.1:53", "mesh", "lab.mesh")))
	if got := r.Argvs(); len(got) != 0 {
		t.Fatalf("no-op Set ran %v", got)
	}

	// Fallback port, and lab.mesh no longer asked for.
	must(t, c.Set(ctx, settings("utun7", "100.64.0.1:5353", "mesh")))
	if got := resolverFile(t, root, "mesh"); got != "# managed by relnet iface=utun7\nnameserver 100.64.0.1\nport 5353\n" {
		t.Fatalf("mesh: %q", got)
	}
	if got := listResolver(t, root); !slices.Equal(got, []string{"mesh"}) {
		t.Fatalf("files %v (no temp files, lab.mesh removed)", got)
	}

	r.Reset()
	must(t, c.Clear(ctx))
	if got := listResolver(t, root); len(got) != 0 {
		t.Fatalf("left %v", got)
	}
	if got := r.Argvs(); !slices.Equal(got, flushArgv) {
		t.Fatalf("argv %v", got)
	}
	r.Reset()
	must(t, c.Clear(ctx))
	if got := r.Argvs(); len(got) != 0 || Domains(c) != nil {
		t.Fatalf("second Clear ran %v, domains %v", got, Domains(c))
	}
}

// fakeScutil is the dynamic store behind `scutil` (stdin scripts: d.init,
// d.add, set, remove, list), shared by the agents on one fake Mac; other
// commands (the cache flush) succeed silently.
type fakeScutil struct {
	mu   sync.Mutex
	keys map[string]string // key → the d.add lines it was set with
}

func (fs *fakeScutil) do(c fake.Call) ([]byte, error) {
	if c.Name != "scutil" {
		return nil, nil
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	var dict []string
	var out strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(string(c.Stdin)), "\n") {
		switch f := strings.Fields(l); {
		case l == "d.init":
			dict = nil
		case strings.HasPrefix(l, "d.add "):
			dict = append(dict, strings.TrimPrefix(l, "d.add "))
		case len(f) == 2 && f[0] == "set":
			fs.keys[f[1]] = strings.Join(dict, "\n")
		case len(f) == 2 && f[0] == "remove":
			delete(fs.keys, f[1])
		case len(f) == 2 && f[0] == "list":
			i := 0
			for _, k := range slices.Sorted(maps.Keys(fs.keys)) {
				if prefix, _, _ := strings.Cut(f[1], "["); strings.HasPrefix(k, prefix) && strings.HasSuffix(k, "/DNS") {
					fmt.Fprintf(&out, "  subKey [%d] = %s\n", i, k)
					i++
				}
			}
		}
	}
	return []byte(out.String()), nil
}

func newFakeScutil() (*fakeScutil, *fake.Runner) {
	f := &fakeScutil{keys: map[string]string{}}
	return f, &fake.Runner{Func: f.do}
}

func (f *fakeScutil) key(iface string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys[scutilKey(iface)]
}

// M5 (Q10, SP9 case B): short names are a scutil key next to the
// /etc/resolver files; off = exactly the M4 behaviour (no scutil at all).
func TestResolverDirSearch(t *testing.T) {
	root := t.TempDir()
	sc, r := newFakeScutil()
	c := newMac(t, root, r, newIfaces("utun7"))
	base := settings("utun7", "100.64.0.1:53", "mesh", "lab.mesh")
	must(t, c.Set(ctx, base))
	for _, cl := range r.Calls() {
		if cl.Name == "scutil" {
			t.Fatalf("search off ran scutil: %v", r.Argvs())
		}
	}
	must(t, c.Set(ctx, searching(base, "mesh")))
	want := "ServerAddresses * 100.64.0.1\nSupplementalMatchDomains * mesh\nSearchDomains * mesh"
	if got := sc.key("utun7"); got != want {
		t.Fatalf("key:\n%s\nwant:\n%s", got, want)
	}
	if got := Search(c); !slices.Equal(got, []string{"mesh"}) || Warning(c) != "" {
		t.Fatalf("Search %v warning %q", got, Warning(c))
	}
	if got := resolverFile(t, root, "mesh"); !strings.Contains(got, "nameserver 100.64.0.1") {
		t.Fatalf("resolver file %q", got)
	}
	// Same settings: nothing runs.
	r.Reset()
	must(t, c.Set(ctx, searching(base, "mesh")))
	if got := r.Argvs(); len(got) != 0 {
		t.Fatalf("no-op Set ran %v", got)
	}
	// Fallback port.
	must(t, c.Set(ctx, searching(settings("utun7", "100.64.0.1:5353", "mesh", "lab.mesh"), "mesh")))
	if got := sc.key("utun7"); !strings.Contains(got, "ServerPort # 5353") {
		t.Fatalf("key with port: %s", got)
	}
	// Off: the key goes.
	must(t, c.Set(ctx, base))
	if got := sc.key("utun7"); got != "" || Search(c) != nil {
		t.Fatalf("after off: %q %v", got, Search(c))
	}
	must(t, c.Set(ctx, searching(base, "mesh")))
	must(t, c.Clear(ctx))
	if len(sc.keys) != 0 || len(listResolver(t, root)) != 0 {
		t.Fatalf("Clear left keys %v files %v", sc.keys, listResolver(t, root))
	}
}

// Q10: only the first relnet agent on the Mac gets short names; a key left
// by an agent whose interface is gone is removed and does not count.
func TestResolverDirSearchOnlyFirst(t *testing.T) {
	root := t.TempDir()
	sc, r := newFakeScutil()
	ifs := newIfaces("utun7", "utun8")
	sc.keys[scutilKey("utun3")] = "SearchDomains * old" // an orphan
	a, b := newMac(t, root, r, ifs), newMac(t, root, r, ifs)
	must(t, a.Set(ctx, searching(settings("utun7", "100.64.0.1:53", "mesh", "lab.mesh"), "mesh")))
	if Search(a) == nil || sc.key("utun3") != "" {
		t.Fatalf("first: %v, orphan %q", Search(a), sc.key("utun3"))
	}
	must(t, b.Set(ctx, searching(settings("utun8", "100.65.0.1:53", "corp", "prod.corp"), "corp")))
	if Search(b) != nil || sc.key("utun8") != "" || !strings.Contains(Warning(b), "short names left off: utun7") {
		t.Fatalf("second: %v %q %q", Search(b), sc.key("utun8"), Warning(b))
	}
	if got := resolverFile(t, root, "corp"); !strings.Contains(got, "iface=utun8") {
		t.Fatalf("second agent's domains still configured: %q", got)
	}
	must(t, a.Clear(ctx))
	ifs.del("utun7")
	must(t, b.Set(ctx, searching(settings("utun8", "100.65.0.1:53", "corp", "prod.corp"), "corp")))
	if !slices.Equal(Search(b), []string{"corp"}) || Warning(b) != "" {
		t.Fatalf("takeover: %v %q", Search(b), Warning(b))
	}
}

// Files relnet does not manage are never touched: no mark, a mark with a
// bad interface name, a symlink, a directory.
func TestResolverDirForeignFilesIntact(t *testing.T) {
	root := t.TempDir()
	foreign := "# corporate VPN\nnameserver 10.0.0.53\n"
	badMark := "# managed by relnet iface=../x\nnameserver 10.0.0.53\n"
	putFile(t, root, "mesh", foreign)
	putFile(t, root, "lab.mesh", badMark)
	putFile(t, root, "target", foreign)
	must(t, os.Symlink("target", filepath.Join(root, "etc", "resolver", "prod.mesh")))
	must(t, os.Mkdir(filepath.Join(root, "etc", "resolver", "dev.mesh"), 0o755))

	c := newMac(t, root, &fake.Runner{}, newIfaces("utun7"))
	must(t, c.Set(ctx, settings("utun7", "100.64.0.1:53", "mesh", "lab.mesh", "prod.mesh", "dev.mesh", "ok.mesh")))
	if got := resolverFile(t, root, "mesh"); got != foreign {
		t.Fatalf("foreign file changed: %q", got)
	}
	if got := resolverFile(t, root, "lab.mesh"); got != badMark {
		t.Fatalf("bad-mark file changed: %q", got)
	}
	if got := resolverFile(t, root, "target"); got != foreign {
		t.Fatalf("symlink target changed: %q", got)
	}
	if l, err := os.Readlink(filepath.Join(root, "etc", "resolver", "prod.mesh")); err != nil || l != "target" {
		t.Fatalf("symlink replaced: %q %v", l, err)
	}
	if got := Domains(c); !slices.Equal(got, []string{"ok.mesh"}) {
		t.Fatalf("domains %v", got)
	}
	w := Warning(c)
	for _, d := range []string{"/mesh (not managed by relnet)", "/lab.mesh (not managed", "/prod.mesh (not a regular file", "/dev.mesh (not a regular file"} {
		if !strings.Contains(w, d) {
			t.Errorf("warning lacks %q: %s", d, w)
		}
	}
	must(t, c.Clear(ctx))
	if got := listResolver(t, root); !slices.Equal(got, []string{"dev.mesh", "lab.mesh", "mesh", "prod.mesh", "target"}) {
		t.Fatalf("after Clear: %v", got)
	}
	if got := resolverFile(t, root, "mesh"); got != foreign {
		t.Fatalf("Clear touched a foreign file: %q", got)
	}
}

// Clear removes only files that still carry this agent's mark: one
// replaced by hand in the meantime stays.
func TestResolverDirClearOnlyOwn(t *testing.T) {
	root := t.TempDir()
	c := newMac(t, root, &fake.Runner{}, newIfaces("utun7"))
	must(t, c.Set(ctx, settings("utun7", "100.64.0.1:53", "mesh", "lab.mesh")))
	putFile(t, root, "lab.mesh", "nameserver 10.9.9.9\n")
	must(t, c.Clear(ctx))
	if got := listResolver(t, root); !slices.Equal(got, []string{"lab.mesh"}) {
		t.Fatalf("after Clear: %v", got)
	}
}

func TestResolverDirOrphansRemovedAtStart(t *testing.T) {
	root := t.TempDir()
	mark := func(ifc string) string {
		return "# managed by relnet iface=" + ifc + "\nnameserver 100.64.0.1\nport 53\n"
	}
	putFile(t, root, "mesh", mark("utun3"))                       // orphan: utun3 is gone
	putFile(t, root, "lab.mesh", mark("utun3"))                   // orphan
	putFile(t, root, "prod.mesh", mark("utun4"))                  // live agent
	putFile(t, root, "corp.example", "nameserver 10.0.0.53\n")    // not ours
	putFile(t, root, "x.mesh", "# managed by relnet iface=utun3") // orphan without newline
	r := &fake.Runner{}
	newMac(t, root, r, newIfaces("utun4"))
	if got := listResolver(t, root); !slices.Equal(got, []string{"corp.example", "prod.mesh"}) {
		t.Fatalf("after New: %v", got)
	}
	if got := r.Argvs(); !slices.Equal(got, flushArgv) {
		t.Fatalf("argv %v", got)
	}
	// Nothing to clean: no flush.
	r.Reset()
	newMac(t, root, r, newIfaces("utun4"))
	if got := r.Argvs(); len(got) != 0 {
		t.Fatalf("argv %v", got)
	}
	// No /etc/resolver at all: fine, and Set creates it.
	root2 := t.TempDir()
	c := newMac(t, root2, r, newIfaces())
	must(t, c.Set(ctx, settings("utun9", "100.64.0.1:53", "mesh")))
	if got := listResolver(t, root2); !slices.Equal(got, []string{"mesh"}) {
		t.Fatalf("files %v", got)
	}
}

// Two agents with the same suffix (Q8): the second leaves <suffix> to the
// first, warns, and takes it over when the first goes down (Clear) or dies
// (its interface disappears). Neither touches the other's files.
func TestResolverDirTwoAgentsSameSuffix(t *testing.T) {
	root := t.TempDir()
	ifs := newIfaces("utun3", "utun4")
	r := &fake.Runner{}
	a := newMac(t, root, r, ifs)
	b := newMac(t, root, r, ifs)
	must(t, a.Set(ctx, settings("utun3", "100.64.0.1:53", "mesh", "lab.mesh")))
	must(t, b.Set(ctx, settings("utun4", "100.65.0.1:53", "mesh", "prod.mesh")))
	aFile := "# managed by relnet iface=utun3\nnameserver 100.64.0.1\nport 53\n"
	bFile := "# managed by relnet iface=utun4\nnameserver 100.65.0.1\nport 53\n"
	if resolverFile(t, root, "mesh") != aFile || resolverFile(t, root, "prod.mesh") != bFile {
		t.Fatalf("mesh %q prod %q", resolverFile(t, root, "mesh"), resolverFile(t, root, "prod.mesh"))
	}
	if got := Domains(b); !slices.Equal(got, []string{"prod.mesh"}) {
		t.Fatalf("b domains %v", got)
	}
	if w := Warning(b); !strings.Contains(w, "another relnet agent on utun3") {
		t.Fatalf("warning %q", w)
	}
	// The first goes down; the second takes mesh on its next Set.
	must(t, a.Clear(ctx))
	if got := listResolver(t, root); !slices.Equal(got, []string{"prod.mesh"}) {
		t.Fatalf("after a.Clear: %v", got)
	}
	must(t, b.Set(ctx, settings("utun4", "100.65.0.1:53", "mesh", "prod.mesh")))
	if resolverFile(t, root, "mesh") != bFile || Warning(b) != "" {
		t.Fatalf("reclaim: %q %q", resolverFile(t, root, "mesh"), Warning(b))
	}
	// The first comes back: it must not steal mesh.
	must(t, a.Set(ctx, settings("utun3", "100.64.0.1:53", "mesh", "lab.mesh")))
	if resolverFile(t, root, "mesh") != bFile || !slices.Equal(Domains(a), []string{"lab.mesh"}) {
		t.Fatalf("a stole mesh: %q %v", resolverFile(t, root, "mesh"), Domains(a))
	}
	// The second dies without Clear: its interface disappears and the first
	// takes over the orphaned file.
	ifs.del("utun4")
	must(t, a.Set(ctx, settings("utun3", "100.64.0.1:53", "mesh", "lab.mesh")))
	if resolverFile(t, root, "mesh") != aFile || !slices.Equal(Domains(a), []string{"mesh", "lab.mesh"}) {
		t.Fatalf("orphan takeover: %q %v", resolverFile(t, root, "mesh"), Domains(a))
	}
	must(t, a.Clear(ctx))
	// prod.mesh is the dead agent's orphan; the next start removes it.
	if got := listResolver(t, root); !slices.Equal(got, []string{"prod.mesh"}) {
		t.Fatalf("after a.Clear: %v", got)
	}
	newMac(t, root, r, ifs)
	if got := listResolver(t, root); len(got) != 0 {
		t.Fatalf("orphan left: %v", got)
	}
}

func TestResolverDirValidation(t *testing.T) {
	root := t.TempDir()
	r := &fake.Runner{}
	c := newMac(t, root, r, newIfaces())
	for _, s := range []Settings{
		settings("utun7", "100.64.0.1:53", "../evil"),
		settings("utun7", "100.64.0.1:53", "a/b"),
		settings("utun7", "100.64.0.1:53", ".."),
		settings("utun 7", "100.64.0.1:53", "mesh"),
	} {
		if err := c.Set(ctx, s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	if got := listResolver(t, root); len(got) != 0 {
		t.Fatalf("wrote %v", got)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("wrote under root: %v", entries)
	}
}

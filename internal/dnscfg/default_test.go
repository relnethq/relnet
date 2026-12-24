package dnscfg

import (
	"slices"
	"strings"
	"testing"
)

// M6 (SP5): Default adds "~." and turns default-route on; back off, the
// M5 argv again; Clear reverts.
func TestResolvedDefaultGoldenArgv(t *testing.T) {
	f := newFakeResolved("eth0", "relnet0")
	c := newLinux(t, f)
	def := settings("relnet0", "100.64.0.1:53", "mesh", "corp.example.com")
	def.Default = true
	f.run.Reset()
	must(t, c.Set(ctx, def))
	must(t, c.Set(ctx, def)) // same: no-op
	if l := f.link("relnet0"); !l.defRoute || !slices.Equal(l.domains, []string{"~mesh", "~corp.example.com", "~."}) {
		t.Fatalf("link %+v", l)
	}
	def.Default = false
	must(t, c.Set(ctx, def))
	must(t, c.Clear(ctx))
	want := []string{
		"resolvectl domain",
		"resolvectl dns relnet0 100.64.0.1",
		"resolvectl domain relnet0 ~mesh ~corp.example.com ~.",
		"resolvectl default-route relnet0 true",
		"resolvectl domain",
		"resolvectl domain",
		"resolvectl dns relnet0 100.64.0.1",
		"resolvectl domain relnet0 ~mesh ~corp.example.com",
		"resolvectl default-route relnet0 false",
		"resolvectl revert relnet0",
	}
	if got := f.run.Argvs(); !slices.Equal(got, want) {
		t.Fatalf("argv:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// M6 (SP5, pending a real Mac): Default is a scutil key without
// SupplementalMatchDomains next to the /etc/resolver files; off removes
// it, Clear too; an orphan of a dead interface is removed on the way.
func TestResolverDirDefault(t *testing.T) {
	root := t.TempDir()
	sc, r := newFakeScutil()
	sc.keys[scutilDefaultKey("utun3")] = "ServerAddresses * 100.64.0.9" // a dead agent's
	c := newMac(t, root, r, newIfaces("utun7"))
	base := settings("utun7", "100.64.0.1:53", "mesh", "corp.example.com")
	must(t, c.Set(ctx, base))
	if len(sc.keys) != 1 {
		t.Fatalf("Default off touched keys %v", sc.keys)
	}
	def := base
	def.Default = true
	must(t, c.Set(ctx, def))
	sc.mu.Lock()
	got, orphan := sc.keys[scutilDefaultKey("utun7")], sc.keys[scutilDefaultKey("utun3")]
	sc.mu.Unlock()
	if got != "ServerAddresses * 100.64.0.1" || orphan != "" {
		t.Fatalf("default key %q, orphan %q", got, orphan)
	}
	if !slices.Equal(listResolver(t, root), []string{"corp.example.com", "mesh"}) {
		t.Fatalf("resolver files %v", listResolver(t, root))
	}
	r.Reset()
	must(t, c.Set(ctx, def))
	if got := r.Argvs(); len(got) != 0 {
		t.Fatalf("no-op Set ran %v", got)
	}
	must(t, c.Set(ctx, base))
	if len(sc.keys) != 0 {
		t.Fatalf("Default off left %v", sc.keys)
	}
	must(t, c.Set(ctx, def))
	must(t, c.Clear(ctx))
	if len(sc.keys) != 0 || listResolver(t, root) != nil {
		t.Fatalf("Clear left %v %v", sc.keys, listResolver(t, root))
	}
}

package dnscfg

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"relnet/internal/execx"
)

// macOS: one file per domain in /etc/resolver (PROTOCOL-M4 §1.3, SP1):
//
//	# managed by relnet iface=utun7
//	nameserver 100.64.0.1
//	port 53
//
// relnet only ever changes or removes files that carry that first line,
// and of those only its own interface's, or an orphan's (an interface that
// no longer exists). Anything else in /etc/resolver is left alone.

const markPrefix = "# managed by relnet iface="

type resolverDir struct {
	dir    string
	r      execx.Runner
	exists func(string) bool

	mu      sync.Mutex
	written map[string]string // domain -> iface in its mark: files we own
	order   []string          // domains configured by the last Set, in order
	warning string

	// M5 short names (Q10): the scutil key we wrote ("" = none), what is
	// in it, and the search domains it carries.
	searchKey    string
	searchScript string
	search       []string

	// M6 Settings.Default: the scutil key that makes the resolver the
	// default one ("" = none) and what is in it.
	defaultKey    string
	defaultScript string
}

// macOS DNS through the exit node (M6, PROTOCOL-M6 5.3 [SP5]): a dynamic store key
// State:/Network/Service/relnetexit-<iface>/DNS with ServerAddresses (and
// ServerPort) and no SupplementalMatchDomains, so the resolver is a
// default one, not supplemental; the /etc/resolver files (mesh and split
// domains) still win for their domains. Its own prefix keeps it out of
// the short names' key listing. Removed by Clear and when Default goes
// off.
const scutilDefaultPrefix = "State:/Network/Service/relnetexit-"

func scutilDefaultKey(iface string) string { return scutilDefaultPrefix + iface + "/DNS" }

// removeDefaultOrphans removes the default-resolver keys of interfaces
// that no longer exist (an agent that died with an exit node in use: its
// key would send every query to a resolver that is gone). Best effort.
func (c *resolverDir) removeDefaultOrphans(ctx context.Context, iface string) {
	out, err := c.r.RunInput(ctx, []byte("list "+scutilDefaultPrefix+"[^/]+/DNS\n"), "scutil")
	if err != nil {
		return
	}
	for _, l := range lines(out) {
		i := strings.Index(l, scutilDefaultPrefix)
		if i < 0 {
			continue
		}
		ifc, ok := strings.CutSuffix(l[i+len(scutilDefaultPrefix):], "/DNS")
		if ok && execx.CheckIfname(ifc) == nil && ifc != iface && !c.exists(ifc) {
			_ = c.removeKey(ctx, scutilDefaultKey(ifc))
		}
	}
}

// setDefault makes the default-resolver key match s.Default (c.mu held).
func (c *resolverDir) setDefault(ctx context.Context, s Settings) (changed bool, err error) {
	if !s.Default {
		if c.defaultKey == "" {
			return false, nil
		}
		err := c.removeKey(ctx, c.defaultKey)
		c.defaultKey, c.defaultScript = "", ""
		return true, err
	}
	var b strings.Builder
	b.WriteString("d.init\n")
	fmt.Fprintf(&b, "d.add ServerAddresses * %s\n", s.Server.Addr())
	if p := s.Server.Port(); p != 53 {
		fmt.Fprintf(&b, "d.add ServerPort # %d\n", p)
	}
	key := scutilDefaultKey(s.Iface)
	fmt.Fprintf(&b, "set %s\n", key)
	if c.defaultKey == key && c.defaultScript == b.String() {
		return false, nil
	}
	if c.defaultKey == "" {
		c.removeDefaultOrphans(ctx, s.Iface)
	}
	if c.defaultKey != "" && c.defaultKey != key {
		if err := c.removeKey(ctx, c.defaultKey); err != nil {
			return false, err
		}
		c.defaultKey, c.defaultScript = "", ""
	}
	if _, err := c.r.RunInput(ctx, []byte(b.String()), "scutil"); err != nil {
		return true, fmt.Errorf("default resolver: %w", err)
	}
	c.defaultKey, c.defaultScript = key, b.String()
	return true, nil
}

// macOS short names (M5, Q10; SP9 case B, pending a real Mac): /etc/resolver
// files cannot add search domains, so a dynamic store key
// State:/Network/Service/relnet-<iface>/DNS carries ServerAddresses (and
// ServerPort), SupplementalMatchDomains and SearchDomains = the search
// domains, the way VPN clients do. Match domains make it a supplemental
// resolver, never the default one. Removed by Clear, when search goes off,
// and when found for an interface that no longer exists.
const scutilKeyPrefix = "State:/Network/Service/relnet-"

func scutilKey(iface string) string { return scutilKeyPrefix + iface + "/DNS" }

// newResolverDir also removes the orphans: files marked for an interface
// that no longer exists (an agent that died without Clear).
func newResolverDir(r execx.Runner, root string, exists func(string) bool) *resolverDir {
	c := &resolverDir{dir: filepath.Join(root, "etc", "resolver"), r: r, exists: exists, written: map[string]string{}}
	ents, err := os.ReadDir(c.dir)
	if err != nil {
		return c
	}
	removed := false
	for _, e := range ents {
		if !validDomain(e.Name()) {
			continue
		}
		if ifc, ok := c.mark(e.Name()); ok && !exists(ifc) {
			if os.Remove(filepath.Join(c.dir, e.Name())) == nil {
				removed = true
			}
		}
	}
	if removed {
		c.flush()
	}
	return c
}

func (*resolverDir) Mode() string { return ModeResolverDir }

// Set writes one file per domain. A domain whose file belongs to someone
// else is left out and reported by Warning: a file without the mark, or one
// marked by another relnet agent whose interface is up (the same suffix in
// two networks, PROTOCOL-M4 Q8; calling Set again takes it over once that
// agent is gone). Files from an earlier Set no longer asked for are
// removed.
func (c *resolverDir) Set(ctx context.Context, s Settings) error {
	s, err := checkSettings(s)
	if err != nil {
		return err
	}
	content := fmt.Appendf(nil, "%s%s\nnameserver %s\nport %d\n", markPrefix, s.Iface, s.Server.Addr(), s.Server.Port())

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.MkdirAll(c.dir, 0o755); err != nil {
		return fmt.Errorf("dnscfg: %w", err)
	}
	changed := false
	var skipped, errs, order []string
	keep := map[string]bool{}
	for _, d := range s.Domains {
		w, why, err := c.writeDomain(d, s.Iface, content)
		changed = changed || w
		switch {
		case err != nil:
			errs = append(errs, err.Error())
		case why != "":
			skipped = append(skipped, why)
		default:
			c.written[d] = s.Iface
			keep[d] = true
			order = append(order, d)
		}
	}
	c.order = order
	for d, ifc := range c.written {
		if keep[d] {
			continue
		}
		if c.removeOwn(d, ifc) {
			changed = true
		}
		delete(c.written, d)
	}
	var warns []string
	if len(skipped) > 0 {
		warns = append(warns, "left "+strings.Join(skipped, "; ")+" alone")
	}
	sch, w, err := c.setSearch(ctx, s, order)
	changed = changed || sch
	if w != "" {
		warns = append(warns, w)
	}
	if err != nil {
		errs = append(errs, err.Error())
	}
	dch, err := c.setDefault(ctx, s)
	changed = changed || dch
	if err != nil {
		errs = append(errs, err.Error())
	}
	if changed {
		c.flush()
	}
	c.warning = strings.Join(warns, "; ")
	if len(errs) > 0 {
		return errors.New("dnscfg: " + strings.Join(errs, "; "))
	}
	return nil
}

// setSearch makes the scutil key match s.Search, limited to the domains
// this agent configured (order) and to the first relnet agent on the
// machine that asks (c.mu held). Nothing runs while search is off and no
// key was written: the M4 behaviour.
func (c *resolverDir) setSearch(ctx context.Context, s Settings, order []string) (changed bool, warning string, err error) {
	var want []string
	for _, d := range s.Search {
		if slices.Contains(order, d) {
			want = append(want, d)
		}
	}
	if len(want) > 0 && c.searchKey != scutilKey(s.Iface) {
		others, err := c.otherSearchKeys(ctx, s.Iface)
		if err != nil {
			return false, "", err
		}
		if len(others) > 0 {
			warning = fmt.Sprintf("short names left off: %s already has them (another relnet network); "+
				"only the first network on a machine gets short names", strings.Join(others, ", "))
			want = nil
		}
	}
	if len(want) == 0 {
		if c.searchKey == "" {
			return false, warning, nil
		}
		err := c.removeKey(ctx, c.searchKey)
		c.searchKey, c.searchScript, c.search = "", "", nil
		return true, warning, err
	}
	var b strings.Builder
	b.WriteString("d.init\n")
	fmt.Fprintf(&b, "d.add ServerAddresses * %s\n", s.Server.Addr())
	if p := s.Server.Port(); p != 53 {
		fmt.Fprintf(&b, "d.add ServerPort # %d\n", p)
	}
	fmt.Fprintf(&b, "d.add SupplementalMatchDomains * %s\n", strings.Join(want, " "))
	fmt.Fprintf(&b, "d.add SearchDomains * %s\n", strings.Join(want, " "))
	key := scutilKey(s.Iface)
	fmt.Fprintf(&b, "set %s\n", key)
	if c.searchKey == key && c.searchScript == b.String() {
		return false, warning, nil
	}
	if c.searchKey != "" && c.searchKey != key {
		if err := c.removeKey(ctx, c.searchKey); err != nil {
			return false, warning, err
		}
		c.searchKey, c.searchScript, c.search = "", "", nil
	}
	if _, err := c.r.RunInput(ctx, []byte(b.String()), "scutil"); err != nil {
		return true, warning, fmt.Errorf("short names: %w", err)
	}
	c.searchKey, c.searchScript, c.search = key, b.String(), want
	return true, warning, nil
}

// otherSearchKeys lists the relnet scutil keys of other interfaces: the
// ones whose interface still exists are returned (another agent has short
// names), the orphans are removed.
func (c *resolverDir) otherSearchKeys(ctx context.Context, iface string) ([]string, error) {
	out, err := c.r.RunInput(ctx, []byte("list "+scutilKeyPrefix+"[^/]+/DNS\n"), "scutil")
	if err != nil {
		return nil, fmt.Errorf("short names: %w", err)
	}
	var others []string
	for _, l := range lines(out) {
		i := strings.Index(l, scutilKeyPrefix)
		if i < 0 {
			continue
		}
		ifc, ok := strings.CutSuffix(l[i+len(scutilKeyPrefix):], "/DNS")
		if !ok || execx.CheckIfname(ifc) != nil || ifc == iface {
			continue
		}
		if c.exists(ifc) {
			others = append(others, ifc)
		} else {
			_ = c.removeKey(ctx, scutilKey(ifc)) // an agent that died without Clear
		}
	}
	return others, nil
}

func (c *resolverDir) removeKey(ctx context.Context, key string) error {
	if _, err := c.r.RunInput(ctx, []byte("remove "+key+"\n"), "scutil"); err != nil {
		return fmt.Errorf("short names: %w", err)
	}
	return nil
}

func (c *resolverDir) Search() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.search)
}

// writeDomain makes <dir>/<d> hold content, if the file is ours to write.
// why says whose it is when it is not.
func (c *resolverDir) writeDomain(d, iface string, content []byte) (wrote bool, why string, err error) {
	p := filepath.Join(c.dir, d)
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// New file: link a temp file into place so a file someone creates
		// meanwhile is never overwritten.
		tmp, err := c.temp(content)
		if err != nil {
			return false, "", err
		}
		defer os.Remove(tmp)
		if err := os.Link(tmp, p); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return false, fmt.Sprintf("%s (created by someone else meanwhile)", p), nil
			}
			return false, "", err
		}
		// macOS 26 (seen on a real Mac): configd never notices the
		// removal of a file that was created by link(2) (still in scutil
		// --dns 15 s later), but it does once the file was replaced by
		// rename(2). The link claims the name; a rename makes it ours.
		tmp2, err := c.temp(content)
		if err != nil {
			return true, "", err
		}
		if err := os.Rename(tmp2, p); err != nil {
			os.Remove(tmp2)
			return true, "", err
		}
		return true, "", nil
	case err != nil:
		return false, "", err
	case !fi.Mode().IsRegular():
		return false, fmt.Sprintf("%s (not a regular file, not managed by relnet)", p), nil
	}
	owner, ok := c.mark(d)
	switch {
	case !ok:
		return false, fmt.Sprintf("%s (not managed by relnet)", p), nil
	case owner != iface && c.exists(owner):
		return false, fmt.Sprintf("%s (used by another relnet agent on %s, probably another network with the same suffix; "+
			"taken over when it goes down)", p, owner), nil
	}
	if old, err := os.ReadFile(p); err == nil && bytes.Equal(old, content) {
		return false, "", nil
	}
	tmp, err := c.temp(content)
	if err != nil {
		return false, "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return false, "", err
	}
	return true, "", nil
}

func (c *resolverDir) temp(content []byte) (string, error) {
	f, err := os.CreateTemp(c.dir, ".relnet-*")
	if err != nil {
		return "", err
	}
	_, werr := f.Write(content)
	cerr := f.Close()
	if err := errors.Join(werr, cerr, os.Chmod(f.Name(), 0o644)); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// removeOwn removes <dir>/<d> if it is still marked for iface.
func (c *resolverDir) removeOwn(d, iface string) bool {
	if owner, ok := c.mark(d); ok && owner == iface {
		return os.Remove(filepath.Join(c.dir, d)) == nil
	}
	return false
}

// mark returns the interface in the first line of <dir>/<d>, if the file
// is a regular file with relnet's mark.
func (c *resolverDir) mark(d string) (string, bool) {
	p := filepath.Join(c.dir, d)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(p)
	if err != nil {
		return "", false
	}
	defer f.Close()
	line, err := bufio.NewReader(io.LimitReader(f, 256)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", false
	}
	ifc, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), markPrefix)
	if !ok || execx.CheckIfname(ifc) != nil {
		return "", false
	}
	return ifc, true
}

// Clear removes the files this Configurator wrote that still carry its
// mark. Idempotent.
func (c *resolverDir) Clear(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.warning = ""
	c.order = nil
	changed := false
	for d, ifc := range c.written {
		if c.removeOwn(d, ifc) {
			changed = true
		}
		delete(c.written, d)
	}
	var err error
	if c.searchKey != "" {
		err = c.removeKey(ctx, c.searchKey)
		c.searchKey, c.searchScript, c.search = "", "", nil
		changed = true
	}
	if c.defaultKey != "" {
		err = errors.Join(err, c.removeKey(ctx, c.defaultKey))
		c.defaultKey, c.defaultScript = "", ""
		changed = true
	}
	if changed {
		c.flush()
	}
	return err
}

func (c *resolverDir) Warning() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.warning
}

func (c *resolverDir) Domains() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.order)
}

// flush drops cached answers (a cached NXDOMAIN would outlive the new
// file). Best effort: the files work without it.
func (c *resolverDir) flush() {
	ctx := context.Background()
	_, _ = c.r.Run(ctx, "dscacheutil", "-flushcache")
	_, _ = c.r.Run(ctx, "killall", "-HUP", "mDNSResponder")
}

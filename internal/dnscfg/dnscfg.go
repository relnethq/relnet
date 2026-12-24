package dnscfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"

	"relnet/internal/execx"
)

// New detects how this machine resolves names and returns the matching
// Configurator (ModeNone when nothing can be configured):
//
//   - Linux: ModeResolved when systemd-resolved answers resolvectl and the
//     system actually asks it (/etc/resolv.conf points at the stub
//     127.0.0.53, or nsswitch.conf uses "resolve"); otherwise ModeNone.
//   - macOS: ModeResolverDir, after removing the files under
//     <root>/etc/resolver marked for an interface that no longer exists.
//   - anything else: ModeNone.
//
// ModeNone touches nothing; Warning explains why and what to do by hand.
// The error is reserved for invalid arguments: an unusable resolver is not
// an error, it is ModeNone.
func New(r execx.Runner, root string) (Configurator, error) {
	return newFor(runtime.GOOS, r, root, ifaceExists)
}

func newFor(goos string, r execx.Runner, root string, exists func(string) bool) (Configurator, error) {
	if r == nil {
		return nil, errors.New("dnscfg: nil runner")
	}
	if root == "" {
		return nil, errors.New("dnscfg: empty root")
	}
	switch goos {
	case "linux":
		return detectResolved(r, root), nil
	case "darwin":
		return newResolverDir(r, root, exists), nil
	}
	return &none{why: "relnet does not configure the system resolver on " + goos}, nil
}

// ifaceExists reports whether the OS has an interface called name.
func ifaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

// Warning explains why c configured less than asked: no usable system
// resolver (ModeNone, with instructions), or domains left alone because
// another relnet agent or a file relnet does not manage already has them.
// "" = everything asked for is in place (also for Configurators that do not
// report, such as dnscfg/fake).
func Warning(c Configurator) string {
	if w, ok := c.(interface{ Warning() string }); ok {
		return w.Warning()
	}
	return ""
}

// Domains is what the last Set actually configured (a subset of
// Settings.Domains, see Warning); nil after Clear, in ModeNone, and for
// Configurators that do not report.
func Domains(c Configurator) []string {
	if d, ok := c.(interface{ Domains() []string }); ok {
		return d.Domains()
	}
	return nil
}

// checkSettings validates s (everything ends up in argv or in a file name)
// and returns it with the domains lowercased and deduplicated.
func checkSettings(s Settings) (Settings, error) {
	if err := execx.CheckIfname(s.Iface); err != nil {
		return s, fmt.Errorf("dnscfg: %w", err)
	}
	a := s.Server.Addr()
	if !s.Server.IsValid() || s.Server.Port() == 0 || !a.Is4() || a.IsUnspecified() || a.IsMulticast() {
		return s, fmt.Errorf("dnscfg: invalid server %s (want an IPv4 address and a port)", s.Server)
	}
	var doms []string
	for _, d := range s.Domains {
		d = strings.ToLower(d)
		if !validDomain(d) {
			return s, fmt.Errorf("dnscfg: invalid domain %q", d)
		}
		if !slices.Contains(doms, d) {
			doms = append(doms, d)
		}
	}
	s.Domains = doms
	var search []string
	for _, d := range s.Search {
		d = strings.ToLower(d)
		if !validDomain(d) {
			return s, fmt.Errorf("dnscfg: invalid search domain %q", d)
		}
		if !slices.Contains(search, d) {
			search = append(search, d)
		}
	}
	s.Search = search
	return s, nil
}

// Search is the search domains the last Set actually configured (M5:
// short names; a subset of Settings.Search, see Warning); nil after Clear,
// in ModeNone, and for Configurators that do not report.
func Search(c Configurator) []string {
	if d, ok := c.(interface{ Search() []string }); ok {
		return d.Search()
	}
	return nil
}

// validDomain accepts lowercase LDH names ("mesh", "lab.mesh"): labels of
// 1-63 chars of [a-z0-9-], not starting or ending with '-', 253 at most,
// no trailing dot. That also keeps them safe as file names.
func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range []byte(l) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// none configures nothing. It remembers the last Settings so its warning
// can say exactly where the resolver is.
type none struct {
	why string

	mu  sync.Mutex
	set *Settings
}

func (*none) Mode() string { return ModeNone }

func (n *none) Set(ctx context.Context, s Settings) error {
	s, err := checkSettings(s)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.set = &s
	n.mu.Unlock()
	return nil
}

func (n *none) Clear(ctx context.Context) error {
	n.mu.Lock()
	n.set = nil
	n.mu.Unlock()
	return nil
}

func (*none) Domains() []string { return nil }

func (n *none) Warning() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	srv, doms, name := "the relnet DNS server (relnet status)", "the mesh domains", "<name>.mesh"
	dig := "dig @<ip> -p <port> " + name
	if n.set != nil {
		srv = n.set.Server.String()
		if len(n.set.Domains) > 0 {
			doms = strings.Join(n.set.Domains, ", ")
			name = "<name>." + n.set.Domains[0]
		}
		dig = fmt.Sprintf("dig @%s -p %d %s", n.set.Server.Addr(), n.set.Server.Port(), name)
	}
	return fmt.Sprintf("%s, so the system resolver was left untouched: %s resolve only when asked to %s directly (%s). "+
		"To resolve them everywhere, use systemd-resolved (with /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf) "+
		"or forward %s to %s in your resolver (dnsmasq: server=/<domain>/<ip>#<port>)",
		n.why, doms, srv, dig, doms, srv)
}

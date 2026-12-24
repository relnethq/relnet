package dns

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"relnet/internal/execx"
)

// SystemUpstreams are the resolvers this machine uses itself: what an exit
// node forwards its clients' queries to (Q26, PROTOCOL-M6 5.1 [SP6]).
// Linux: the servers of systemd-resolved per link (`resolvectl dns`), not
// its stub, leaving out the links called relnet* and every address of the
// mesh; without resolved, the nameservers of <root>/etc/resolv.conf.
// macOS: the default resolvers of `scutil --dns` (those without a domain).
// Never the mesh, the resolved stub (127.0.0.53/54) nor link-local
// addresses. Port 53 unless resolved says otherwise.
func SystemUpstreams(ctx context.Context, r execx.Runner, root string) ([]netip.AddrPort, error) {
	return systemUpstreams(ctx, runtime.GOOS, r, root)
}

func systemUpstreams(ctx context.Context, goos string, r execx.Runner, root string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	switch goos {
	case "darwin":
		b, err := r.Run(ctx, "scutil", "--dns")
		if err != nil {
			return nil, err
		}
		out = parseScutilDNS(b)
	default:
		if b, err := r.Run(ctx, "resolvectl", "dns"); err == nil {
			out = parseResolvectlDNS(b)
		}
		if len(out) == 0 {
			b, err := os.ReadFile(filepath.Join(root, "etc", "resolv.conf"))
			if err != nil {
				return nil, err
			}
			out = parseResolvConf(b)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("dns: no system resolver outside the mesh")
	}
	return out, nil
}

// addUpstream appends s ("ip", "ip:port", "ip%if", "ip#name") if usable.
func addUpstream(out []netip.AddrPort, s string) []netip.AddrPort {
	s, _, _ = strings.Cut(s, "#")
	var ap netip.AddrPort
	if a, err := netip.ParseAddr(s); err == nil {
		ap = netip.AddrPortFrom(a, 53)
	} else if p, err := netip.ParseAddrPort(s); err == nil {
		ap = p
	} else {
		return out
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if ap.Addr().Zone() != "" || ap.Addr().IsLinkLocalUnicast() || !usableUpstream(ap) || slices.Contains(out, ap) {
		return out
	}
	return append(out, ap)
}

// parseResolvectlDNS reads `resolvectl dns`: "Global: 1.1.1.1" and
// "Link 2 (eth0): 192.168.1.1 fe80::1%2"; relnet's links are skipped.
func parseResolvectlDNS(b []byte) []netip.AddrPort {
	var out []netip.AddrPort
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		head, srvs, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		head = strings.TrimSpace(head)
		if strings.HasPrefix(head, "Link ") {
			open, cls := strings.Index(head, "("), strings.LastIndex(head, ")")
			if open < 0 || cls < open || strings.HasPrefix(head[open+1:cls], "relnet") {
				continue
			}
		} else if head != "Global" {
			continue
		}
		for _, f := range strings.Fields(srvs) {
			out = addUpstream(out, f)
		}
	}
	return out
}

// parseResolvConf reads the nameserver lines of resolv.conf.
func parseResolvConf(b []byte) []netip.AddrPort {
	var out []netip.AddrPort
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			out = addUpstream(out, f[1])
		}
	}
	return out
}

// parseScutilDNS reads the first section of `scutil --dns` ("DNS
// configuration", not the scoped one): nameservers of the resolvers
// without "domain" (the default ones), in resolver order.
func parseScutilDNS(b []byte) []netip.AddrPort {
	var out []netip.AddrPort
	var cur []string
	domain := false
	flush := func() {
		if !domain {
			for _, s := range cur {
				out = addUpstream(out, s)
			}
		}
		cur, domain = nil, false
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sections := 0
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(l, "DNS configuration"):
			sections++
			if sections > 1 {
				flush()
				return out
			}
		case strings.HasPrefix(l, "resolver #"):
			flush()
		case strings.HasPrefix(l, "domain"):
			domain = true
		case strings.HasPrefix(l, "nameserver["):
			if _, v, ok := strings.Cut(l, ":"); ok {
				cur = append(cur, strings.TrimSpace(v))
			}
		}
	}
	flush()
	return out
}

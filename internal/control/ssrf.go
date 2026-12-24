package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// SSRF guard for webhooks (P11, S7). By default URLs whose host is or
// resolves to a non-public address are refused at creation, and the dialer
// re-checks the address it actually connects to, so a DNS answer that
// changes after validation (rebinding) is caught too. IPv6 addresses that
// carry an IPv4 one (NAT64, 6to4, IPv4-compatible) are judged by it.
// Config.WebhookAllowPrivate (relnet control -webhook-allow-private) turns
// the guard off: webhooks to the LAN, labs. Redirects are never followed,
// guard or not.

// nonPublic are ranges that are not globally routable unicast (besides what
// netip's predicates already cover).
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT, and relnet's own mesh
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, broadcast
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments (Teredo, ORCHIDv2...)
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("::/96"),           // IPv4-compatible (deprecated)
}

var (
	nat64  = netip.MustParsePrefix("64:ff9b::/96") // well-known NAT64 prefix
	sixTo4 = netip.MustParsePrefix("2002::/16")
)

// embeddedIPv4 is the IPv4 address an IPv6 one carries through a NAT64
// gateway (64:ff9b::/96, last 32 bits) or 6to4 (2002::/16, bits 16-47).
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixTo4.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// publicAddr reports whether a is a globally routable unicast address.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() || !a.IsGlobalUnicast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	if v4, ok := embeddedIPv4(a); ok {
		return publicAddr(v4)
	}
	return true
}

var errForbiddenDest = errors.New("destination address is not public (relnet control -webhook-allow-private allows it)")

// denyPrivateControl is a net.Dialer.Control that refuses non-public
// destinations: it sees the resolved address right before connect.
func denyPrivateControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("webhook dial %q: %w", address, err)
	}
	if !publicAddr(ap.Addr()) {
		return fmt.Errorf("%s: %w", ap.Addr(), errForbiddenDest)
	}
	return nil
}

// lookupFunc resolves a host name (tests inject one to simulate rebinding).
type lookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// guardedDial resolves with lookup and dials each address in turn through a
// dialer whose Control refuses non-public addresses.
func guardedDial(lookup lookupFunc) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: denyPrivateControl}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		var first error
		for _, ip := range ips {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return c, nil
			}
			if first == nil {
				first = err
			}
		}
		if first == nil {
			first = fmt.Errorf("%s: no addresses", host)
		}
		return nil, first
	}
}

// validateWebhookURL checks a webhook URL. It returns a 422 apiError: field
// validation_failed for malformed URLs, webhook_url_forbidden when the
// private-destination guard refuses it. It may resolve DNS: never call it
// while holding the database.
func (s *Server) validateWebhookURL(ctx context.Context, raw string) error {
	bad := func(format string, a ...any) error {
		var v validation
		v.add("url", format, a...)
		return v.err()
	}
	if len(raw) > 2048 {
		return bad("at most 2048 characters")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" || u.Opaque != "" {
		return bad("must be an absolute http:// or https:// URL")
	}
	if !s.webhookDenyPrivate {
		return nil
	}
	forbidden := func(format string, a ...any) error {
		return errf(422, "webhook_url_forbidden", format, a...)
	}
	host := u.Hostname()
	var ips []netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ips = []netip.Addr{a}
	} else {
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err = s.wh.lookup(lctx, host)
		if err != nil || len(ips) == 0 {
			return forbidden("cannot resolve %q, and private destinations are denied", host)
		}
	}
	for _, a := range ips {
		if !publicAddr(a) {
			return forbidden("%s resolves to %s, which is not a public address (private destinations are denied)", host, a)
		}
	}
	return nil
}

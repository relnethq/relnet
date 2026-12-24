package control

import (
	"context"
	"database/sql"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// The network's own DNS domain (networks.dns_domain, DnsConfig.domain) and
// the switch of its whole DNS (dns_enabled, DnsConfig.enabled).

const (
	// FreshDNSSuffix is the domain of a new installation;
	// legacyDNSSuffix the one of those from before networks had their own.
	FreshDNSSuffix  = "relnet"
	legacyDNSSuffix = "mesh"

	// oldDomainFor is how long the previous domain keeps answering after a
	// change.
	oldDomainFor = 30 * 24 * time.Hour

	// maxDomainLen leaves room for <tag>.tag.<network>.<domain> in the 253
	// characters of a name.
	maxDomainLen = 253 - len(".tag.") - len(".") - 2*63
)

// ResolveDNSSuffix is the domain of a server started with -dns-suffix flag.
// Without it ("") it is the one its database keeps (meta.dns_suffix), and
// the first time "mesh" for a database that has networks, from before it was
// kept, or "relnet" for a new one; that is stored, so a later start agrees.
// With SQLite a given flag is stored too; in a cluster checkClusterConfig
// compares it with the others'.
func ResolveDNSSuffix(ctx context.Context, db *sql.DB, flag string, cluster bool) (string, error) {
	if flag != "" {
		if cluster {
			return flag, nil
		}
		_, err := db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('dns_suffix', ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value`, flag)
		return flag, err
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM networks`).Scan(&n); err != nil {
		return "", err
	}
	v := FreshDNSSuffix
	if n > 0 {
		v = legacyDNSSuffix
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('dns_suffix', ?) ON CONFLICT DO NOTHING`, v); err != nil {
		return "", err
	}
	return v, db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'dns_suffix'`).Scan(&v)
}

// domainOf is a network's domain: its own, or the server's.
func (s *Server) domainOf(own sql.NullString) string {
	if own.Valid {
		return own.String
	}
	return s.suffix
}

// dnsDomains are the domains n answers: the current one, then the previous
// one while its time lasts.
func (s *Server) dnsDomains(n *networkRow) []string {
	out := []string{strings.ToLower(strings.Trim(s.domainOf(n.dnsDomain), "."))}
	if n.dnsOldDomain.Valid && n.dnsOldUntil.Valid && n.dnsOldUntil.Int64 > ms(s.now()) && n.dnsOldDomain.String != out[0] {
		out = append(out, n.dnsOldDomain.String)
	}
	return out
}

// dnsDomainJSON is the part of DnsConfig about the domain. old_domain is
// the previous one while it still answers.
type dnsDomainJSON struct {
	Domain         string     `json:"domain"`
	Enabled        bool       `json:"enabled"`
	OldDomain      *string    `json:"old_domain"`
	OldDomainUntil *time.Time `json:"old_domain_until"`
}

func (s *Server) dnsDomainJSON(n *networkRow) dnsDomainJSON {
	ds := s.dnsDomains(n)
	out := dnsDomainJSON{Domain: ds[0], Enabled: n.dnsEnabled}
	if len(ds) > 1 {
		out.OldDomain, out.OldDomainUntil = &ds[1], optTime(n.dnsOldUntil)
	}
	return out
}

// setDNSDomain changes n (not the database) to domain, and reports whether
// it is another one. The domain it had keeps answering for oldDomainFor;
// one from an earlier change stops. reqHost is the Host the request came to.
func (s *Server) setDNSDomain(n *networkRow, domain, reqHost string) (bool, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	cur := s.dnsDomains(n)[0]
	if d == cur {
		return false, nil
	}
	if msg := s.badDomain(d, reqHost); msg != "" {
		var v validation
		v.add("domain", "%s", msg)
		return false, v.err()
	}
	n.dnsDomain = sql.NullString{String: d, Valid: true}
	n.dnsOldDomain = sql.NullString{String: cur, Valid: cur != ""}
	n.dnsOldUntil = sql.NullInt64{Int64: ms(s.now().Add(oldDomainFor)), Valid: cur != ""}
	return true, nil
}

// badDomain says why d cannot be a network's domain ("" = it can). Every
// machine sends the whole domain to relnet, so it must not be one that
// something else answers.
func (s *Server) badDomain(d, reqHost string) string {
	last := d[strings.LastIndexByte(d, '.')+1:]
	switch {
	case d == "" || !dnsDomain(d) || strings.Contains(d, "_"):
		return "must be a domain of lowercase letters, digits and hyphens, like relnet or net.example.com"
	case len(d) > maxDomainLen:
		return "is too long: machine and network names go in front of it"
	case strings.Trim(last, "0123456789") == "":
		return "must not end in a number: it would read as an IP address"
	case slices.Contains([]string{"local", "localhost", "arpa", "invalid", "onion"}, last):
		return "." + last + " is reserved: operating systems resolve it on their own"
	}
	// An unlisted single label ("relnet") is its own suffix too, but not an
	// ICANN one.
	if ps, icann := publicsuffix.PublicSuffix(d); ps == d && (icann || strings.Contains(d, ".")) {
		return "." + d + " is a public ending of the Internet: machines would lose every site under it"
	}
	for _, h := range s.ownHosts(reqHost) {
		if h == d || strings.HasSuffix(h, "."+d) {
			return d + " contains " + h + ", which machines need to reach this server; use a name under it, like net." + d
		}
	}
	return ""
}

// ownHosts are the host names agents and people need to reach the control
// server, its relay and the identity provider.
func (s *Server) ownHosts(reqHost string) []string {
	urls := []string{s.basePublicURL, s.relayCfg.URL, "//" + reqHost}
	if s.oidcCfg != nil {
		urls = append(urls, s.oidcCfg.Issuer)
	}
	var out []string
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if h != "" && net.ParseIP(h) == nil && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// checkDomainUpstreams refuses a new domain of n that overlaps its split
// DNS.
func (s *Server) checkDomainUpstreams(n *networkRow, ups []dnsUpstreamJSON) error {
	d := s.dnsDomains(n)[0]
	for _, u := range ups {
		if domainsOverlap(d, u.Domain) {
			var v validation
			v.add("domain", "%s overlaps the split DNS domain %s", d, u.Domain)
			return v.err()
		}
	}
	return nil
}

// domainsOverlap: the same domain, or one inside the other.
func domainsOverlap(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

// sweepDNS forgets the previous domains whose time ended, and tells the
// agents.
func (s *Server) sweepDNS(ctx context.Context) error {
	now := ms(s.now())
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM networks WHERE dns_old_until <= ?`, now).Scan(&n); err != nil || n == 0 {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		rows, err := tx.QueryContext(ctx, `SELECT pk FROM networks WHERE dns_old_until <= ?`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		var pks []int64
		for rows.Next() {
			var pk int64
			if err := rows.Scan(&pk); err != nil {
				return err
			}
			pks = append(pks, pk)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for _, pk := range pks {
			if _, err := tx.ExecContext(ctx, `UPDATE networks SET dns_old_domain = NULL, dns_old_until = NULL WHERE pk = ?`, pk); err != nil {
				return err
			}
			ch.bump(pk)
		}
		return nil
	})
}

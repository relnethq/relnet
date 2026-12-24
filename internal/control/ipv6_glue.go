package control

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"relnet/internal/policy"
)

// IPv6 glue (M6, stream V; docs/PROTOCOL-M6.md "IPv6"). Signatures frozen
// by the assertions in server.go.
//
// Addresses (Q11): meta.ula48 is a random RFC 4193 /48 per installation
// (never fd52:4c4e:6574::/48, pathbind's); a network with IPv6 gets the
// /64 ula48 + ip6_subnet (16 random bits, kept when IPv6 is turned off);
// a node's address is that /64 with its IPv4 mesh address in the last 32
// bits (100.64.0.5 → <64>::6440:5), injective inside the /10, so nothing
// else is allocated. IPv6 is off by default and turned on per network
// (Q12); turning it off keeps nodes.ip6 so the same addresses come back.

// ula48Cache is meta.ula48 per database: written once by ensureMeta and
// never changed, so it is read once. networkJSON has no transaction (and
// SQLite has a single connection, held by the caller's transaction), so
// the hooks that do fill it.
var ula48Cache sync.Map // *sql.DB → netip.Prefix

// errNoULA: meta.ula48 missing or invalid (fail closed: no IPv6 at all).
var errNoULA = errors.New("meta.ula48 is missing or not a valid ULA /48")

// validULA48: an fd00::/8 /48 that does not overlap pathbind's prefix.
func validULA48(p netip.Prefix) bool {
	return p.IsValid() && p.Bits() == 48 && p == p.Masked() && p.Addr().Is6() && !p.Addr().Is4In6() &&
		p.Addr().As16()[0] == 0xfd && !p.Overlaps(pathbindULA)
}

// ula48 is meta.ula48 (cached), read through q.
func (s *Server) ula48(ctx context.Context, q querier) (netip.Prefix, error) {
	if s.db != nil {
		if v, ok := ula48Cache.Load(s.db); ok {
			return v.(netip.Prefix), nil
		}
	}
	var v string
	if err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'ula48'`).Scan(&v); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return netip.Prefix{}, errNoULA
		}
		return netip.Prefix{}, err
	}
	p, err := netip.ParsePrefix(v)
	if err != nil || !validULA48(p) {
		return netip.Prefix{}, errNoULA
	}
	if s.db != nil {
		ula48Cache.Store(s.db, p)
	}
	return p, nil
}

// initIPv6 reads meta.ula48 into the cache so networkJSON has it from the
// start. Not called by New yet (server.go is frozen): the hooks fill the cache and
// networkIP6Prefix reads it when no connection is in use.
func (s *Server) initIPv6() {
	if s.db != nil {
		_, _ = s.ula48(context.Background(), s.db)
	}
}

// net64 is the /64 of subnet sub inside ula (a /48).
func net64(ula netip.Prefix, sub uint16) netip.Prefix {
	a := ula.Addr().As16()
	binary.BigEndian.PutUint16(a[6:8], sub)
	return netip.PrefixFrom(netip.AddrFrom16(a), 64)
}

// viaSubnet is meta.via_subnet (M8, ensureMeta): the subnet of ula48 that
// holds the 4via6 addresses.
func viaSubnet(ctx context.Context, q querier) (uint16, error) {
	var v string
	if err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'via_subnet'`).Scan(&v); err != nil {
		return 0, fmt.Errorf("meta.via_subnet: %w", err)
	}
	n, err := strconv.ParseUint(v, 16, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("meta.via_subnet %q is not a subnet", v)
	}
	return uint16(n), nil
}

// via64Cache is the via /64 per database (written once, like ula48).
var via64Cache sync.Map // *sql.DB → netip.Prefix

// via64 is the installation's 4via6 /64 (M8): ula48 + via_subnet.
func (s *Server) via64(ctx context.Context, q querier) (netip.Prefix, error) {
	if s.db != nil {
		if v, ok := via64Cache.Load(s.db); ok {
			return v.(netip.Prefix), nil
		}
	}
	ula, err := s.ula48(ctx, q)
	if err != nil {
		return netip.Prefix{}, err
	}
	sub, err := viaSubnet(ctx, q)
	if err != nil {
		return netip.Prefix{}, err
	}
	p := net64(ula, sub)
	if s.db != nil {
		via64Cache.Store(s.db, p)
	}
	return p, nil
}

// embed4 is p64's address whose last 32 bits are ip4 (Q11).
func embed4(p64 netip.Prefix, ip4 netip.Addr) netip.Addr {
	a, b := p64.Addr().As16(), ip4.As4()
	copy(a[12:], b[:])
	return netip.AddrFrom16(a)
}

// nodeIP6 is the IPv6 mesh address of the node with IPv4 mesh address ip4
// in the network whose /64 is p64.
func nodeIP6(p64 netip.Prefix, ip4 string) (string, error) {
	a, err := netip.ParseAddr(ip4)
	if err != nil || !a.Is4() || !meshPrefix.Contains(a) {
		return "", fmt.Errorf("ipv6: node address %q is not a mesh IPv4", ip4)
	}
	return embed4(p64, a).String(), nil
}

// allocateIP6 is the IPv6 mesh address of a new node of network netPK
// whose IPv4 mesh address is ip4: the network's /64 plus ip4 (Q11), or
// NULL while the network has IPv6 off (turning it on fills it in).
func (s *Server) allocateIP6(ctx context.Context, tx *sql.Tx, netPK int64, ip4 string) (sql.NullString, error) {
	var (
		on  bool
		sub sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx, `SELECT ipv6, ip6_subnet FROM networks WHERE pk = ?`, netPK).Scan(&on, &sub); err != nil {
		return sql.NullString{}, err
	}
	if !on || !sub.Valid {
		return sql.NullString{}, nil
	}
	ula, err := s.ula48(ctx, tx)
	if err != nil {
		return sql.NullString{}, err
	}
	a, err := nodeIP6(net64(ula, uint16(sub.Int64)), ip4)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: a, Valid: true}, nil
}

// networkIPv6 turns IPv6 on or off for network n (PATCH ipv6, in tx;
// updateNetwork then writes nothing else of it, bumps and emits
// network.updated): it updates networks.ipv6, gives the network its
// ip6_subnet (once; kept when turned off) and every node without one its
// ip6. Off keeps nodes.ip6 (the maps stop carrying them: netmapIPv6 and
// policyIPv6 read networks.ipv6).
func (s *Server) networkIPv6(ctx context.Context, tx *sql.Tx, ch *txState, n *networkRow, on bool) error {
	if !on {
		_, err := tx.ExecContext(ctx, `UPDATE networks SET ipv6 = 0 WHERE pk = ?`, n.pk)
		return err
	}
	ula, err := s.ula48(ctx, tx)
	if err != nil {
		return err
	}
	if !n.ip6Subnet.Valid {
		sub, err := freeIP6Subnet(ctx, tx, rand.Reader)
		if err != nil {
			return err
		}
		n.ip6Subnet = sql.NullInt64{Int64: int64(sub), Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE networks SET ipv6 = 1, ip6_subnet = ? WHERE pk = ?`, n.ip6Subnet.Int64, n.pk); err != nil {
		return err
	}
	p64 := net64(ula, uint16(n.ip6Subnet.Int64))
	rows, err := tx.QueryContext(ctx, `SELECT pk, ip FROM nodes WHERE network_pk = ? AND ip6 IS NULL ORDER BY pk`, n.pk)
	if err != nil {
		return err
	}
	type todo struct {
		pk int64
		ip string
	}
	var nodes []todo
	for rows.Next() {
		var t todo
		if err := rows.Scan(&t.pk, &t.ip); err != nil {
			rows.Close()
			return err
		}
		nodes = append(nodes, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, t := range nodes {
		a, err := nodeIP6(p64, t.ip)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET ip6 = ? WHERE pk = ?`, a, t.pk); err != nil {
			return err
		}
	}
	return nil
}

// freeIP6Subnet draws 16 random bits no other network uses (subnet 0 is
// skipped: a recognisable /64 is easier to confuse between networks; M8:
// so is meta.via_subnet, the 4via6 /64).
func freeIP6Subnet(ctx context.Context, tx *sql.Tx, random io.Reader) (uint16, error) {
	via, err := viaSubnet(ctx, tx)
	if err != nil {
		return 0, err
	}
	for range 64 {
		var b [2]byte
		if _, err := io.ReadFull(random, b[:]); err != nil {
			return 0, err
		}
		sub := binary.BigEndian.Uint16(b[:])
		if sub == 0 || sub == via {
			continue
		}
		var c int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM networks WHERE ip6_subnet = ?`, int64(sub)).Scan(&c); err != nil {
			return 0, err
		}
		if c == 0 {
			return sub, nil
		}
	}
	return 0, errors.New("ipv6: could not find a free /64")
}

// networkIP6Prefix is Network.ipv6.prefix: the network's /64 inside
// meta.ula48 while IPv6 is on, nil otherwise. It has no transaction: it
// reads the cache, or the database only when no connection is in use
// (with SQLite's single connection, a caller inside a transaction holds
// it; reading then would deadlock). netmapIPv6 sets the map's own.
func (s *Server) networkIP6Prefix(n *networkRow) *string {
	if !n.ipv6 || !n.ip6Subnet.Valid || s.db == nil {
		return nil
	}
	v, ok := ula48Cache.Load(s.db)
	if !ok {
		if s.dialect == dialectSQLite && s.db.Stats().InUse > 0 {
			return nil
		}
		p, err := s.ula48(context.Background(), s.db)
		if err != nil {
			return nil
		}
		v = p
	}
	str := net64(v.(netip.Prefix), uint16(n.ip6Subnet.Int64)).String()
	return &str
}

// exitRoute6 is the IPv6 exit node's route (::/0).
var exitRoute6 = netip.MustParsePrefix("::/0")

// policyIPv6 sets, in a policyInput, nodeRow.policyIP6 of the nodes whose
// network has IPv6 and that announce capIPv6 (the only ip6 policy.Compute
// and the maps use) and nodeRow.exitNodeV6 of the usable IPv6 exit nodes:
// usable IPv4 exit nodes (s.policyRoutes) with ::/0 approved and primary
// and both capabilities. ::/0 is never a subnet route.
func (s *Server) policyIPv6(ctx context.Context, q querier, netPK int64, in *policyInput) error {
	for _, n := range in.byID {
		n.policyIP6, n.exitNodeV6 = netip.Addr{}, false
		n.policyRoutes = slices.DeleteFunc(n.policyRoutes, func(p netip.Prefix) bool { return p == exitRoute6 })
	}
	var on bool
	if err := q.QueryRowContext(ctx, `SELECT ipv6 FROM networks WHERE pk = ?`, netPK).Scan(&on); err != nil {
		return err
	}
	if !on {
		return nil
	}
	if _, err := s.ula48(ctx, q); err != nil {
		return err
	}
	for _, n := range in.byID {
		if n.ip6 == "" || !n.hasCap(capIPv6) {
			continue
		}
		a, err := netip.ParseAddr(n.ip6)
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || !a.IsPrivate() || pathbindULA.Contains(a) {
			continue // fail closed: a bad stored address is no address
		}
		n.policyIP6 = a
	}
	rows, err := q.QueryContext(ctx, `SELECT n.id FROM node_routes r JOIN nodes n ON n.pk = r.node_pk
		WHERE n.network_pk = ? AND r.prefix = ? AND r.approved_at IS NOT NULL AND r.primary_since IS NOT NULL`,
		netPK, exitRoute6.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if n := in.byID[id]; n != nil && n.exitNode && n.policyIP6.IsValid() && n.hasCap(capRoutes) {
			n.exitNodeV6 = true
		}
	}
	return rows.Err()
}

// netmapIPv6 adds IPv6 to m (Q13, double gating): ip6 of self and of each
// peer, and ip6/128 in the peer's allowed_ips, only when the network has
// IPv6 and both self and the peer announce capIPv6. stripForCaps removes
// everything IPv6 for a self without capIPv6 anyway.
func (s *Server) netmapIPv6(ctx context.Context, q querier, net *networkRow, self *nodeRow, in *policyInput, views []policy.View, m *netMapJSON) error {
	if !net.ipv6 || !net.ip6Subnet.Valid {
		return nil
	}
	ula, err := s.ula48(ctx, q)
	if err != nil {
		return err
	}
	prefix := net64(ula, uint16(net.ip6Subnet.Int64)).String()
	m.Network.IPv6 = &networkIPv6JSON{Enabled: true, Prefix: &prefix}
	sr := in.byID[self.ID]
	if sr == nil || !sr.policyIP6.IsValid() || !self.hasCap(capIPv6) {
		return nil // self without IPv6: its peers are IPv4 only to it
	}
	a := sr.policyIP6.String()
	m.Self.IP6 = &a
	for i := range m.Peers {
		p := &m.Peers[i]
		pr := in.byID[p.ID]
		if pr == nil || !pr.policyIP6.IsValid() {
			continue
		}
		a := pr.policyIP6.String()
		p.IP6 = &a
		ips := make([]string, 0, len(p.AllowedIPs)+1)
		ips = append(ips, p.AllowedIPs[:min(1, len(p.AllowedIPs))]...)
		ips = append(ips, a+"/128")
		p.AllowedIPs = append(ips, p.AllowedIPs[min(1, len(p.AllowedIPs)):]...)
	}
	return nil
}

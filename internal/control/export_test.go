package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/netip"
	"time"

	"relnet/internal/pgdb"
	"relnet/internal/policy"
)

// Test-only access to internals for package control_test (M3 F0; only the
// integrator edits this file).

// Migrations are the schema migrations (index i takes user_version i to i+1).
var Migrations = migrations

// VisibleToCalls is how many times visibleTo ran (relay hot-path checks).
func (s *Server) VisibleToCalls() int64 { return s.visibleToCalls.Load() }

// VisibleTo runs visibleTo for network (ID or name) on the live database.
func (s *Server) VisibleTo(ctx context.Context, network string) (map[[32]byte]map[[32]byte]bool, error) {
	n, err := s.resolveNetwork(ctx, s.db, network, &caller{})
	if err != nil {
		return nil, err
	}
	return s.visibleTo(ctx, s.db, n.pk)
}

// RulesJSON is the wire form of compiled rules (netmap allowed_in/out; M4
// F0 contract test).
func RulesJSON(rs []policy.Rule) ([]byte, error) { return json.Marshal(rulesJSON(rs, netip.Prefix{})) }

// NodePK is the row of node id (for NetMapJSON).
func (s *Server) NodePK(ctx context.Context, nodeID string) (int64, error) {
	var pk int64
	err := s.db.QueryRowContext(ctx, `SELECT pk FROM nodes WHERE id = ?`, nodeID).Scan(&pk)
	return pk, err
}

// NetMapJSON builds node pk's network map as the long-poll would and
// encodes it (benchmarks of a whole-network bump).
func (s *Server) NetMapJSON(ctx context.Context, pk int64) ([]byte, error) {
	m, err := s.buildNetMap(ctx, pk)
	if err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// TxRetries is how many transactions s ran again (M5: SERIALIZABLE
// conflicts on PostgreSQL, errRetryTx).
func TxRetries(s *Server) int64 { return s.txRetries.Load() }

// StripForCapsJSON (M6 F0 contract test) decodes a NetMap, applies
// stripForCaps for a node announcing caps and encodes it again.
func StripForCapsJSON(caps []string, in []byte) ([]byte, error) {
	var m netMapJSON
	if err := json.Unmarshal(in, &m); err != nil {
		return nil, err
	}
	if m.DNS != nil && m.DNS.Via != nil { // what buildNetMap keeps aside
		m.via64, _ = netip.ParsePrefix(m.DNS.Via.Prefix)
	}
	(&Server{}).stripForCaps(&nodeRow{nodeJSON: nodeJSON{Capabilities: normCapabilities(caps)}}, &m)
	return json.Marshal(m)
}

// ULA48 is meta.ula48 of db (M6: the /48 of the mesh's IPv6).
func ULA48(db *sql.DB) (string, error) {
	var v string
	err := db.QueryRow(`SELECT value FROM meta WHERE key = 'ula48'`).Scan(&v)
	return v, err
}

// ViaSubnet is meta.via_subnet of db (M8).
func ViaSubnet(db *sql.DB) (uint16, error) { return viaSubnet(context.Background(), db) }

// FreeIP6Subnet draws a network subnet as turning IPv6 on does (M8: never
// the via one).
func FreeIP6Subnet(tx *sql.Tx, random io.Reader) (uint16, error) {
	return freeIP6Subnet(context.Background(), tx, random)
}

// MigratePGTo applies the PostgreSQL schema steps up to version v (M6 F0:
// the v7 → v8 migration test on PostgreSQL).
func MigratePGTo(db *sql.DB, v int) error {
	return pgdb.Migrate(db, pgSteps()[:v-pgBaselineVersion+1])
}

// Passwords: a cheap PBKDF2 in tests (the real cost is 600k iterations).
func init() { pbkdf2Iterations = 1000 }

// TOTPCode is the authenticator app's code of secret (base32) at t.
func TOTPCode(secret string, t time.Time) string {
	b, err := totpB32.DecodeString(secret)
	if err != nil {
		panic(err)
	}
	return totpCode(b, t.Unix()/totpStep)
}

// SpendTOTPAttempts uses up the two-factor attempts of user pk.
func (s *Server) SpendTOTPAttempts(pk int64) {
	for s.limitTOTP(pk) == nil {
	}
}

// AgentRoute reports whether agentRoutes opens route to agent tokens.
func AgentRoute(route string) bool { return agentRoutes[route] }

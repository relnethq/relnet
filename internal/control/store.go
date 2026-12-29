package control

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"strings"

	_ "modernc.org/sqlite" // pure-Go driver, no cgo
)

// Times are stored as unix milliseconds; NULL means "never".
//
// migrations[i] takes the database from user_version i to i+1. Each runs in
// its own transaction together with the PRAGMA user_version bump, so a crash
// leaves the database at a well-defined version. Append-only: never edit a
// migration that has shipped.
var migrations = []string{schemaV1, schemaV2, schemaV3, schemaV4, schemaV5, schemaV6, schemaV7, schemaV8, schemaV9, schemaV10, schemaV11, schemaV12, schemaV13, schemaV14, schemaV15, schemaV16, schemaV17, schemaV18}

// schemaV1 is the M1 schema. It is idempotent (IF NOT EXISTS) because M1
// databases were created without setting user_version (they read as 0).
const schemaV1 = `
CREATE TABLE IF NOT EXISTS networks (
	pk         INTEGER PRIMARY KEY,
	id         TEXT NOT NULL UNIQUE,
	name       TEXT NOT NULL UNIQUE,
	version    INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
	pk           INTEGER PRIMARY KEY,
	id           TEXT NOT NULL UNIQUE,
	network_pk   INTEGER REFERENCES networks(pk) ON DELETE CASCADE,
	description  TEXT NOT NULL DEFAULT '',
	hash         BLOB NOT NULL UNIQUE,
	created_at   INTEGER NOT NULL,
	expires_at   INTEGER,
	last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS access (
	pk          INTEGER PRIMARY KEY,
	id          TEXT NOT NULL UNIQUE,
	network_pk  INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	subject     TEXT NOT NULL,
	target      TEXT NOT NULL,
	ports       TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	created_at  INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	revoked_at  INTEGER
);
CREATE INDEX IF NOT EXISTS access_network ON access(network_pk, pk);

CREATE TABLE IF NOT EXISTS auth_keys (
	pk          INTEGER PRIMARY KEY,
	id          TEXT NOT NULL UNIQUE,
	network_pk  INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	access_pk   INTEGER REFERENCES access(pk) ON DELETE CASCADE,
	description TEXT NOT NULL DEFAULT '',
	hash        BLOB NOT NULL UNIQUE,
	reusable    INTEGER NOT NULL,
	ephemeral   INTEGER NOT NULL,
	tags        TEXT NOT NULL DEFAULT '[]',
	node_ttl_ms INTEGER,
	uses        INTEGER NOT NULL DEFAULT 0,
	created_at  INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	revoked_at  INTEGER
);
CREATE INDEX IF NOT EXISTS auth_keys_network ON auth_keys(network_pk, pk);

CREATE TABLE IF NOT EXISTS nodes (
	pk           INTEGER PRIMARY KEY,
	id           TEXT NOT NULL UNIQUE,
	network_pk   INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	name         TEXT NOT NULL,
	ip           TEXT NOT NULL,
	public_key   TEXT NOT NULL,
	key_hash     BLOB NOT NULL UNIQUE,
	tags         TEXT NOT NULL DEFAULT '[]',
	subject      TEXT,
	ephemeral    INTEGER NOT NULL,
	auth_key_pk  INTEGER REFERENCES auth_keys(pk) ON DELETE SET NULL,
	access_pk    INTEGER REFERENCES access(pk) ON DELETE CASCADE,
	created_at   INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL,
	expires_at   INTEGER,
	UNIQUE (network_pk, name),
	UNIQUE (network_pk, ip),
	UNIQUE (network_pk, public_key)
);
CREATE INDEX IF NOT EXISTS nodes_expiry ON nodes(expires_at);

CREATE TABLE IF NOT EXISTS idempotency (
	scope      TEXT NOT NULL,
	key        TEXT NOT NULL,
	req_hash   BLOB NOT NULL,
	status     INTEGER NOT NULL DEFAULT 0, -- 0 = in progress
	body       BLOB,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (scope, key)
);
`

// schemaV2 (M2): network policy, node endpoints, processed end of access
// grants, the event outbox and webhooks.
const schemaV2 = `
ALTER TABLE networks ADD COLUMN policy TEXT NOT NULL DEFAULT 'open';

ALTER TABLE nodes ADD COLUMN endpoints   TEXT NOT NULL DEFAULT '[]';
ALTER TABLE nodes ADD COLUMN listen_port INTEGER;
ALTER TABLE nodes ADD COLUMN observed_ip TEXT;
CREATE INDEX nodes_access ON nodes(access_pk);

-- ended_at: when the sweeper (expiry) or a revoke processed the end of the
-- grant, so access.expired / access.revoked are emitted exactly once.
ALTER TABLE access ADD COLUMN ended_at INTEGER;
CREATE INDEX access_open_expiry ON access(ended_at, expires_at);

-- Event outbox, written in the same transaction as the change it describes.
-- No foreign key: events outlive their network (network.deleted).
CREATE TABLE events (
	seq        INTEGER PRIMARY KEY AUTOINCREMENT,
	id         TEXT NOT NULL UNIQUE,
	network_id TEXT,
	type       TEXT NOT NULL,
	data       TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX events_network ON events(network_id, seq);
CREATE INDEX events_created ON events(created_at);

CREATE TABLE webhooks (
	pk               INTEGER PRIMARY KEY,
	id               TEXT NOT NULL UNIQUE,
	network_pk       INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	url              TEXT NOT NULL,
	description      TEXT NOT NULL DEFAULT '',
	secret           BLOB NOT NULL,              -- AES-256-GCM sealed whsec_ (P12)
	event_types      TEXT NOT NULL DEFAULT '[]', -- JSON array; empty = all
	enabled          INTEGER NOT NULL DEFAULT 1,
	status           TEXT NOT NULL DEFAULT 'active', -- active | failing | disabled
	cursor_seq       INTEGER NOT NULL DEFAULT 0, -- last event seq delivered (or skipped)
	fail_since       INTEGER,
	next_attempt_at  INTEGER,
	last_error       TEXT,
	last_delivery_at INTEGER,
	created_at       INTEGER NOT NULL
);
CREATE INDEX webhooks_network ON webhooks(network_pk, pk);

CREATE TABLE webhook_deliveries (
	pk          INTEGER PRIMARY KEY,
	id          TEXT NOT NULL UNIQUE,
	webhook_pk  INTEGER NOT NULL REFERENCES webhooks(pk) ON DELETE CASCADE,
	event_seq   INTEGER NOT NULL,
	event_id    TEXT NOT NULL, -- kept so history survives event retention
	attempt     INTEGER NOT NULL,
	status_code INTEGER,
	error       TEXT,
	duration_ms INTEGER NOT NULL,
	created_at  INTEGER NOT NULL
);
CREATE INDEX webhook_deliveries_webhook ON webhook_deliveries(webhook_pk, pk);
`

// schemaV3 (M3): NAT traversal data of a node. probe_key is its ephemeral
// probe public key (base64; NULL = no NAT traversal); discovered_endpoints
// the endpoints its agent found (STUN, LAN), kept apart from the advertised
// ones. Relays are configuration, not data: no table.
const schemaV3 = `
ALTER TABLE nodes ADD COLUMN probe_key TEXT;
ALTER TABLE nodes ADD COLUMN discovered_endpoints TEXT NOT NULL DEFAULT '[]';
`

// schemaV4 (M4): SSO users and login flows, versioned ACL documents,
// retired keys (node keys and WireGuard keys of rotated nodes), DNS aliases,
// key rotation/expiry settings of a network, and per node: its SSO owner,
// key rotation state (the previous node key stays valid until the new one
// is first used, at most 24 h: prev_key_hash/prev_key_until) and key expiry.
// API tokens: the SSO user they belong to and the previous secret during a
// rotation's grace period. (This was first split into v4 and v5; F0a and F0b
// were frozen together, so it is one migration.)
const schemaV4 = `
CREATE TABLE users (
	pk            INTEGER PRIMARY KEY,
	id            TEXT NOT NULL UNIQUE,
	issuer        TEXT NOT NULL,
	sub           TEXT NOT NULL,
	email         TEXT NOT NULL,
	name          TEXT NOT NULL DEFAULT '',
	created_at    INTEGER NOT NULL,
	last_login_at INTEGER,
	UNIQUE (issuer, sub)
);
CREATE INDEX users_email ON users(email);

CREATE TABLE acls (
	pk         INTEGER PRIMARY KEY,
	network_pk INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	version    INTEGER NOT NULL,
	doc        TEXT NOT NULL,
	author     TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	UNIQUE (network_pk, version)
);

CREATE TABLE logins (
	pk           INTEGER PRIMARY KEY,
	id           TEXT NOT NULL UNIQUE,
	kind         TEXT NOT NULL,          -- admin | register | reauth
	poll_hash    BLOB NOT NULL UNIQUE,
	code         TEXT NOT NULL,
	state_hash   BLOB,
	nonce        TEXT,
	verifier     BLOB,                   -- sealed (secretbox)
	request      TEXT,
	requester_ip TEXT,
	network_pk   INTEGER REFERENCES networks(pk) ON DELETE CASCADE,
	node_pk      INTEGER REFERENCES nodes(pk) ON DELETE CASCADE,
	user_pk      INTEGER REFERENCES users(pk) ON DELETE CASCADE,
	status       TEXT NOT NULL DEFAULT 'pending',
	result       BLOB,                   -- sealed
	delivered    INTEGER NOT NULL DEFAULT 0,
	created_at   INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL
);
CREATE INDEX logins_expiry ON logins(expires_at);

CREATE TABLE retired_keys (
	hash       BLOB PRIMARY KEY,
	network_pk INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	node_id    TEXT NOT NULL,
	kind       TEXT NOT NULL,            -- node_key | wg
	retired_at INTEGER NOT NULL
);

ALTER TABLE networks ADD COLUMN acl_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE networks ADD COLUMN dns_aliases TEXT NOT NULL DEFAULT '[]';
ALTER TABLE networks ADD COLUMN key_rotation_ms INTEGER;
ALTER TABLE networks ADD COLUMN key_expiry_ms INTEGER;
ALTER TABLE networks ADD COLUMN human_key_expiry_ms INTEGER;

ALTER TABLE nodes ADD COLUMN owner_user_pk INTEGER REFERENCES users(pk) ON DELETE SET NULL;
ALTER TABLE nodes ADD COLUMN key_rotated_at INTEGER;
ALTER TABLE nodes ADD COLUMN key_expires_at INTEGER;
ALTER TABLE nodes ADD COLUMN rotate_requested_at INTEGER;
ALTER TABLE nodes ADD COLUMN prev_key_hash BLOB;
ALTER TABLE nodes ADD COLUMN prev_key_until INTEGER;
CREATE UNIQUE INDEX nodes_prev_key ON nodes(prev_key_hash) WHERE prev_key_hash IS NOT NULL;
CREATE INDEX nodes_owner ON nodes(owner_user_pk);

ALTER TABLE api_tokens ADD COLUMN user_pk INTEGER REFERENCES users(pk) ON DELETE CASCADE;
ALTER TABLE api_tokens ADD COLUMN prev_hash BLOB;
ALTER TABLE api_tokens ADD COLUMN prev_until INTEGER;
ALTER TABLE api_tokens ADD COLUMN rotated_at INTEGER;
CREATE UNIQUE INDEX api_tokens_prev ON api_tokens(prev_hash) WHERE prev_hash IS NOT NULL;
`

// schemaV5 (M4 integration): when an admin renewed (or a person
// reauthenticated) a node's key last, so a later change of the network's
// key expiry counts from max(rotation, renewal), not from the rotation
// alone (which would undo the renewal).
const schemaV5 = `
ALTER TABLE nodes ADD COLUMN key_renewed_at INTEGER;
`

// schemaV6 (M5, PROTOCOL-M5): subnet routes and exit nodes (node_routes,
// nodes.capabilities), DNS search and tag names per network, IdP groups of
// a user, the instance owning an in-progress idempotency key, the leader
// lease, the live instances and cluster-wide settings (meta). Shared
// numbering with PostgreSQL (store_pg.go): both engines run the same
// queries on the same logical schema.
const schemaV6 = `
CREATE TABLE node_routes (
	pk            INTEGER PRIMARY KEY,
	node_pk       INTEGER NOT NULL REFERENCES nodes(pk) ON DELETE CASCADE,
	prefix        TEXT NOT NULL,     -- canonical IPv4 prefix; 0.0.0.0/0 = exit node
	advertised_at INTEGER NOT NULL,
	approved_at   INTEGER,           -- NULL = not approved
	approved_by   TEXT,              -- token:<id> | auto:tag:<t> | user:<email>
	primary_since INTEGER,           -- NULL = not the primary of its prefix
	UNIQUE (node_pk, prefix)
);
CREATE INDEX node_routes_prefix ON node_routes(prefix);

ALTER TABLE nodes ADD COLUMN capabilities TEXT NOT NULL DEFAULT '[]';
ALTER TABLE networks ADD COLUMN dns_search INTEGER NOT NULL DEFAULT 0;
ALTER TABLE networks ADD COLUMN dns_tag_names INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN groups TEXT NOT NULL DEFAULT '[]';
ALTER TABLE users ADD COLUMN groups_updated_at INTEGER;
-- The instance running an in-progress key: in progress and its owner dead
-- (or older than 60 s) = abandoned.
ALTER TABLE idempotency ADD COLUMN owner TEXT;

CREATE TABLE leases (
	name     TEXT PRIMARY KEY,
	holder   TEXT NOT NULL,
	epoch    INTEGER NOT NULL,
	until_ms INTEGER NOT NULL
);
CREATE TABLE instances (
	id         TEXT PRIMARY KEY,
	url        TEXT NOT NULL,
	version    TEXT NOT NULL,
	started_at INTEGER NOT NULL,
	seen_at    INTEGER NOT NULL
);
-- secret_key_fp, dns_suffix, oidc_issuer, relay, idp_groups_version, ...
CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// schemaV7 (M5.1, docs/PROTOCOL-M51.md): a disabled node stays registered
// but leaves the network (no map shows it, its own map is empty).
// disabled_at NULL = enabled; disabled_reason is member_removed,
// idp_group_removed or admin; disabled_by who did it (user:<email>,
// token:<id>, idp). Translated for PostgreSQL by pgDDL like v6.
const schemaV7 = `
ALTER TABLE nodes ADD COLUMN disabled_at INTEGER;
ALTER TABLE nodes ADD COLUMN disabled_reason TEXT;
ALTER TABLE nodes ADD COLUMN disabled_by TEXT;
`

// schemaV8 (M6, docs/PROTOCOL-M6.md): IPv6 per network (ipv6,
// ip6_subnet: the 16 bits of its /64 inside meta.ula48) and per node
// (ip6, NULL = none), split DNS upstreams and exit DNS per network, LAN
// ingress per advertised route, the sealed refresh token of a user and the
// state of their group refresh, the capabilities and relay counters of an
// instance (relay mesh) and the key an auth key replaced (rotate).
// Additive (rolling upgrade: an M5.1 instance refuses a v8 database only
// when it starts). meta.ula48 is written by ensureMeta right after
// migrating. Translated for PostgreSQL by pgDDL like v6-v7.
const schemaV8 = `
ALTER TABLE networks ADD COLUMN ipv6 INTEGER NOT NULL DEFAULT 0;
ALTER TABLE networks ADD COLUMN ip6_subnet INTEGER;
CREATE UNIQUE INDEX networks_ip6_subnet ON networks(ip6_subnet) WHERE ip6_subnet IS NOT NULL;
ALTER TABLE networks ADD COLUMN dns_upstreams TEXT NOT NULL DEFAULT '[]';
ALTER TABLE networks ADD COLUMN dns_exit INTEGER NOT NULL DEFAULT 1;
ALTER TABLE nodes ADD COLUMN ip6 TEXT;
CREATE UNIQUE INDEX nodes_ip6 ON nodes(network_pk, ip6) WHERE ip6 IS NOT NULL;
ALTER TABLE node_routes ADD COLUMN lan_ingress INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN idp_refresh BLOB;
ALTER TABLE users ADD COLUMN idp_refresh_due_at INTEGER;
ALTER TABLE users ADD COLUMN idp_refreshed_at INTEGER;
ALTER TABLE users ADD COLUMN idp_refresh_error TEXT;
ALTER TABLE users ADD COLUMN idp_refresh_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN groups_source TEXT NOT NULL DEFAULT 'login';
CREATE INDEX users_refresh_due ON users(idp_refresh_due_at) WHERE idp_refresh IS NOT NULL;
ALTER TABLE instances ADD COLUMN capabilities TEXT NOT NULL DEFAULT '[]';
ALTER TABLE instances ADD COLUMN relay TEXT NOT NULL DEFAULT '{}';
ALTER TABLE auth_keys ADD COLUMN rotated_from TEXT;
`

// schemaV9 (M7, docs/PROTOCOL-M7.md): what the agent says it runs
// (agent_version, os; NULL = not reported, agents before M7) and whether a
// subnet router masquerades what it forwards (snat_routes: 1/0, NULL = not
// reported, an M6 agent: read as 1), and who created an auth key
// (created_by: user:<email> | token:<id>; NULL = before M7). meta.
// latest_release (JSON {tag, url, etag, checked_at, error}) is written by
// the leader's release check, no DDL. Additive (rolling upgrade: an M6
// instance refuses a v9 database only when it starts). Translated for
// PostgreSQL by pgDDL like v6-v8.
const schemaV9 = `
ALTER TABLE nodes ADD COLUMN agent_version TEXT;
ALTER TABLE nodes ADD COLUMN os TEXT;
ALTER TABLE nodes ADD COLUMN snat_routes INTEGER;
ALTER TABLE auth_keys ADD COLUMN created_by TEXT;
`

// schemaV10 (self-hosted login): local accounts with a password, their
// role (admin: the whole server, the first account; user: invited, sees
// and enrolls only its own machines), the networks a person belongs to,
// invitation links and personal auth keys (owner_user_pk: the node it
// enrolls belongs to that person). password_hash and role are NULL for SSO
// users, which keep the M4 behaviour.
const schemaV10 = `
ALTER TABLE users ADD COLUMN password_hash TEXT;
ALTER TABLE users ADD COLUMN role TEXT;
ALTER TABLE auth_keys ADD COLUMN owner_user_pk INTEGER REFERENCES users(pk) ON DELETE CASCADE;

CREATE TABLE memberships (
	user_pk    INTEGER NOT NULL REFERENCES users(pk) ON DELETE CASCADE,
	network_pk INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (user_pk, network_pk)
);

CREATE TABLE invites (
	pk          INTEGER PRIMARY KEY,
	id          TEXT NOT NULL UNIQUE,
	hash        BLOB NOT NULL UNIQUE,
	network_pk  INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	role        TEXT NOT NULL,
	created_by  TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	used_at     INTEGER,
	used_by_pk  INTEGER REFERENCES users(pk) ON DELETE SET NULL,
	revoked_at  INTEGER
);
CREATE INDEX invites_network ON invites(network_pk, pk);
`

// schemaV11 (M8, docs/PROTOCOL-M8.md). nodes: the update in flight or the
// last one (update_target NULL = none; update_state pending | downloading |
// applying | failed | done; update_at unix ms of the last change) and the
// site of a subnet router (site_id, 1..2^32-1, NULL = no site: the plain
// HA of M5). networks.auto_update: off | notify | auto. release_files: one
// row per binary of a verified release; it is served only once verified_at
// is set, which is written last. release_blobs: its bytes in chunks of 256
// KiB, each INSERT on its own, never inside Server.tx (SP4). meta.
// via_subnet (ensureMeta) is the subnet of the via /64, no DDL. Additive
// (rolling upgrade: an M7 instance ignores all of it).
const schemaV11 = `
ALTER TABLE nodes ADD COLUMN update_target TEXT;
ALTER TABLE nodes ADD COLUMN update_state TEXT;
ALTER TABLE nodes ADD COLUMN update_error TEXT;
ALTER TABLE nodes ADD COLUMN update_at INTEGER;
ALTER TABLE nodes ADD COLUMN site_id INTEGER;
CREATE INDEX nodes_site ON nodes(network_pk, site_id) WHERE site_id IS NOT NULL;
ALTER TABLE networks ADD COLUMN auto_update TEXT NOT NULL DEFAULT 'notify';

CREATE TABLE release_files (
	version     TEXT NOT NULL,
	goos        TEXT NOT NULL,
	goarch      TEXT NOT NULL,
	size        INTEGER NOT NULL,
	sha256      TEXT NOT NULL,
	claimed_by  TEXT,
	claimed_at  INTEGER,
	verified_at INTEGER,
	PRIMARY KEY (version, goos, goarch)
);

CREATE TABLE release_blobs (
	version TEXT NOT NULL,
	goos    TEXT NOT NULL,
	goarch  TEXT NOT NULL,
	chunk   INTEGER NOT NULL,
	data    BLOB NOT NULL,
	PRIMARY KEY (version, goos, goarch, chunk)
);
`

// schemaV12: when an auth key last registered a machine (unix ms, NULL =
// never or unknown). Filled in for the machines that are still there.
const schemaV12 = `
ALTER TABLE auth_keys ADD COLUMN last_used_at INTEGER;
UPDATE auth_keys SET last_used_at = (SELECT max(n.created_at) FROM nodes n WHERE n.auth_key_pk = auth_keys.pk);
`

// schemaV13: custom roles (roles.go). users.role and invites.role hold
// admin, user or a roles.id; permissions is a JSON array. api_tokens.
// created_by: user:<email> or token:<id>, NULL = unknown.
const schemaV13 = `
CREATE TABLE roles (
	pk          INTEGER PRIMARY KEY,
	id          TEXT NOT NULL UNIQUE,
	name        TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL,
	permissions TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL
);
ALTER TABLE api_tokens ADD COLUMN created_by TEXT;
`

// schemaV14: the network's own DNS domain (dns_domain.go). dns_domain NULL =
// the server's -dns-suffix. After a change the previous domain
// (dns_old_domain) keeps answering until dns_old_until. dns_enabled 0 = no
// DNS for the whole network.
const schemaV14 = `
ALTER TABLE networks ADD COLUMN dns_domain TEXT;
ALTER TABLE networks ADD COLUMN dns_old_domain TEXT;
ALTER TABLE networks ADD COLUMN dns_old_until INTEGER;
ALTER TABLE networks ADD COLUMN dns_enabled INTEGER NOT NULL DEFAULT 1;
`

// schemaV15 (account.go): where a panel session comes from, and the links
// that set a new password (one per person; the secret is stored hashed).
const schemaV15 = `
ALTER TABLE api_tokens ADD COLUMN session_ip TEXT;
ALTER TABLE api_tokens ADD COLUMN session_agent TEXT;
CREATE TABLE password_resets (
	hash       BLOB PRIMARY KEY,
	user_pk    INTEGER NOT NULL UNIQUE REFERENCES users(pk) ON DELETE CASCADE,
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
`

// schemaV16 (local_auth.go): the email an invitation is for, set by whoever
// creates it; NULL = an open invitation (the invited person picks theirs).
const schemaV16 = `
ALTER TABLE invites ADD COLUMN email TEXT;
`

// schemaV17 (two-factor sign-in, totp.go): the TOTP secret of a local
// account sealed with the master key (set and totp_enabled_at NULL = setup
// not confirmed), the time step of the last code used (a code works once)
// and the hashes of the unused recovery codes (JSON).
const schemaV17 = `
ALTER TABLE users ADD COLUMN totp_secret BLOB;
ALTER TABLE users ADD COLUMN totp_enabled_at INTEGER;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_recovery TEXT NOT NULL DEFAULT '[]';
`

// schemaV18: agent tokens (agent_token.go) and access requests
// (access_requests.go). api_tokens.subject is agent:<name>, NULL for every
// other token. A request belongs to a person (requester_user_pk) or to an
// agent token (requester_token_pk); subject is who the grant would be for.
// status is pending, approved, denied, cancelled or expired; expires_at is
// when a pending one lapses, ttl_ms what was asked for. decided_by is
// user:<email>, token:<id> or auto:policy (NULL: nobody, it expired) and
// access_pk the grant it became, whose join key was minted at claimed_at.
const schemaV18 = `
ALTER TABLE api_tokens ADD COLUMN subject TEXT;
CREATE TABLE access_requests (
	pk                 INTEGER PRIMARY KEY,
	id                 TEXT NOT NULL UNIQUE,
	network_pk         INTEGER NOT NULL REFERENCES networks(pk) ON DELETE CASCADE,
	requester_user_pk  INTEGER REFERENCES users(pk) ON DELETE SET NULL,
	requester_token_pk INTEGER REFERENCES api_tokens(pk) ON DELETE SET NULL,
	subject            TEXT NOT NULL,
	target             TEXT NOT NULL,
	ports              TEXT NOT NULL,
	ttl_ms             INTEGER NOT NULL,
	reason             TEXT NOT NULL,
	status             TEXT NOT NULL DEFAULT 'pending',
	created_at         INTEGER NOT NULL,
	expires_at         INTEGER NOT NULL,
	decided_at         INTEGER,
	decided_by         TEXT,
	decision_reason    TEXT NOT NULL DEFAULT '',
	access_pk          INTEGER REFERENCES access(pk) ON DELETE SET NULL,
	claimed_at         INTEGER
);
CREATE INDEX access_requests_network ON access_requests(network_pk, pk);
CREATE INDEX access_requests_user ON access_requests(requester_user_pk, pk) WHERE requester_user_pk IS NOT NULL;
CREATE INDEX access_requests_token ON access_requests(requester_token_pk, pk) WHERE requester_token_pk IS NOT NULL;
CREATE INDEX access_requests_pending ON access_requests(expires_at) WHERE status = 'pending';
`

// pathbindULA is the ULA prefix pathbind uses for WireGuard's virtual
// endpoints (pathbind/iface.go): the mesh's /48 never overlaps it (H16).
var pathbindULA = netip.MustParsePrefix("fd52:4c4e:6574::/48")

// newULA48 draws a random RFC 4193 /48 (fd00::/8 and 40 random bits) that
// does not overlap pathbindULA.
func newULA48() netip.Prefix {
	for {
		var b [16]byte
		b[0] = 0xfd
		if _, err := rand.Read(b[1:6]); err != nil {
			panic(err)
		}
		p := netip.PrefixFrom(netip.AddrFrom16(b), 48)
		if !p.Overlaps(pathbindULA) {
			return p
		}
	}
}

// ensureMeta writes the installation-wide values that cannot be literals
// of a migration (M6: meta.ula48, the random /48 of the mesh's IPv6, Q11).
// It never changes a value already there, so concurrent instances agree
// and `relnet control migrate` keeps it.
//
// M8: meta.via_subnet, 4 hex digits: the /64 of ula48 that holds the 4via6
// addresses. ffff, or the first one free below it when a network of before
// M8 already drew ffff (SP8); freeIP6Subnet never gives it to a network.
func ensureMeta(db *sql.DB) error {
	if _, err := db.Exec(`INSERT INTO meta (key, value) VALUES ('ula48', ?) ON CONFLICT DO NOTHING`, newULA48().String()); err != nil {
		return err
	}
	sub := 0xffff
	for ; sub > 0; sub-- {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM networks WHERE ip6_subnet = ?`, sub).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			break
		}
	}
	_, err := db.Exec(`INSERT INTO meta (key, value) VALUES ('via_subnet', ?) ON CONFLICT DO NOTHING`, fmt.Sprintf("%04x", sub))
	return err
}

// DBOptions are the options of OpenDBWith.
type DBOptions struct {
	// PasswordFile holds the PostgreSQL password (Q22: never in the DSN);
	// ignored for SQLite.
	PasswordFile string
}

// OpenDB opens (or creates) the database dsn and applies the schema: a
// SQLite file path, or "postgres://..." (M5, store_pg.go).
func OpenDB(dsn string) (*sql.DB, error) { return OpenDBWith(dsn, DBOptions{}) }

// OpenDBWith is OpenDB with options.
func OpenDBWith(dsn string, o DBOptions) (*sql.DB, error) {
	if isPostgresDSN(dsn) {
		return openPostgres(dsn, o.PasswordFile)
	}
	return openSQLite(dsn)
}

// isPostgresDSN tells a PostgreSQL DSN from a SQLite path.
func isPostgresDSN(dsn string) bool {
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
}

func openSQLite(path string) (*sql.DB, error) {
	if err := createPrivate(path); err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", fileURIPath(path))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite allows one writer; a single connection avoids SQLITE_BUSY and
	// is plenty for a control plane. Long-polls never hold a connection.
	db.SetMaxOpenConns(1)
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureMeta(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// createPrivate creates the database file at path with mode 0600 if it does
// not exist yet: it holds password hashes, token hashes and sealed secrets,
// and SQLite gives the -wal and -shm files the database's mode (S16). An
// existing database readable by group or others gets a warning.
func createPrivate(path string) error {
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file:") {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		return f.Close()
	}
	if !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create database: %w", err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().Perm()&0o077 != 0 {
			log.Printf("WARNING: %s is readable by group/others (mode %v); chmod 600 it", p, fi.Mode().Perm())
		}
	}
	return nil
}

// fileURIPath escapes path for a SQLite "file:" URI: SQLite decodes %XX in
// the path and ends it at '?' or '#', so a directory like "seed#0" would
// otherwise silently open a truncated path.
func fileURIPath(path string) string {
	return (&url.URL{Path: path}).EscapedPath()
}

// SchemaVersion is the schema version OpenDB migrates to (SQLite's
// user_version, PostgreSQL's relnet_schema).
var SchemaVersion = len(migrations)

func migrate(db *sql.DB) error {
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if v > len(migrations) {
		return fmt.Errorf("database schema v%d is newer than this binary (v%d)", v, len(migrations))
	}
	for ; v < len(migrations); v++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[v]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migrate schema to v%d: %w", v+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migrate schema to v%d: %w", v+1, err)
		}
	}
	return nil
}

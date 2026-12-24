package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relnet/internal/clock"
	"relnet/internal/pgdb"
	"relnet/internal/relay"
)

// Several instances over one PostgreSQL database (stream H;
// docs/PROTOCOL-M5.md "Bus", "Leader", "Relay in HA", "Cluster
// configuration"). Signatures frozen in server.go; bodies are H's. With
// SQLite every hook is the single-instance behaviour: always the leader,
// the bus is this process, no proxy, nothing written to instances, leases
// or meta.
//
// PostgreSQL, in short:
//   - New (initCluster) checks the cluster-wide settings in meta, registers
//     the instance and tries the leader lease once, so a lone instance is
//     the leader as soon as it exists;
//   - runCluster keeps the instance alive in instances, renews or tries the
//     lease every leaseRenew (real time, never the domain clock; tests
//     drive it with a fake clusterClock), and keeps a LISTEN connection for
//     the bus, checked with a ping of its own; when that connection is
//     replaced every local waiter is woken (s.wakeAll), so no change is
//     missed;
//   - leaderOnly runs the leader's tasks in a context that ends the moment
//     the lease is lost (or its local validity, leaseTTL minus the clock
//     skew allowance, runs out without a renewal);
//   - relayRoute proxies GET /v1/relay to the leader's -cluster-url, holding
//     the request up to relayHold while there is no leader; an instance
//     that stops being the leader closes its relay connections so their
//     agents reconnect through the new one.

// Cluster timing (PROTOCOL-M5 "Leader" [SP4]).
const (
	leaseTTL   = 10 * time.Second
	leaseRenew = 3 * time.Second
	// clockSkew is the clock difference between instances that is
	// tolerated (NTP is required): a leader stops acting as one this long
	// before its lease ends in the database.
	clockSkew = 2 * time.Second
	// instanceLive: an instance seen this recently is alive (heartbeat
	// every leaseRenew); an in-progress idempotency key of a dead one is
	// abandoned, and its ID may be taken by a new process.
	instanceLive = 15 * time.Second
	// instancesListed: GET /v1/server/instances lists the instances seen
	// this recently.
	instancesListed = time.Minute
	// instancesKept: rows of instances not seen for this long are deleted
	// by the leader.
	instancesKept = time.Hour
	// idempotencyAbandon: an in-progress idempotency key older than this
	// is abandoned even if its owner is alive (PROTOCOL-M5 "Idempotency").
	idempotencyAbandon = 60 * time.Second
	leaderLease        = "leader"
	reuseLeasePrefix   = "reuse:"
)

// Real-time knobs (tests shorten them).
var (
	// relayHold is how long a relay request waits for a leader (relevo)
	// before 503 [SP4].
	relayHold = 20 * time.Second
	// busPing is how often the LISTEN connection is checked with a
	// notification of our own; busDead without one restarts it.
	busPing = 3 * time.Second
	busDead = 10 * time.Second
	// leaderCacheTTL bounds how stale the leader's URL used by relayRoute
	// may be (a failover makes every agent reconnect at once).
	leaderCacheTTL = 250 * time.Millisecond
)

// clusterClock, if set, is the clk of the Servers created afterwards
// (tests).
var clusterClock clock.Clock

// topicLease (bus, cluster_glue.go only): the leader gave the lease up;
// the other instances try it at once.
const topicLease = "lease:"

// hdrProxied marks a relay request proxied by another instance (its ID):
// the receiver never proxies it again.
const hdrProxied = "Relnet-Proxied-By"

// clusterState is stream H's runtime state (initCluster).
type clusterState struct {
	// clk is the time of leases and heartbeats: real time (instances
	// compare it through the database), never the domain clock, whose
	// tests jump hours; cluster tests set clusterClock.
	clk     clock.Clock
	pg      bool
	id      string
	started time.Time
	channel string // LISTEN/NOTIFY channel ("relnet", or per schema)
	running atomic.Bool
	// poke makes the lease loop try at once (the leader gave the lease
	// up: topicLease on the bus).
	poke chan struct{}
	// busUps counts LISTEN connections that came up (tests).
	busUps atomic.Int64

	mu         sync.Mutex
	fatal      error // cluster_config_mismatch and the like: never join
	checked    bool  // meta compared (or written)
	joined     bool  // our row in instances is ours
	leader     bool
	epoch      int64
	validUntil time.Time // cluster time: stop acting as leader then
	term       context.Context
	endTerm    context.CancelFunc
	changed    chan struct{} // closed and replaced at every change of leader
	stopTimer  func() bool
	announce   int64 // epoch to announce with server.leader_changed (0 = none)
	lastPing   time.Time

	leaderMu    sync.Mutex
	leaderAt    time.Time // real time of leaderCache
	leaderCache leaderInfo
}

// leaderInfo is who holds the lease now (relayRoute).
type leaderInfo struct {
	holder string // "" = nobody (expired)
	url    string
}

// defaultIDs numbers the Servers of this process without an InstanceID.
var defaultIDs atomic.Int64

var (
	instanceIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	notIDChar    = regexp.MustCompile(`[^A-Za-z0-9._-]`)
)

// ClusterErr is why this instance must not run (cluster_config_mismatch,
// an invalid instance ID or cluster URL; PROTOCOL-M5 "Cluster
// configuration"); nil = fine. `relnet control` refuses to start on it.
// Such an instance never becomes the leader and its /healthz answers 503.
func (s *Server) ClusterErr() error {
	s.cluster.mu.Lock()
	defer s.cluster.mu.Unlock()
	return s.cluster.fatal
}

func (s *Server) initCluster() {
	c := &clusterState{changed: make(chan struct{}), clk: clock.Real(), poke: make(chan struct{}, 1)}
	if clusterClock != nil {
		c.clk = clusterClock
	}
	c.started = c.clk.Now()
	c.pg = s.db != nil && pgdb.Is(s.db)
	s.cluster = c
	c.id = s.clusterCfg.instanceID
	if c.id == "" {
		host, _ := os.Hostname()
		host = notIDChar.ReplaceAllString(host, "-")
		if len(host) > 40 {
			host = host[:40]
		}
		c.id = fmt.Sprintf("%s-%d", host, os.Getpid())
		if n := defaultIDs.Add(1); n > 1 {
			c.id += "-" + strconv.FormatInt(n, 10)
		}
	} else if !instanceIDRe.MatchString(c.id) {
		c.fatal = fmt.Errorf("instance id %q: 1-64 letters, digits, '.', '_' or '-'", c.id)
	}
	if u := s.clusterCfg.url; u != "" {
		if pu, err := url.Parse(u); err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			c.fatal = fmt.Errorf("cluster url %q is not an http(s) URL", u)
		}
	}
	if !c.pg || c.fatal != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c.channel = busChannel(ctx, s.db)
	if err := s.clusterJoin(ctx); err != nil {
		s.log.Printf("cluster: %v (retrying)", err)
	}
}

// busChannel is the LISTEN/NOTIFY channel of the cluster on db: "relnet",
// or one per schema, so clusters in different schemas of one database
// never hear each other (tests run that way).
func busChannel(ctx context.Context, db *sql.DB) string {
	var schema string
	if err := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err == nil && schema != "public" {
		return truncate("relnet_"+schema, 63)
	}
	return "relnet"
}

// clusterJoin, until it succeeds once: compares the cluster settings,
// registers the instance and tries the lease.
func (s *Server) clusterJoin(ctx context.Context) error {
	c := s.cluster
	c.mu.Lock()
	checked, fatal := c.checked, c.fatal
	c.mu.Unlock()
	if fatal != nil {
		return fatal
	}
	if !checked {
		if err := s.checkClusterConfig(ctx); err != nil {
			if ae := (*apiError)(nil); errors.As(err, &ae) && ae.Code == "cluster_config_mismatch" {
				c.mu.Lock()
				c.fatal = err
				c.mu.Unlock()
				s.log.Printf("cluster: %v", err)
			}
			return err
		}
		c.mu.Lock()
		c.checked = true
		c.mu.Unlock()
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO leases (name, holder, epoch, until_ms) VALUES (?, '', 0, 0) ON CONFLICT DO NOTHING`,
		leaderLease); err != nil {
		return err
	}
	if err := s.heartbeat(ctx); err != nil {
		return err
	}
	return s.leaseStep(ctx)
}

// ---- cluster configuration (meta) ----

// clusterSettings are the settings every instance must share (meta).
func (s *Server) clusterSettings() map[string]string {
	m := map[string]string{"dns_suffix": s.suffix, "oidc_issuer": "", "relay": "off"}
	if s.oidcCfg != nil {
		m["oidc_issuer"] = s.oidcCfg.Issuer
	}
	if s.relayCfg.Enabled {
		m["relay"] = "on " + s.relayCfg.URL
	}
	if len(s.secretKey) > 0 {
		// Without a configured key (embedders, tests) every process seals
		// with a temporary one: nothing to compare.
		mac := hmac.New(sha256.New, s.secretKey)
		mac.Write([]byte("relnet secret key fingerprint v1"))
		m["secret_key_fp"] = hex.EncodeToString(mac.Sum(nil))
	}
	return m
}

// checkClusterConfig writes the cluster settings the first time and
// compares them afterwards: a difference is 409 cluster_config_mismatch,
// unless -cluster-reconfigure (they are overwritten).
func (s *Server) checkClusterConfig(ctx context.Context) error {
	want := s.clusterSettings()
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var diff []string
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		diff = nil
		for _, k := range keys {
			if s.clusterCfg.reconfigure {
				if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?)
					ON CONFLICT (key) DO UPDATE SET value = excluded.value`, k, want[k]); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT DO NOTHING`, k, want[k]); err != nil {
				return err
			}
			var got string
			if err := tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, k).Scan(&got); err != nil {
				return err
			}
			if got != want[k] {
				if k == "secret_key_fp" {
					diff = append(diff, "the secret key (-secret-key-file)")
				} else {
					diff = append(diff, fmt.Sprintf("%s (cluster %q, here %q)", k, got, want[k]))
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(diff) > 0 {
		return errf(http.StatusConflict, "cluster_config_mismatch",
			"this instance differs from the cluster in %s; use the same settings, or -cluster-reconfigure to change the cluster's",
			strings.Join(diff, ", "))
	}
	if s.clusterCfg.reconfigure {
		s.log.Printf("cluster: settings rewritten (-cluster-reconfigure)")
	}
	return nil
}

// ---- membership and the leader lease ----

// heartbeat writes this instance's row (seen_at = now). A row with our ID
// written by another live process (started_at differs, seen recently) is
// not touched: that instance keeps it and we stay out of the cluster until
// it has been silent for instanceLive.
func (s *Server) heartbeat(ctx context.Context) error {
	c := s.cluster
	now := s.cluster.clk.Now()
	// M6: what this instance supports and its relay at this beat.
	caps, _ := json.Marshal(s.instanceCapabilities())
	// The column also keeps the links' detail for GET /v1/server/relay on
	// the other instances (Instance.relay reads only conns and links).
	rel, _ := json.Marshal(instanceRelayStored{s.instanceRelay(), s.relayLinksJSON()})
	var id string
	err := retryStmt(ctx, func() error {
		return s.db.QueryRowContext(ctx, `INSERT INTO instances (id, url, version, started_at, seen_at, capabilities, relay)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET url = excluded.url, version = excluded.version,
				started_at = excluded.started_at, seen_at = excluded.seen_at,
				capabilities = excluded.capabilities, relay = excluded.relay
			WHERE instances.started_at = excluded.started_at OR instances.seen_at < ?
			RETURNING id`,
			c.id, s.clusterCfg.url, s.versionRow(), ms(c.started), ms(now), string(caps), string(rel),
			ms(now.Add(-instanceLive))).Scan(&id)
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	if errors.Is(err, sql.ErrNoRows) {
		if c.joined || c.leader {
			s.log.Printf("cluster: another live process uses instance id %q; leaving the cluster", c.id)
		}
		c.joined = false
		c.setLeaderLocked(s, false, 0, time.Time{})
		return fmt.Errorf("instance id %q is in use by another live instance", c.id)
	}
	if err != nil {
		return err
	}
	c.joined = true
	return nil
}

// ---- M6: instance capabilities and the relay mesh (PROTOCOL-M6) ----

// Instance capabilities (instances.capabilities, Instance.capabilities).
const capRelayMesh = "relay_mesh"

// Relay modes (RelayStatus.mode, s.relayMode).
const (
	relayModeLeader = "leader" // M5: only the leader relays; the others proxy to it
	relayModeMesh   = "mesh"   // every instance relays its agents; links between instances
)

// liveInstance is an instance seen in the last instanceLive, as the
// heartbeat hands it to s.relayMeshHeartbeat (this one included).
type liveInstance struct {
	ID, URL      string
	Capabilities []string
}

// instanceRelayJSON is Instance.relay (M6), also stored in instances.relay.
type instanceRelayJSON struct {
	Conns int `json:"conns"`
	Links int `json:"links"`
}

// instanceCapabilities is what this instance announces: relay_mesh with
// Config.RelayMesh and the relay on.
func (s *Server) instanceCapabilities() []string {
	if s.relayMeshOn && s.relay != nil {
		return []string{capRelayMesh}
	}
	return []string{}
}

// instanceRelay is this instance's relay now (zero with the relay off).
func (s *Server) instanceRelay() instanceRelayJSON {
	if s.relay == nil {
		return instanceRelayJSON{}
	}
	return instanceRelayJSON{Conns: s.relay.srv.Stats().Conns, Links: s.relayLinksUp()}
}

// liveInstances reads the instances seen in the last instanceLive.
func (s *Server) liveInstances(ctx context.Context) ([]liveInstance, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, url, capabilities FROM instances WHERE seen_at >= ? ORDER BY id`,
		ms(s.cluster.clk.Now().Add(-instanceLive)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []liveInstance
	for rows.Next() {
		var (
			in   liveInstance
			caps string
		)
		if err := rows.Scan(&in.ID, &in.URL, &caps); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(caps), &in.Capabilities) != nil || in.Capabilities == nil {
			in.Capabilities = []string{}
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// versionRow is instances.version: the binary's version and the schema it
// runs ("<version> schema=<n>"; there is no column for the schema).
func (s *Server) versionRow() string {
	return s.version() + " schema=" + strconv.Itoa(SchemaVersion)
}

func (s *Server) version() string {
	if s.clusterCfg.version == "" {
		return "dev"
	}
	return s.clusterCfg.version
}

func parseVersionRow(v string) (string, int) {
	ver, sch, ok := strings.Cut(v, " schema=")
	if !ok {
		return v, 0
	}
	n, _ := strconv.Atoi(sch)
	return ver, n
}

// leaseStep acquires or renews the leader lease (one statement,
// PROTOCOL-M5 "Leader") and updates the local state.
func (s *Server) leaseStep(ctx context.Context) error {
	c := s.cluster
	c.mu.Lock()
	ok := c.joined && c.fatal == nil
	c.mu.Unlock()
	if !ok {
		c.mu.Lock()
		c.setLeaderLocked(s, false, 0, time.Time{})
		c.mu.Unlock()
		return nil
	}
	now := s.cluster.clk.Now()
	var epoch int64
	err := retryStmt(ctx, func() error {
		return s.db.QueryRowContext(ctx, `UPDATE leases SET epoch = epoch + CASE WHEN holder <> ? THEN 1 ELSE 0 END,
				holder = ?, until_ms = ?
			WHERE name = ? AND (until_ms < ? OR holder = ?)
			RETURNING epoch`,
			c.id, c.id, ms(now.Add(leaseTTL)), leaderLease, ms(now), c.id).Scan(&epoch)
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.mu.Lock()
		c.setLeaderLocked(s, false, 0, time.Time{})
		c.mu.Unlock()
		return nil
	case err != nil:
		// Unknown outcome: keep what we had; the validity timer steps us
		// down if renewals keep failing.
		return err
	}
	c.mu.Lock()
	if epoch != c.epoch { // a new term: the epoch only moves when the holder changes
		c.announce = epoch
	}
	c.setLeaderLocked(s, true, epoch, now.Add(leaseTTL-clockSkew))
	c.mu.Unlock()
	return nil
}

// retryStmt runs f again (a few times, quickly) when it lost a
// serialization conflict: one-statement transactions of the cluster
// bookkeeping run outside s.tx.
func retryStmt(ctx context.Context, f func() error) error {
	var err error
	for i := range 3 {
		if err = f(); err == nil || !pgdb.Retryable(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(i+1) * 5 * time.Millisecond):
		}
	}
	return err
}

// setLeaderLocked moves the local leader state (c.mu held). Becoming the
// leader starts a term (the context of leaderOnly's tasks); losing it ends
// the term at once and closes this instance's relay connections.
func (c *clusterState) setLeaderLocked(s *Server, leader bool, epoch int64, until time.Time) {
	if c.stopTimer != nil {
		c.stopTimer()
		c.stopTimer = nil
	}
	was := c.leader
	switch {
	case leader && !was:
		c.term, c.endTerm = context.WithCancel(context.Background())
		s.log.Printf("cluster: %s is the leader (epoch %d)", c.id, epoch)
	case !leader && was:
		c.endTerm()
		c.term, c.endTerm = nil, nil
		s.log.Printf("cluster: %s is no longer the leader", c.id)
		if c.running.Load() {
			go s.kickRelay()
		}
	}
	c.leader, c.validUntil = leader, until
	if leader {
		c.epoch = epoch
	}
	if leader && c.running.Load() {
		// Without runCluster nothing renews: isLeader checks the validity
		// and tries the lease again (standaloneLease).
		term := c.term
		c.stopTimer = c.clk.AfterFunc(until.Sub(c.clk.Now()), func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.term == term && c.leader && !c.clk.Now().Before(c.validUntil) {
				c.setLeaderLocked(s, false, 0, time.Time{})
			}
		})
	}
	if leader != was {
		close(c.changed)
		c.changed = make(chan struct{})
	}
}

// kickRelay closes the relay connections of this instance (it stopped
// being the leader: its agents reconnect through the new one). M6: in mesh
// mode every instance keeps its own agents, so losing the lease kicks no one.
func (s *Server) kickRelay() {
	if s.relayMode() == relayModeMesh {
		return
	}
	if s.relay == nil || s.relay.srv.Stats().Conns == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT public_key FROM nodes`)
	if err != nil {
		s.log.Printf("cluster: relay handover: %v", err)
		return
	}
	defer rows.Close()
	var keys [][32]byte
	for rows.Next() {
		var pub string
		if rows.Scan(&pub) != nil {
			continue
		}
		if k, err := base64.StdEncoding.DecodeString(pub); err == nil && len(k) == 32 {
			keys = append(keys, [32]byte(k))
		}
	}
	if len(keys) > 0 {
		s.relay.srv.Kick(keys...)
	}
}

// runCluster runs until ctx is done: the instance heartbeat and the leader
// lease every leaseRenew (cluster clock: real time), the LISTEN side of
// the bus and the announcement of a new leader. On the way out the leader
// gives the lease up, so another instance takes over at once.
func (s *Server) runCluster(ctx context.Context) {
	c := s.cluster
	if !c.pg {
		return
	}
	c.running.Store(true)
	defer c.running.Store(false)
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.runBus(ctx) })
	for {
		if err := s.clusterStep(ctx); err != nil && ctx.Err() == nil {
			s.log.Printf("cluster: %v", err)
		}
		if c.fatalErr() != nil {
			<-ctx.Done()
		}
		select {
		case <-ctx.Done():
			s.leaveCluster()
			return
		case <-c.clk.After(s.nextLeaseStep(ctx)):
		case <-c.poke:
		}
	}
}

func (c *clusterState) fatalErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fatal
}

// clusterStep is one round: join if needed, heartbeat, lease, announce,
// housekeeping on the leader.
func (s *Server) clusterStep(ctx context.Context) error {
	c := s.cluster
	c.mu.Lock()
	joined := c.joined && c.checked
	c.mu.Unlock()
	if !joined {
		if err := s.clusterJoin(ctx); err != nil {
			return err
		}
	} else {
		if err := s.heartbeat(ctx); err != nil {
			return err
		}
		if err := s.leaseStep(ctx); err != nil {
			return err
		}
	}
	// M6: the relay mesh follows the live instances (peers, mode).
	if live, err := s.liveInstances(ctx); err != nil {
		s.log.Printf("cluster: live instances: %v", err)
	} else {
		s.relayMeshHeartbeat(ctx, live)
	}
	c.mu.Lock()
	announce, leader := c.announce, c.leader
	c.mu.Unlock()
	if !leader {
		return nil
	}
	if announce != 0 {
		err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
			ch.emit(nil, EventServerLeaderChanged, map[string]any{"instance_id": c.id, "epoch": announce})
			return nil
		})
		if err != nil {
			return err
		}
		c.mu.Lock()
		if c.announce == announce {
			c.announce = 0
		}
		c.mu.Unlock()
	}
	now := s.cluster.clk.Now()
	_, err := s.db.ExecContext(ctx, `DELETE FROM instances WHERE seen_at < ?`, ms(now.Add(-instancesKept)))
	return err
}

// nextLeaseStep is when to try again: renew in leaseRenew; a follower
// tries again as soon as the current lease ends (failover in about the
// lease's time), at most leaseRenew later.
func (s *Server) nextLeaseStep(ctx context.Context) time.Duration {
	c := s.cluster
	c.mu.Lock()
	leader := c.leader
	c.mu.Unlock()
	if leader {
		return leaseRenew
	}
	var until int64
	if err := s.db.QueryRowContext(ctx, `SELECT until_ms FROM leases WHERE name = ?`, leaderLease).Scan(&until); err != nil {
		return leaseRenew
	}
	d := fromMS(until).Sub(s.cluster.clk.Now()) + 20*time.Millisecond
	return min(max(d, 20*time.Millisecond), leaseRenew)
}

// leaveCluster gives the lease up (shutdown).
func (s *Server) leaveCluster() {
	c := s.cluster
	c.mu.Lock()
	leader := c.leader
	c.setLeaderLocked(s, false, 0, time.Time{})
	c.mu.Unlock()
	if !leader {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(ctx, `UPDATE leases SET until_ms = 0 WHERE name = ? AND holder = ?`, leaderLease, c.id); err != nil {
		s.log.Printf("cluster: release the lease: %v", err)
		return
	}
	if err := s.busSend(ctx, topicLease); err != nil {
		s.log.Printf("cluster: %v", err)
	}
}

// standaloneLease: without runCluster (an embedder or a test that never
// calls Run) the lease is tried when asked, so a lone instance keeps
// being the leader however far its clock moves.
func (s *Server) standaloneLease() {
	c := s.cluster
	if !c.pg || c.running.Load() {
		return
	}
	c.mu.Lock()
	ok := c.leader && c.clk.Now().Before(c.validUntil)
	c.mu.Unlock()
	if ok {
		return
	}
	c.mu.Lock()
	checked := c.checked && c.fatal == nil
	c.mu.Unlock()
	if !checked {
		return // not s.tx here: isLeader may run inside one
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.heartbeat(ctx)
	if err == nil {
		err = s.leaseStep(ctx)
	}
	if err != nil {
		s.log.Printf("cluster: %v", err)
	}
}

// busPublish sends the topics of a transaction about to commit to the other
// instances (PostgreSQL: pg_notify inside tx, delivered only if it
// commits). The payload is "<instance id> <topic>": an instance skips its
// own notifications (s.tx delivered them already).
func (s *Server) busPublish(ctx context.Context, tx *sql.Tx, topics []string) error {
	if !s.cluster.pg {
		return nil
	}
	for _, t := range topics {
		if _, err := tx.ExecContext(ctx, `SELECT pg_notify(?, ?)`, s.cluster.channel, s.cluster.id+" "+t); err != nil {
			return err
		}
	}
	return nil
}

// busSend is busPublish outside a transaction (s.broadcast).
func (s *Server) busSend(ctx context.Context, topic string) error {
	if !s.cluster.pg {
		return nil
	}
	// The change is committed already: a caller that went away must not
	// keep the other instances from hearing about it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `SELECT pg_notify(?, ?)`, s.cluster.channel, s.cluster.id+" "+topic)
	return err
}

// runBus keeps a LISTEN connection until ctx is done. A connection counts
// as up once a ping of ours comes back through it: then every local waiter
// is woken (whatever committed before is re-read). No ping back for
// busDead (a dead connection may not fail by itself) = reconnect.
func (s *Server) runBus(ctx context.Context) {
	c := s.cluster
	l := pgdb.NewListener(s.db)
	for n := 0; ctx.Err() == nil; n++ {
		lctx, cancel := context.WithCancel(ctx)
		nonce := strconv.Itoa(n)
		var up atomic.Bool
		ping := c.id + " ping:" + nonce
		var lerr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			lerr = l.Listen(lctx, c.channel, func(p string) {
				if p == ping {
					c.mu.Lock()
					c.lastPing = time.Now()
					c.mu.Unlock()
					if !up.Swap(true) {
						c.busUps.Add(1)
						s.wakeAll()
					}
					return
				}
				from, topic, ok := strings.Cut(p, " ")
				switch {
				case !ok || from == c.id:
				case topic == topicLease:
					select {
					case c.poke <- struct{}{}:
					default:
					}
				default:
					s.busDeliver(topic)
				}
			})
		}()
		start := time.Now()
		err := func() error {
			t := time.NewTicker(busPing / 10)
			defer t.Stop()
			for {
				select {
				case <-done:
					if lerr == nil {
						return errors.New("listener ended")
					}
					return lerr
				case <-t.C:
				}
				c.mu.Lock()
				last := c.lastPing
				c.mu.Unlock()
				if !up.Load() || time.Since(last) >= busPing {
					if _, err := s.db.ExecContext(lctx, `SELECT pg_notify(?, ?)`, c.channel, ping); err != nil && lctx.Err() == nil {
						s.log.Printf("bus: ping: %v", err)
					}
				}
				ref := last
				if !up.Load() || ref.Before(start) {
					ref = start
				}
				if time.Since(ref) > busDead {
					return errors.New("no ping back")
				}
				if up.Load() {
					t.Reset(busPing)
				}
			}
		}()
		cancel()
		<-done
		if ctx.Err() != nil {
			return
		}
		s.log.Printf("bus: LISTEN connection lost (%v); reconnecting", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// leaderOnly runs f while this instance holds the leader lease: f's context
// ends as soon as the lease is lost, and f starts again when it is
// regained; leaderOnly returns when ctx is done. SQLite: always the leader.
func (s *Server) leaderOnly(ctx context.Context, f func(context.Context)) {
	c := s.cluster
	if !c.pg {
		f(ctx)
		return
	}
	for {
		term := c.waitTerm(s, ctx)
		if term == nil {
			return
		}
		fctx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(term, cancel)
		f(fctx)
		stop()
		cancel()
		select { // f returned on its own: not again in this term
		case <-ctx.Done():
			return
		case <-term.Done():
		}
	}
}

// waitTerm blocks until this instance is the leader and returns the term's
// context, or nil when ctx is done.
func (c *clusterState) waitTerm(s *Server, ctx context.Context) context.Context {
	for {
		c.mu.Lock()
		if c.leader && c.fatal == nil && c.clk.Now().Before(c.validUntil) {
			term := c.term
			c.mu.Unlock()
			return term
		}
		ch := c.changed
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-ch:
		}
	}
}

// isLeader reports whether this instance holds the leader lease now.
// SQLite: true.
func (s *Server) isLeader() bool {
	c := s.cluster
	if !c.pg {
		return true
	}
	s.standaloneLease()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leader && c.fatal == nil && c.clk.Now().Before(c.validUntil)
}

// leaderEpoch is the epoch of the lease this instance holds (fencing:
// webhook cursors and primary routes are only advanced with
// `AND (SELECT epoch FROM leases WHERE name = 'leader') = ?`, see
// leaderFence); 0 = not the leader (no epoch is 0 in the database once a
// leader existed). SQLite: 0, and no fencing.
func (s *Server) leaderEpoch() int64 {
	if !s.isLeader() {
		return 0
	}
	c := s.cluster
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

// leaderFence is the fencing condition of a leader-only write, to append
// to its WHERE (PROTOCOL-M5 "Leader"), and its argument: the write only
// happens if the lease's epoch is still ours. SQLite: "" (one instance).
func (s *Server) leaderFence() (string, []any) {
	if !s.cluster.pg {
		return "", nil
	}
	return ` AND (SELECT epoch FROM leases WHERE name = 'leader') = ?`, []any{s.leaderEpoch()}
}

// ---- relay (Q1: only the leader serves it) ----

// relayRoute serves GET /v1/relay on an instance that is not the leader by
// proxying the upgrade to the leader's instances.url (Q1), holding the
// request while there is no leader; false = serve it here.
func (s *Server) relayRoute(w http.ResponseWriter, r *http.Request) bool {
	c := s.cluster
	if !c.pg || s.relay == nil {
		return false
	}
	// M6 (Q2): in mesh mode every instance serves its own agents; only in
	// leader mode (some live instance without relay_mesh) is the relay
	// proxied to the leader, exactly as in M5.
	if s.relayMode() == relayModeMesh {
		return false
	}
	if err := c.fatalErr(); err != nil {
		writeProblem(w, clusterProblem(err))
		return true
	}
	if !c.running.Load() {
		return false // no cluster loop (embedded): serve it here
	}
	if s.isLeader() {
		return false
	}
	// Only a node may make this instance hold a request (up to relayHold)
	// or open a connection to the leader: authenticate first, as the
	// leader's relay will again (401 before any upgrade, like the relay).
	if _, err := (relayAuth{s}).Authenticate(r); err != nil {
		if errors.Is(err, relay.ErrUnauthorized) {
			writeProblem(w, errf(http.StatusUnauthorized, "unauthorized", "missing or invalid credential"))
		} else {
			s.writeErr(w, err)
		}
		return true
	}
	proxied := r.Header.Get(hdrProxied) != ""
	deadline := time.NewTimer(relayHold)
	defer deadline.Stop()
	for {
		if s.isLeader() {
			return false
		}
		li, err := s.currentLeader(r.Context())
		if err != nil {
			s.log.Printf("relay: find the leader: %v", err)
		}
		switch {
		case err != nil, li.holder == "", li.holder == c.id:
			// No leader (failover), or the lease is ours and the local
			// state is about to say so: wait.
		case proxied:
			// The sender thought we lead; we do not, and we never proxy
			// twice. Its agent reconnects.
			writeProblem(w, errf(http.StatusServiceUnavailable, "relay_unavailable", "this instance is not the leader"))
			return true
		case li.url == "":
			writeProblem(w, errf(http.StatusServiceUnavailable, "relay_unavailable",
				"the leader %s has no -cluster-url to proxy the relay to", li.holder))
			return true
		default:
			if s.proxyRelay(w, r, li) {
				return true
			}
			// The leader does not answer (dead, its lease not over yet):
			// wait as if there were none.
		}
		select {
		case <-r.Context().Done():
			return true
		case <-deadline.C:
			writeProblem(w, errf(http.StatusServiceUnavailable, "relay_unavailable", "no leader to serve the relay; retry"))
			return true
		case <-time.After(leaderCacheTTL):
		}
	}
}

// currentLeader reads who holds the lease and its URL (cached for
// leaderCacheTTL of real time).
func (s *Server) currentLeader(ctx context.Context) (leaderInfo, error) {
	c := s.cluster
	c.leaderMu.Lock()
	defer c.leaderMu.Unlock()
	if !c.leaderAt.IsZero() && time.Since(c.leaderAt) < leaderCacheTTL {
		return c.leaderCache, nil
	}
	var (
		li  leaderInfo
		u   sql.NullString
		err error
	)
	err = s.db.QueryRowContext(ctx, `SELECT l.holder, i.url FROM leases l LEFT JOIN instances i ON i.id = l.holder
		WHERE l.name = ? AND l.until_ms >= ? AND l.holder <> ''`, leaderLease, ms(c.clk.Now())).Scan(&li.holder, &u)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	if err != nil {
		return leaderInfo{}, err
	}
	li.url = u.String
	c.leaderCache, c.leaderAt = li, time.Now()
	return li, nil
}

// proxyRelay hands the upgrade to the leader (httputil.ReverseProxy
// switches protocols and copies both ways until either side closes);
// false = the leader could not be reached and nothing was written.
func (s *Server) proxyRelay(w http.ResponseWriter, r *http.Request, li leaderInfo) bool {
	target, err := url.Parse(li.url)
	if err != nil {
		writeProblem(w, errf(http.StatusServiceUnavailable, "relay_unavailable", "the leader's cluster url is invalid"))
		return true
	}
	failed := false
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			pr.SetXForwarded()
			pr.Out.Header.Set(hdrProxied, s.cluster.id)
		},
		// Only called before anything reached the client (a transport
		// error); after the switch an error just ends the connection.
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				s.log.Printf("relay: proxy to the leader %s: %v", li.holder, err)
			}
			s.cluster.leaderMu.Lock()
			s.cluster.leaderAt = time.Time{} // look again next time
			s.cluster.leaderMu.Unlock()
			failed = true
		},
		ErrorLog: s.log,
	}
	rp.ServeHTTP(w, r)
	return !failed
}

// ---- identity, health and the instance list ----

// clusterProblem is the 503 of an instance that must not run (ClusterErr).
func clusterProblem(err error) *apiError {
	var ae *apiError
	if errors.As(err, &ae) {
		return errf(http.StatusServiceUnavailable, ae.Code, "%s", ae.Detail)
	}
	return errf(http.StatusServiceUnavailable, "cluster_config_mismatch", "%v", err)
}

// instanceID is this instance's ID (idempotency.owner, instances.id):
// Config.InstanceID, or hostname-pid.
func (s *Server) instanceID() string { return s.cluster.id }

// healthJSON is the Health schema.
type healthJSON struct {
	Status     string `json:"status"`
	DB         string `json:"db"`
	InstanceID string `json:"instance_id"`
	Leader     bool   `json:"leader"`
	Version    string `json:"version"`
}

// healthz is GET /healthz (no auth): 200 {db: ok, leader} or 503 when the
// database does not answer (for load balancers). An instance that must not
// run (ClusterErr) answers 503 cluster_config_mismatch.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if err := s.cluster.fatalErr(); err != nil {
		writeProblem(w, clusterProblem(err))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	h := healthJSON{Status: "ok", DB: "ok", InstanceID: s.instanceID(), Version: s.version()}
	status := http.StatusOK
	var one int
	if err := s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
		h.Status, h.DB, status = "db_unavailable", "unavailable", http.StatusServiceUnavailable
	} else {
		h.Leader = s.isLeader()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(h)
}

// instanceJSON is the Instance schema.
type instanceJSON struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	Version   string    `json:"version"`
	Schema    int       `json:"schema"`
	StartedAt time.Time `json:"started_at"`
	SeenAt    time.Time `json:"seen_at"`
	Leader    bool      `json:"leader"`
	// M6: relay_mesh, and the instance's relay at its last heartbeat.
	Capabilities []string          `json:"capabilities"`
	Relay        instanceRelayJSON `json:"relay"`
}

// listInstances is GET /v1/server/instances (admin-srv): the instances
// seen in the last minute, by ID. This instance is always in it; with
// SQLite it is the only one.
func (s *Server) listInstances(r *http.Request, c *caller) (int, any, error) {
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	cl := s.cluster
	now := s.cluster.clk.Now()
	self := instanceJSON{ID: cl.id, URL: s.clusterCfg.url, Version: s.version(), Schema: SchemaVersion,
		StartedAt: fromMS(ms(cl.started)), SeenAt: fromMS(ms(now)), Leader: s.isLeader(),
		Capabilities: s.instanceCapabilities(), Relay: s.instanceRelay()}
	items := []instanceJSON{self}
	if cl.pg {
		ctx := r.Context()
		var holder string
		err := s.db.QueryRowContext(ctx, `SELECT holder FROM leases WHERE name = ? AND until_ms >= ?`, leaderLease, ms(now)).Scan(&holder)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, nil, err
		}
		rows, err := s.db.QueryContext(ctx, `SELECT id, url, version, started_at, seen_at, capabilities, relay FROM instances
			WHERE seen_at >= ? AND id <> ? ORDER BY id`, ms(now.Add(-instancesListed)), cl.id)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				in              instanceJSON
				ver, caps, rel  string
				started, seenMS int64
			)
			if err := rows.Scan(&in.ID, &in.URL, &ver, &started, &seenMS, &caps, &rel); err != nil {
				return 0, nil, err
			}
			if json.Unmarshal([]byte(caps), &in.Capabilities) != nil || in.Capabilities == nil {
				in.Capabilities = []string{}
			}
			_ = json.Unmarshal([]byte(rel), &in.Relay)
			in.Version, in.Schema = parseVersionRow(ver)
			in.StartedAt, in.SeenAt, in.Leader = fromMS(started), fromMS(seenMS), in.ID == holder
			items = append(items, in)
		}
		if err := rows.Err(); err != nil {
			return 0, nil, err
		}
		slices.SortFunc(items, func(a, b instanceJSON) int { return strings.Compare(a.ID, b.ID) })
	}
	// The cursor is a position in the sorted list.
	start := min(int(max(p.after, 0)), len(items))
	items = items[start:]
	pks := make([]int64, len(items))
	for i := range items {
		pks[i] = int64(start + i + 1)
	}
	return http.StatusOK, makeList(items, pks, p), nil
}

// ---- idempotency and key reuse across instances (H5) ----

// idempotencyTakeOver is for a request whose Idempotency-Key is held "in
// progress" (status 0) by another request with the same body hash: true
// when that one is abandoned (PROTOCOL-M5 "Idempotency": its owner
// instance is dead, or it started more than 60 s ago) and this request
// took the key over (owner = this instance, created_at = now), so it runs
// the handler; false = still in progress (409 idempotency_in_progress).
// A key owned by this instance is alive while young (this process runs
// it); one without owner (written before M5) only ages out.
func (s *Server) idempotencyTakeOver(ctx context.Context, scope, key string, reqHash []byte) (bool, error) {
	now := s.now()
	res, err := s.execRetry(ctx, `UPDATE idempotency SET owner = ?, created_at = ?
		WHERE scope = ? AND key = ? AND status = 0 AND req_hash = ? AND (created_at < ?
			OR (owner IS NOT NULL AND owner <> ? AND owner NOT IN (SELECT id FROM instances WHERE seen_at >= ?)))`,
		s.instanceID(), ms(now), scope, key, reqHash, ms(now.Add(-idempotencyAbandon)), s.instanceID(),
		ms(s.cluster.clk.Now().Add(-instanceLive)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// reuseDueShared is keyRotState.reuseDue for the whole cluster (H5): true
// at most once per reuseEventEvery per retired key hash, whichever
// instance sees the reuse (a named row in leases). Expired rows are
// deleted on the way.
func (s *Server) reuseDueShared(ctx context.Context, hash []byte, now time.Time) (bool, error) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM leases WHERE name LIKE 'reuse:%' AND until_ms <= ?`, ms(now)); err != nil {
		return false, err
	}
	var name string
	err := s.db.QueryRowContext(ctx, `INSERT INTO leases (name, holder, epoch, until_ms) VALUES (?, ?, 0, ?)
		ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, until_ms = excluded.until_ms
		WHERE leases.until_ms <= ?
		RETURNING name`,
		reuseLeasePrefix+hex.EncodeToString(hash), s.instanceID(), ms(now.Add(reuseEventEvery)), ms(now)).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relnet/internal/buildinfo"
	"relnet/internal/releasesig"
)

// Agent updates glue (M8, stream R; docs/PROTOCOL-M8.md "Actualización de
// agentes"). Signatures frozen by the assertions in server.go; bodies are
// R's. Without -update-source nothing is read, ordered nor put in a map.
//
// The states (nodes.update_*), who moves them and the events:
//
//	none → pending       requestUpdate, or the rollout (auto) · node.update_requested
//	pending → downloading → applying    the agent (update_status)
//	any → done           the agent reports agent_version == target · node.agent_updated
//	any → failed         the agent says so, or 10 min without progress · node.update_failed
//	any → none           cancelUpdate (not while applying: 409)
//
// Every change of target bumps the network; progress does not.

const (
	// sourceEvery is the pace of reading -update-source.
	sourceEvery = time.Hour

	// meta.update_source is the sourceState; meta["release_manifest:<v>"]
	// the signedManifest of every version stored.
	metaUpdateSource    = "update_source"
	metaUpdateCheck     = "update_check" // false = turned off in the panel (setUpdateCheck)
	metaReleaseManifest = "release_manifest:"
	// meta["update_order:<node id>"] is the updateOrder of its last update,
	// meta["rollout:<network id>"] the rollout of a network with
	// auto_update "auto".
	metaUpdateOrder = "update_order:"
	metaRollout     = "rollout:"

	// updateStall fails an update that stays in downloading or applying.
	updateStall = 10 * time.Minute
	// rolloutEvery is the pace of the timeouts and the rollouts.
	rolloutEvery = 10 * time.Second
	// rolloutOnline: a node seen this recently counts as connected (agents
	// poll at least every 30 s).
	rolloutOnline = 2 * time.Minute
	// byAuto is who orders the updates of a rollout.
	byAuto = "auto"
	// maxUpdateError caps update_status.error, in bytes.
	maxUpdateError = 256
)

// sourceState is what the last reads of -update-source gave, shared by the
// instances through meta. Source is the flag: the state of another source
// is not used. Latest is the version of the last manifest that checked out
// ("" = none); BadSignature that the last one read did not.
type sourceState struct {
	Source       string     `json:"source"`
	Latest       string     `json:"latest"`
	BadSignature bool       `json:"bad_signature"`
	CheckedAt    *time.Time `json:"checked_at"`
	Error        string     `json:"error"`
	// StoreError is why some binary of Latest is not stored.
	StoreError string `json:"store_error"`
}

// signedManifest is manifest.json and manifest.json.sig, byte for byte. It
// is verified again every time it is read back: the database is not
// trusted either.
type signedManifest struct {
	Manifest []byte `json:"manifest"`
	Sig      []byte `json:"sig"`
}

// updateState is stream R's runtime state (Server.updates).
type updateState struct {
	src       *updateSrc
	srcErr    error         // -update-source cannot be used
	reads     chan struct{} // chunk reads at once
	downloads chan struct{} // downloads at once

	mu     sync.Mutex
	st     sourceState          // this instance's cache of meta
	latest *releasesig.Manifest // st.Latest's, verified (nil = none)
	readAt time.Time            // domain clock; zero = never

	rereading atomic.Bool

	// off: an admin turned the check off in the panel (cache of
	// meta.update_check); wake makes runUpdates look at it again.
	off  atomic.Bool
	wake chan struct{}
}

// initUpdates creates it from the Config (New).
func (s *Server) initUpdates() {
	s.updates = &updateState{reads: make(chan struct{}, blobReads), downloads: make(chan struct{}, maxDownloads),
		wake: make(chan struct{}, 1)}
	if s.updateSource != "" {
		s.updates.src, s.updates.srcErr = parseUpdateSource(s.updateSource, s.releaseCfg.client)
	}
}

func (u *updateState) store(st sourceState, latest *releasesig.Manifest, now time.Time) {
	u.mu.Lock()
	u.st, u.latest, u.readAt = st, latest, now
	u.mu.Unlock()
}

func (u *updateState) cached() (sourceState, *releasesig.Manifest, time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.st, u.latest, u.readAt
}

// loadSource reads meta.update_source and the manifest of its latest
// release into the cache.
func (s *Server) loadSource(ctx context.Context, q querier) error {
	on := true
	if _, err := readMeta(ctx, q, metaUpdateCheck, &on); err != nil {
		return err
	}
	s.updates.off.Store(!on)
	var st sourceState
	if _, err := readMeta(ctx, q, metaUpdateSource, &st); err != nil {
		return err
	}
	if st.Source != s.updateSource {
		st = sourceState{Source: s.updateSource}
	}
	var latest *releasesig.Manifest
	if st.Latest != "" {
		var err error
		if _, latest, err = s.storedManifest(ctx, q, st.Latest); err != nil {
			return err
		}
		if latest == nil {
			st.Latest = ""
		}
	}
	s.updates.store(st, latest, s.now())
	return nil
}

// storedManifest is the manifest of a version, nil when there is none that
// this binary's keys accept.
func (s *Server) storedManifest(ctx context.Context, q querier, version string) (signedManifest, *releasesig.Manifest, error) {
	var sm signedManifest
	if ok, err := readMeta(ctx, q, metaReleaseManifest+version, &sm); err != nil || !ok {
		return sm, nil, err
	}
	m, err := s.updateVerifier.Verify(sm.Manifest, sm.Sig)
	if err != nil || m.Version != version {
		return sm, nil, nil
	}
	return sm, m, nil
}

// readMeta decodes the JSON value of a meta key into v; false = no key.
func readMeta(ctx context.Context, q querier, key string, v any) (bool, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal([]byte(raw), v); err != nil {
		return false, fmt.Errorf("meta.%s: %w", key, err)
	}
	return true, nil
}

// upsertMeta is the statement that writes a meta key.
const upsertMeta = `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`

// putMeta writes v as JSON, in its own autocommit statement.
func (s *Server) putMeta(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.execStmt(ctx, upsertMeta, key, string(b))
	return err
}

// rereadSource refreshes the cache from meta in the background when it is
// older than releaseReread (PostgreSQL: the leader that writes it may be
// another instance). Never blocks the caller.
func (s *Server) rereadSource() {
	u := s.updates
	if s.dialect != dialectPostgres || s.db == nil {
		return
	}
	if _, _, at := u.cached(); !at.IsZero() && s.now().Sub(at) < releaseReread {
		return
	}
	if !u.rereading.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer u.rereading.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
		defer cancel()
		_ = s.loadSource(ctx, s.db)
	}()
}

// sourceLatest is the version of the latest verified release ("" = none),
// from the cache: it never touches the database.
func (s *Server) sourceLatest() string {
	s.rereadSource()
	if s.updates.off.Load() {
		return ""
	}
	st, _, _ := s.updates.cached()
	return st.Latest
}

// runUpdates reads -update-source, verifies, stores the binaries
// (blobs_glue.go) and moves the staged rollout of networks with auto_update
// "auto", until ctx is done (on the leader: Run wraps it in leaderOnly).
// On the domain clock. Returns at once without a source.
func (s *Server) runUpdates(ctx context.Context) {
	u := s.updates
	if s.updateSource == "" {
		return
	}
	if u.srcErr != nil {
		s.log.Printf("%v", u.srcErr)
		return
	}
	if err := s.loadSource(ctx, s.db); err != nil && ctx.Err() == nil {
		s.log.Printf("updates: %v", err)
	}
	// Apart from the source: a download may take minutes.
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.runRollouts(ctx) })
	next := s.now()
	var todo *releasesig.Manifest // verified, with binaries still missing
	for ctx.Err() == nil {
		if u.off.Load() {
			// Nothing is asked until somebody turns it on, maybe in another
			// instance.
			var again <-chan time.Time
			if s.dialect == dialectPostgres {
				again = s.clock.After(releaseReread)
			}
			select {
			case <-ctx.Done():
			case <-u.wake:
			case <-again:
				if err := s.loadSource(ctx, s.db); err != nil && ctx.Err() == nil {
					s.log.Printf("updates: %v", err)
				}
			}
			next = s.now()
			continue
		}
		if !s.now().Before(next) {
			next = s.now().Add(sourceEvery)
			if s.dialect == dialectPostgres { // turned off in another instance?
				if err := s.loadSource(ctx, s.db); err == nil && u.off.Load() {
					continue
				}
			}
			todo = s.checkSource(ctx, todo)
			s.dropOrphanOrders(ctx)
		}
		retry := sourceEvery
		if todo != nil {
			err := s.storeRelease(ctx, todo)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				todo = nil
			} else {
				s.log.Printf("updates: %v", err)
				retry = claimTTL
			}
			s.noteStored(ctx, err)
		}
		select {
		case <-ctx.Done():
		case <-u.wake:
		case <-s.clock.After(min(retry, next.Sub(s.now()))): // after storing, which takes its time
		}
	}
}

// checkSource reads the source once and records the outcome. It returns the
// manifest to store: the one read; todo (the previous one) when the source
// did not answer; nil when what it offers does not check out.
func (s *Server) checkSource(ctx context.Context, todo *releasesig.Manifest) *releasesig.Manifest {
	u := s.updates
	st, latest, _ := u.cached()
	now := s.now()
	st.Source, st.Error = s.updateSource, ""
	sm, m, err := s.readSource(ctx)
	if ctx.Err() != nil {
		return nil
	}
	switch {
	case m != nil:
		// The manifest before the state that names it.
		if err := s.putMeta(ctx, metaReleaseManifest+m.Version, sm); err != nil {
			s.log.Printf("updates: %v", err)
			return todo
		}
		st.CheckedAt, st.BadSignature, st.Latest, latest, todo = &now, false, m.Version, m, m
	case badSignature(err):
		st.CheckedAt, st.BadSignature, st.Error, todo = &now, true, "bad signature: "+err.Error(), nil
	default:
		st.Error = err.Error()
	}
	if st.Error != "" {
		s.log.Printf("updates: %s", st.Error)
	}
	if err := s.putMeta(ctx, metaUpdateSource, st); err != nil {
		if ctx.Err() == nil {
			s.log.Printf("updates: %v", err)
		}
		return todo
	}
	u.store(st, latest, now)
	return todo
}

// readSource reads manifest.json and its signature and verifies them; the
// manifest is nil with an error.
func (s *Server) readSource(ctx context.Context) (sm signedManifest, m *releasesig.Manifest, err error) {
	ua := "relnet/" + s.currentVersion()
	if sm.Manifest, err = s.updates.src.read(ctx, releasesig.ManifestName, ua, releasesig.MaxManifestSize); err != nil {
		return sm, nil, err
	}
	if sm.Sig, err = s.updates.src.read(ctx, releasesig.SigName, ua, releasesig.MaxSigSize); err != nil {
		return sm, nil, err
	}
	m, err = s.updateVerifier.Verify(sm.Manifest, sm.Sig)
	return sm, m, err
}

// badSignature reports whether err is releasesig refusing a manifest.
func badSignature(err error) bool {
	return errors.Is(err, releasesig.ErrBadSignature) || errors.Is(err, releasesig.ErrUnknownKey) ||
		errors.Is(err, releasesig.ErrVersionMismatch) || errors.Is(err, releasesig.ErrMalformed)
}

// noteStored records why binaries of the latest release are missing (nil =
// none is).
func (s *Server) noteStored(ctx context.Context, err error) {
	st, latest, _ := s.updates.cached()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if st.StoreError == msg {
		return
	}
	st.StoreError = msg
	if err := s.putMeta(ctx, metaUpdateSource, st); err != nil {
		if ctx.Err() == nil {
			s.log.Printf("updates: %v", err)
		}
		return
	}
	s.updates.store(st, latest, s.now())
}

// nodePlatform is the "goos/goarch" every Node.os starts with.
func nodePlatform(n *nodeRow) (goos, goarch string) {
	if n.OS == nil {
		return "", ""
	}
	p, _, _ := strings.Cut(*n.OS, " ")
	goos, goarch, _ = strings.Cut(p, "/")
	return goos, goarch
}

// updateBlocked is Node.update_blocked: why n's agent cannot be updated
// (nil = it can). It never touches the database (scanNode calls it inside
// transactions and row loops).
func (s *Server) updateBlocked(n *nodeRow) *string {
	var latest *releasesig.Manifest
	if s.updateSource != "" && s.updates != nil {
		s.rereadSource()
		_, latest, _ = s.updates.cached()
	}
	return blockedFor(n, latest)
}

// firstSelfUpdate is the first version whose agents can have self_update.
const firstSelfUpdate = "v0.8.0"

// blockedFor is why n cannot move to release m (nil = no release known).
func blockedFor(n *nodeRow, m *releasesig.Manifest) *string {
	why := blockedNoCapability
	if !n.hasCap(capSelfUpdate) {
		// Every M8 agent announces lan_src6, whatever its version says: the
		// public releases started again at v0.0.0.
		if n.hasCap(capLANSrc6) {
			why = blockedNoSupervisor
		} else if n.AgentVersion != nil {
			if c, ok := buildinfo.Compare(*n.AgentVersion, firstSelfUpdate); ok && c >= 0 {
				why = blockedNoSupervisor
			}
		}
		return &why
	}
	if m != nil {
		if _, ok := m.For(nodePlatform(n)); !ok {
			why = blockedNoAsset
			return &why
		}
	}
	return nil
}

// updateSeen takes what n's agent says about its update (PATCH /v1/self,
// after inventorySeen): rep is update_status, nil when the request only
// had agent_version. n is refreshed. A report for another target than the
// stored one is ignored.
//
// A node that says it runs its target is done, whatever the state was. A
// failure is taken from done too: the new binary reported in and was rolled
// back right after.
func (s *Server) updateSeen(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, rep *updateReport) error {
	if rep != nil {
		switch rep.State {
		case updateDownloading, updateApplying, updateFailed:
		default:
			var v validation
			v.add("update_status.state", "must be downloading, applying or failed")
			return v.err()
		}
	}
	if n.Update.Target == nil {
		return nil
	}
	target := *n.Update.Target
	var ord updateOrder
	if _, err := readMeta(ctx, tx, metaUpdateOrder+n.ID, &ord); err != nil {
		return err
	}
	if rep != nil && (rep.Target != target || rep.Order == "" || rep.Order != ord.ID) {
		rep = nil // of another order, maybe of this same version
	}
	if rep != nil && rep.State == updateFailed {
		if !n.updating() && n.Update.State != updateDone {
			return nil // told already, or given up here
		}
		why := cleanReported(&rep.Error, maxUpdateError)
		if why == nil {
			why = new(string)
			*why = "the agent gave no reason"
		}
		return s.failUpdate(ctx, tx, ch, n, *why)
	}
	if n.AgentVersion != nil && *n.AgentVersion == target {
		if n.Update.State == updateDone {
			return nil
		}
		if err := s.setUpdate(ctx, tx, ch, n, target, updateDone, ""); err != nil {
			return err
		}
		if err := s.fillNodeRoutes(ctx, tx, n); err != nil {
			return err
		}
		ch.emit(&n.NetworkID, EventNodeAgentUpdated, struct {
			nodeJSON
			PreviousVersion *string `json:"previous_version"`
		}{n.nodeJSON, ord.From})
		return nil
	}
	if n.updating() && older(target, n.AgentVersion) {
		// Newer than what was ordered, and not by this order: it is moot.
		if !ord.Downgrade {
			return s.setUpdate(ctx, tx, ch, n, "", updateNone, "")
		}
	}
	// Progress only goes forward: a late report does not restart the clock.
	if rep != nil && (n.Update.State == updatePending || n.Update.State == updateDownloading && rep.State == updateApplying) {
		return s.setUpdate(ctx, tx, ch, n, target, rep.State, "")
	}
	return nil
}

// updateOrder is what nodes.update_* does not say about an order: who gave
// it ("auto", user:<email>, token:<id>), the version the agent ran then and
// whether an admin named an older one.
// ID changes with every order and travels in NetMap.update.order.
type updateOrder struct {
	ID        string  `json:"id"`
	By        string  `json:"by"`
	From      *string `json:"from"`
	Downgrade bool    `json:"downgrade"`
}

// older reports whether target is a release older than the one ver runs.
func older(target string, ver *string) bool {
	if ver == nil {
		return false
	}
	c, ok := buildinfo.Compare(target, *ver)
	return ok && c < 0
}

// setUpdate moves n to a state (updateNone forgets the target) and
// refreshes it. The network is bumped when what its map carries changes:
// not between pending, downloading and applying.
func (s *Server) setUpdate(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, target, state, why string) error {
	was, old := n.updating(), n.Update.Target
	now := fromMS(ms(s.now()))
	if state == updateNone {
		n.Update = nodeUpdateJSON{State: updateNone}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET update_target = NULL, update_state = NULL, update_error = NULL,
			update_at = NULL WHERE id = ?`, n.ID); err != nil {
			return err
		}
	} else {
		n.Update = nodeUpdateJSON{Target: &target, State: state, At: &now}
		if why != "" {
			n.Update.Error = &why
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET update_target = ?, update_state = ?, update_error = ?,
			update_at = ? WHERE id = ?`, target, state, optNull(n.Update.Error), ms(now), n.ID); err != nil {
			return err
		}
	}
	if state == updateNone { // done keeps it: its binary may still be rolled back
		if _, err := tx.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaUpdateOrder+n.ID); err != nil {
			return err
		}
	}
	if is := n.updating(); is != was || is && *old != target {
		ch.bump(n.networkPK)
	}
	return nil
}

// failUpdate ends n's update with a reason.
func (s *Server) failUpdate(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, why string) error {
	if err := s.setUpdate(ctx, tx, ch, n, *n.Update.Target, updateFailed, why); err != nil {
		return err
	}
	if err := s.fillNodeRoutes(ctx, tx, n); err != nil {
		return err
	}
	ch.emit(&n.NetworkID, EventNodeUpdateFailed, n.nodeJSON)
	return nil
}

// updateForMap sets m.Update when self has an update pending, downloading
// or applying and the binary for its platform is verified (release_files).
// stripForCaps removes it for an agent without "self_update".
func (s *Server) updateForMap(ctx context.Context, q querier, self *nodeRow, m *netMapJSON) error {
	if !self.hasCap(capSelfUpdate) {
		return nil
	}
	sm, f, err := s.orderedFile(ctx, q, self)
	if err != nil || f == nil {
		return err
	}
	v := *self.Update.Target
	var ord updateOrder
	if _, err := readMeta(ctx, q, metaUpdateOrder+self.ID, &ord); err != nil {
		return err
	}
	if older(v, self.AgentVersion) && !ord.Downgrade {
		// Only an admin who named it takes an agent back: one that moved
		// on by itself while the order waited stays where it is.
		return nil
	}
	m.Update = &netmapUpdateJSON{Order: ord.ID, Downgrade: ord.Downgrade, Version: v, SHA256: f.SHA256, Size: f.Size,
		URL: "/v1/self/update/binary?version=" + url.QueryEscape(v), Manifest: sm.Manifest, Sig: sm.Sig}
	return nil
}

// updating reports whether n has an update in flight.
func (n *nodeRow) updating() bool {
	switch n.Update.State {
	case updatePending, updateDownloading, updateApplying:
		return n.Update.Target != nil
	}
	return false
}

// orderedFile is the binary n must install now and the signed manifest it
// is in; nil when n has no update in flight or it is not verified here.
func (s *Server) orderedFile(ctx context.Context, q querier, n *nodeRow) (signedManifest, *releasesig.File, error) {
	if !n.updating() {
		return signedManifest{}, nil, nil
	}
	sm, m, err := s.storedManifest(ctx, q, *n.Update.Target)
	if err != nil || m == nil {
		return sm, nil, err
	}
	f, ok := m.For(nodePlatform(n))
	if !ok {
		return sm, nil, nil
	}
	if ok, err := fileStored(ctx, q, m.Version, f); err != nil || !ok {
		return sm, nil, err
	}
	return sm, &f, nil
}

// releaseStored is the M8 part of GET /v1/server/release: the version of
// the last manifest read from -update-source (nil = none), whether every
// binary of it is stored, and whether its signature was accepted.
func (s *Server) releaseStored(ctx context.Context, q querier) (manifest *string, cached, verified bool, err error) {
	if s.updateSource == "" {
		return nil, false, false, nil
	}
	if err := s.loadSource(ctx, q); err != nil { // fresh: the leader may be another instance
		return nil, false, false, err
	}
	st, latest, _ := s.updates.cached()
	// What does not check out has no version anyone can believe.
	if latest == nil || st.BadSignature {
		return nil, false, false, nil
	}
	for _, f := range latest.Files {
		if ok, err := fileStored(ctx, q, latest.Version, f); err != nil || !ok {
			return &latest.Version, false, true, err
		}
	}
	return &latest.Version, true, true, nil
}

// sourceRelease fills GET /v1/server/release from the cache.
func (s *Server) sourceRelease(out *releaseJSON) {
	out.Switchable = true
	if s.updates.off.Load() {
		e := releaseTurnedOff
		out.Error = &e
		return
	}
	st, _, _ := s.updates.cached()
	out.Enabled = true
	if st.Latest != "" {
		out.Latest = &st.Latest
		if page := releasePage(s.updateSource, st.Latest); page != "" {
			out.URL = &page
		}
		c, ok := buildinfo.Compare(out.Current, st.Latest)
		out.UpdateAvailable = ok && c < 0
	}
	if st.CheckedAt != nil {
		t := st.CheckedAt.UTC()
		out.CheckedAt = &t
	}
	e := st.Error
	if e == "" {
		e = st.StoreError
	}
	if s.updates.srcErr != nil {
		e = s.updates.srcErr.Error()
	}
	if e != "" {
		out.Error = &e
	}
}

func updateUnavailable(format string, a ...any) error {
	return errf(http.StatusConflict, "update_not_available", format, a...)
}

// requestUpdate is POST /v1/networks/{network}/nodes/{id}/update ({version?}
// → 202 Node): orders the update to version (default: the newest verified
// release). 409 update_not_available: no release, the node is blocked
// (update_blocked) or already runs it; an older version only when named.
func (s *Server) requestUpdate(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Version string `json:"version"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err != nil {
		return 0, nil, errf(http.StatusBadRequest, "invalid_request", "cannot read body: %v", err)
	}
	if len(bytes.TrimSpace(body)) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(body))
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, err
		}
	}
	if req.Version != "" {
		if _, ok := buildinfo.Compare(req.Version, req.Version); !ok {
			var v validation
			v.add("version", "must be vX.Y.Z")
			return 0, nil, v.err()
		}
	}
	ctx := r.Context()
	if s.updateSource != "" {
		if err := s.loadSource(ctx, s.db); err != nil { // fresh: the leader may be another instance
			return 0, nil, err
		}
	}
	var out *nodeRow
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		n, _, err := s.adminNode(r, tx, c)
		if err != nil {
			return err
		}
		out = n
		return s.orderUpdate(ctx, tx, ch, n, req.Version, c.aclAuthor())
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusAccepted, out.nodeJSON, nil
}

// orderUpdate orders n to move to version ("" = the latest verified
// release) and refreshes n. The same order again changes nothing.
func (s *Server) orderUpdate(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, version, by string) error {
	if s.updateSource == "" {
		return updateUnavailable("this control has no source of releases (-update-source)")
	}
	st, latest, _ := s.updates.cached()
	m := latest
	if version != "" && (m == nil || m.Version != version) {
		var err error
		if _, m, err = s.storedManifest(ctx, tx, version); err != nil {
			return err
		}
	}
	switch {
	case m == nil && latest == nil && st.BadSignature:
		return errf(http.StatusConflict, "bad_signature", "the release the source offers is not signed by a key this control trusts")
	case m == nil && version != "":
		return updateUnavailable("there is no verified release %s here", version)
	case m == nil:
		return updateUnavailable("there is no verified release yet")
	}
	if why := blockedFor(n, m); why != nil {
		return updateUnavailable("the agent of %s cannot be updated from here: %s", n.Name, *why)
	}
	if err := s.fillNodeRoutes(ctx, tx, n); err != nil {
		return err
	}
	var ord updateOrder
	if n.updating() && *n.Update.Target == m.Version {
		if by == byAuto {
			return nil
		}
		// An admin asks for what the rollout ordered: it is theirs now, so
		// the rollout does not take it back.
		ok, err := readMeta(ctx, tx, metaUpdateOrder+n.ID, &ord)
		if err != nil || !ok || ord.By != byAuto {
			return err
		}
		ord.By = by
		return putMetaTx(ctx, tx, metaUpdateOrder+n.ID, ord)
	}
	if n.AgentVersion != nil && *n.AgentVersion == m.Version {
		return updateUnavailable("%s already runs %s", n.Name, m.Version)
	}
	ord = updateOrder{ID: newID("upd"), By: by, From: n.AgentVersion, Downgrade: older(m.Version, n.AgentVersion)}
	if ord.Downgrade && version == "" {
		return updateUnavailable("%s runs %s, newer than %s: name the version to go back", n.Name, *n.AgentVersion, m.Version)
	}
	if n.Update.State == updateApplying {
		return errf(http.StatusConflict, "conflict", "%s is restarting into %s", n.Name, *n.Update.Target)
	}
	f, _ := m.For(nodePlatform(n)) // blockedFor has checked it
	if ok, err := fileStored(ctx, tx, m.Version, f); err != nil {
		return err
	} else if !ok {
		return updateUnavailable("the %s/%s binary of %s is not stored yet", f.GOOS, f.GOARCH, m.Version)
	}
	if err := s.setUpdate(ctx, tx, ch, n, m.Version, updatePending, ""); err != nil {
		return err
	}
	if err := putMetaTx(ctx, tx, metaUpdateOrder+n.ID, ord); err != nil {
		return err
	}
	ch.emit(&n.NetworkID, EventNodeUpdateRequested, struct {
		nodeJSON
		By string `json:"by"`
	}{n.nodeJSON, by})
	return nil
}

// putMetaTx writes v as JSON in a meta key, inside a transaction.
func putMetaTx(ctx context.Context, tx *sql.Tx, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, upsertMeta, key, string(b))
	return err
}

// cancelUpdate is DELETE /v1/networks/{network}/nodes/{id}/update (204;
// idempotent): forgets the update, 409 conflict while applying.
func (s *Server) cancelUpdate(r *http.Request, c *caller) (int, any, error) {
	err := s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		n, _, err := s.adminNode(r, tx, c)
		if err != nil || n.Update.State == updateNone {
			return err
		}
		if n.Update.State == updateApplying {
			return errf(http.StatusConflict, "conflict", "%s is already restarting into %s", n.Name, *n.Update.Target)
		}
		return s.setUpdate(r.Context(), tx, ch, n, "", updateNone, "")
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// ---- timeouts and the staged rollout (leader) ----

// rolloutState is the rollout of one network to Version: the nodes of the
// batch in flight and whether the canary is done.
type rolloutState struct {
	Version string   `json:"version"`
	Batch   []string `json:"batch"`
	Passed  bool     `json:"passed"`
}

// runRollouts runs stepUpdates every rolloutEvery until ctx is done.
func (s *Server) runRollouts(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(rolloutEvery):
			if err := s.stepUpdates(ctx); err != nil && ctx.Err() == nil {
				s.log.Printf("updates: %v", err)
			}
		}
	}
}

// stepUpdates fails the updates that stopped moving and takes one step of
// every network's rollout.
func (s *Server) stepUpdates(ctx context.Context) error {
	if err := s.failStalled(ctx); err != nil {
		return err
	}
	type net struct {
		pk       int64
		id, auto string
	}
	rows, err := s.db.QueryContext(ctx, `SELECT pk, id, auto_update FROM networks n WHERE auto_update = 'auto'
		OR EXISTS (SELECT 1 FROM meta WHERE key = 'rollout:' || n.id) ORDER BY pk`)
	if err != nil {
		return err
	}
	var nets []net
	for rows.Next() {
		var n net
		if err := rows.Scan(&n.pk, &n.id, &n.auto); err != nil {
			rows.Close()
			return err
		}
		nets = append(nets, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, n := range nets {
		// Looking costs no transaction: most turns change nothing.
		p, err := s.planRollout(ctx, s.db, n.pk, n.id)
		if err != nil {
			return err
		}
		if !p.changed {
			continue
		}
		if err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
			p, err := s.planRollout(ctx, tx, n.pk, n.id)
			if err != nil || !p.changed {
				return err
			}
			for _, nd := range p.withdraw {
				if err := s.setUpdate(ctx, tx, ch, nd, "", updateNone, ""); err != nil {
					return err
				}
			}
			for _, nd := range p.order {
				if err := s.orderUpdate(ctx, tx, ch, nd, p.next.Version, byAuto); err != nil {
					return err
				}
			}
			if p.next == nil {
				_, err := tx.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaRollout+n.id)
				return err
			}
			return putMetaTx(ctx, tx, metaRollout+n.id, p.next)
		}); err != nil {
			return fmt.Errorf("rollout of %s: %w", n.id, err)
		}
	}
	return nil
}

// failStalled fails the updates without progress for updateStall.
func (s *Server) failStalled(ctx context.Context) error {
	const stalled = ` WHERE n.update_state IN ('downloading', 'applying') AND n.update_at <= ?`
	cut := ms(s.now().Add(-updateStall))
	var some int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM nodes n`+stalled, cut).Scan(&some); err != nil || some == 0 {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		ns, err := s.queryNodes(ctx, tx, stalled, cut)
		if err != nil {
			return err
		}
		for _, n := range ns {
			if err := s.failUpdate(ctx, tx, ch, n, "timeout: no progress in 10 minutes"); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) queryNodes(ctx context.Context, q querier, where string, args ...any) ([]*nodeRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+nodeCols+where+` ORDER BY n.pk`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*nodeRow
	for rows.Next() {
		n, err := s.scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// rolloutPlan is one step of a rollout: next is the state to store (nil =
// none), changed whether there is anything to write.
type rolloutPlan struct {
	next            *rolloutState
	withdraw, order []*nodeRow
	changed         bool
}

// planRollout decides the next step of network pk (PROTOCOL-M8 §4.3): one
// canary, then batches of 10 % of the candidates, each once the previous
// one is over with some node done. It only reads.
func (s *Server) planRollout(ctx context.Context, q querier, pk int64, id string) (p rolloutPlan, err error) {
	var auto string
	if err := q.QueryRowContext(ctx, `SELECT auto_update FROM networks WHERE pk = ?`, pk).Scan(&auto); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return p, err
	}
	var st rolloutState
	had, err := readMeta(ctx, q, metaRollout+id, &st)
	if err != nil {
		return p, err
	}
	nodes, err := s.queryNodes(ctx, q, ` WHERE n.network_pk = ? AND `+liveNodes, append([]any{pk}, s.liveArgs()...)...)
	if err != nil {
		return p, err
	}
	// The orders of the rollout that their agents have not started.
	var waiting []*nodeRow
	for _, n := range nodes {
		if n.Update.State != updatePending {
			continue
		}
		var ord updateOrder
		if _, err := readMeta(ctx, q, metaUpdateOrder+n.ID, &ord); err != nil {
			return p, err
		}
		if ord.By == byAuto {
			waiting = append(waiting, n)
		}
	}
	if auto != autoUpdateAuto { // turned off: what has not started stays as it was
		return rolloutPlan{withdraw: waiting, changed: had}, nil
	}
	_, latest, _ := s.updates.cached()
	if latest == nil {
		return p, nil
	}
	next := st
	if st.Version != latest.Version { // a new release starts over
		next = rolloutState{Version: latest.Version}
	}
	forLatest := func(n *nodeRow) bool { return n.Update.Target != nil && *n.Update.Target == latest.Version }
	for _, n := range nodes {
		if n.Update.State == updateFailed && forLatest(n) { // stop, and take back what has not started
			return rolloutPlan{next: &next, withdraw: waiting, changed: len(waiting) > 0 || next.Version != st.Version}, nil
		}
	}
	online := func(n *nodeRow) bool { return n.LastSeenAt.After(s.now().Add(-rolloutOnline)) }
	for _, n := range waiting {
		if !online(n) || !forLatest(n) {
			p.withdraw = append(p.withdraw, n)
		}
	}
	var batch []string // what is left of it: done or still going
	done, going := 0, 0
	for _, n := range nodes {
		switch {
		case !slices.Contains(next.Batch, n.ID):
			continue
		case n.AgentVersion != nil && !older(*n.AgentVersion, &latest.Version) && !n.updating() && n.Update.State != updateFailed:
			done++
		case n.updating() && forLatest(n) && (n.Update.State != updatePending || online(n)):
			going++
		default:
			continue // withdrawn, cancelled, sent elsewhere, or an admin's order to a node that is off
		}
		batch = append(batch, n.ID)
	}
	if going == 0 {
		next.Passed = next.Passed || done > 0
		var cands []*nodeRow
		stored := map[string]bool{}
		for _, n := range nodes {
			if !online(n) || n.updating() || n.AgentVersion == nil || !older(*n.AgentVersion, &latest.Version) || blockedFor(n, latest) != nil {
				continue
			}
			f, _ := latest.For(nodePlatform(n))
			ok, seen := stored[f.Name]
			if !seen {
				if ok, err = fileStored(ctx, q, latest.Version, f); err != nil {
					return p, err
				}
				stored[f.Name] = ok
			}
			if ok {
				cands = append(cands, n)
			}
		}
		size := 1
		if next.Passed {
			size = max(1, len(cands)/10)
		}
		p.order = cands[:min(size, len(cands))]
		batch = nil
		for _, n := range p.order {
			batch = append(batch, n.ID)
		}
	}
	next.Batch = batch
	p.next = &next
	p.changed = !had || len(p.withdraw)+len(p.order) > 0 || next.Version != st.Version || next.Passed != st.Passed ||
		!slices.Equal(next.Batch, st.Batch)
	return p, nil
}

// dropOrphanOrders forgets what meta keeps about nodes and networks that
// are gone.
func (s *Server) dropOrphanOrders(ctx context.Context) {
	for _, q := range []string{
		`DELETE FROM meta WHERE key LIKE 'update_order:%' AND NOT EXISTS (SELECT 1 FROM nodes WHERE 'update_order:' || id = meta.key)`,
		`DELETE FROM meta WHERE key LIKE 'rollout:%' AND NOT EXISTS (SELECT 1 FROM networks WHERE 'rollout:' || id = meta.key)`,
	} {
		if _, err := s.execStmt(ctx, q); err != nil && ctx.Err() == nil {
			s.log.Printf("updates: %v", err)
		}
	}
}

// updateBinary is GET /v1/self/update/binary: the verified binary of n's
// update target for n's platform, with Range (http.ServeContent over
// blobReader). 404 update_not_available without one; 503 + Retry-After over
// maxDownloads.
func (s *Server) updateBinary(w http.ResponseWriter, r *http.Request, n *nodeRow) {
	_, f, err := s.orderedFile(r.Context(), s.db, n)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if f == nil || r.URL.Query().Get("version") != *n.Update.Target {
		s.writeErr(w, errf(http.StatusNotFound, "update_not_available", "this node has no such update"))
		return
	}
	select {
	case s.updates.downloads <- struct{}{}:
		defer func() { <-s.updates.downloads }()
	default:
		e := errf(http.StatusServiceUnavailable, "rate_limited", "%d downloads at once on this instance; retry", maxDownloads)
		e.headers = http.Header{"Retry-After": {"10"}}
		s.writeErr(w, e)
		return
	}
	// A client that stops reading does not keep its place for ever: the
	// agent resumes with Range. (Not every ResponseWriter has deadlines.)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(binaryTimeout))
	buf := blobPool.Get().(*[]byte)
	defer blobPool.Put(buf)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+f.SHA256+`"`)
	http.ServeContent(w, r, "", time.Time{}, &blobReader{ctx: r.Context(), db: s.db, sem: s.updates.reads,
		version: *n.Update.Target, goos: f.GOOS, goarch: f.GOARCH, size: f.Size, buf: *buf, cur: -1})
}

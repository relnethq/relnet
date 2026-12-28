package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"relnet/internal/buildinfo"
)

// Release check glue (M7, stream I; docs/PROTOCOL-M7.md "Release").
// Signatures frozen by the assertions in server.go; bodies are I's.
//
// With Config.UpdateCheckURL set and Config.UpdateCheck on, the leader
// GETs the URL every hour (jitter, If-None-Match, 10 s timeout,
// User-Agent relnet/<version>, Config.UpdateCheckClient) and stores {tag,
// url, etag, checked_at, error} in meta.latest_release; every instance
// reads meta. Without a URL nothing is ever requested ("not configured").

const (
	metaLatestRelease = "latest_release"
	// releaseEvery is the pace of the check, releaseJitter its ± jitter
	// (PROTOCOL-M7 §2.3 [F0]).
	releaseEvery  = time.Hour
	releaseJitter = 5 * time.Minute
	// releaseTimeout bounds one request (real time).
	releaseTimeout = 10 * time.Second
	// releaseReread is how stale an instance's cache of meta may get
	// before updateAvailable rereads it (in the background; PostgreSQL
	// only: with SQLite the one instance is the leader that writes it).
	releaseReread = time.Minute
	// releaseMaxBody caps what is read of an answer.
	releaseMaxBody = 1 << 20
)

// Errors of GET /v1/server/release while the check is off (Q30).
const (
	releaseNotConfigured = "update check not configured (-update-check-url)"
	releaseDisabled      = "update check disabled (-update-check=false)"
	releaseTurnedOff     = "turned off in the panel"
)

// latestRelease is meta.latest_release. CheckedAt is the last check that
// got an answer from the server (any HTTP status); Error the last check's
// failure ("" = it worked). Source is the URL that was asked: the cache of
// another URL (the flag changed) is not used. Tag is "" when unknown.
type latestRelease struct {
	Tag       string     `json:"tag"`
	URL       string     `json:"url"`
	ETag      string     `json:"etag"`
	CheckedAt *time.Time `json:"checked_at"`
	Error     string     `json:"error"`
	Source    string     `json:"source,omitempty"`
}

// releaseState is stream I's runtime state (Server.release).
type releaseState struct {
	client *http.Client // nil when the check is off

	mu     sync.Mutex
	latest latestRelease // this instance's cache of meta
	readAt time.Time     // when the cache was last loaded (domain clock); zero = never

	rereading atomic.Bool // a background reread of meta is running
}

// initRelease creates the release check's state from the Config (New).
func (s *Server) initRelease() {
	st := &releaseState{}
	if s.releaseCfg.on {
		st.client = releaseClient(s.releaseCfg.client)
	}
	s.release = st
}

// releaseClient is c (nil = a default client) as the check uses it: no
// cookies, no redirect to another host or from https to http, at most 3
// redirects, a 10 s timeout. c itself is not changed.
func releaseClient(c *http.Client) *http.Client {
	var out http.Client
	if c != nil {
		out = *c
	}
	out.Jar = nil
	if out.Timeout == 0 || out.Timeout > releaseTimeout {
		out.Timeout = releaseTimeout
	}
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		first := via[0].URL
		switch {
		case len(via) >= 3:
			return errors.New("too many redirects")
		case req.URL.Host != first.Host:
			return fmt.Errorf("redirect to another host (%s) refused", req.URL.Host)
		case first.Scheme == "https" && req.URL.Scheme != "https":
			return errors.New("redirect from https to http refused")
		}
		return nil
	}
	return &out
}

// currentVersion is this instance's version (Config.Version, else the
// binary's).
func (s *Server) currentVersion() string {
	if v := s.clusterCfg.version; v != "" {
		return v
	}
	return buildinfo.Version()
}

// runReleaseCheck runs the release check until ctx is done (on the
// leader: Run wraps it in leaderOnly). On the domain clock. Returns at
// once when the check is off (no URL or -update-check=false).
//
// The first check is when it starts leading, unless meta says the
// cluster asked the same URL less than an hour ago (a restart or a
// failover does not ask again: one request per hour per cluster); then
// every hour ± 5 minutes.
func (s *Server) runReleaseCheck(ctx context.Context) {
	if !s.releaseCfg.on {
		return
	}
	st := s.release
	var wait time.Duration
	if l, err := s.readLatestRelease(ctx, s.db); err == nil {
		st.store(l, s.now())
		if l.Source == s.releaseCfg.url && l.CheckedAt != nil {
			wait = l.CheckedAt.Add(releaseEvery).Sub(s.now())
		}
	} else if ctx.Err() == nil {
		s.log.Printf("release check: %v", err)
	}
	for {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-s.clock.After(wait):
			}
		}
		if ctx.Err() != nil {
			return
		}
		if err := s.checkRelease(ctx); err != nil && ctx.Err() == nil {
			s.log.Printf("release check: %v", err)
		}
		wait = releaseEvery + time.Duration(rand.Int64N(int64(2*releaseJitter))) - releaseJitter
	}
}

// checkRelease asks the release server once and stores the outcome in
// meta and in the cache. The error is the outcome's (also stored); a
// database error is returned as is.
func (s *Server) checkRelease(ctx context.Context) error {
	st := s.release
	now := s.now()
	prev, _ := st.cached()
	if prev.Source != s.releaseCfg.url {
		prev = latestRelease{} // another URL's: start over
	}
	next := s.askRelease(ctx, prev, now)
	next.Source = s.releaseCfg.url
	if ctx.Err() != nil {
		return ctx.Err() // lost the leadership or shutting down: keep meta
	}
	if err := s.writeLatestRelease(ctx, next); err != nil {
		return err
	}
	st.store(next, now)
	if next.Error != "" {
		return errors.New(next.Error)
	}
	return nil
}

// askRelease is one GET of the release URL from prev (the last known
// release): the new latestRelease. A failure keeps prev's tag and sets
// Error; a 404 means no release; a tag that is not vX.Y.Z (or a draft or
// prerelease) is ignored: no tag, nothing marked.
func (s *Server) askRelease(ctx context.Context, prev latestRelease, now time.Time) latestRelease {
	next := prev
	next.Error = ""
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.releaseCfg.url, nil)
	if err != nil {
		next.Error = "bad -update-check-url: " + err.Error()
		return next
	}
	req.Header.Set("User-Agent", "relnet/"+s.currentVersion())
	req.Header.Set("Accept", "application/vnd.github+json")
	if prev.ETag != "" && prev.Tag != "" {
		req.Header.Set("If-None-Match", prev.ETag)
	}
	resp, err := s.release.client.Do(req)
	if err != nil {
		next.Error = err.Error()
		return next
	}
	defer resp.Body.Close()
	next.CheckedAt = &now
	switch resp.StatusCode {
	case http.StatusNotModified:
		if prev.Tag == "" {
			next.Error = "unexpected 304 Not Modified"
		}
	case http.StatusOK:
		var body struct {
			TagName    string `json:"tag_name"`
			HTMLURL    string `json:"html_url"`
			Draft      bool   `json:"draft"`
			Prerelease bool   `json:"prerelease"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, releaseMaxBody)).Decode(&body); err != nil {
			next.Error = "bad answer: " + err.Error()
			break
		}
		if _, ok := buildinfo.Compare(body.TagName, body.TagName); !ok || body.Draft || body.Prerelease {
			next.Tag, next.URL, next.ETag = "", "", ""
			next.Error = fmt.Sprintf("latest release %.64q is not vX.Y.Z: ignored", body.TagName)
			break
		}
		next.Tag, next.URL, next.ETag = body.TagName, body.HTMLURL, resp.Header.Get("ETag")
	case http.StatusNotFound:
		next.Tag, next.URL, next.ETag = "", "", ""
		next.Error = "no release published"
	default:
		next.Error = "HTTP " + resp.Status
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, releaseMaxBody))
	return next
}

// store replaces the cache.
func (st *releaseState) store(l latestRelease, now time.Time) {
	st.mu.Lock()
	st.latest, st.readAt = l, now
	st.mu.Unlock()
}

// cached is the cache and when it was loaded.
func (st *releaseState) cached() (latestRelease, time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.latest, st.readAt
}

// readLatestRelease is meta.latest_release (zero when absent).
func (s *Server) readLatestRelease(ctx context.Context, q querier) (latestRelease, error) {
	var l latestRelease
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaLatestRelease).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	if err := json.Unmarshal([]byte(v), &l); err != nil {
		return latestRelease{}, fmt.Errorf("meta.%s: %w", metaLatestRelease, err)
	}
	return l, nil
}

// writeLatestRelease stores l in meta.latest_release (portable upsert).
func (s *Server) writeLatestRelease(ctx context.Context, l latestRelease) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	for range 2 {
		res, err := s.db.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = ?`, string(b), metaLatestRelease)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return nil
		}
		res, err = s.db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT DO NOTHING`,
			metaLatestRelease, string(b))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return nil
		}
	}
	return errors.New("meta." + metaLatestRelease + ": not written")
}

// latestTag is the cached latest tag if it is a check of the
// configured URL ("" otherwise).
func (s *Server) latestTag() string {
	l, _ := s.release.cached()
	if l.Source != s.releaseCfg.url {
		return ""
	}
	return l.Tag
}

// rereadSoon refreshes the cache from meta in the background when it is
// older than releaseReread (PostgreSQL: another instance may be the
// leader that writes it). Never blocks the caller.
func (s *Server) rereadSoon() {
	if s.dialect != dialectPostgres || s.db == nil {
		return
	}
	st := s.release
	if _, at := st.cached(); !at.IsZero() && s.now().Sub(at) < releaseReread {
		return
	}
	if !st.rereading.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer st.rereading.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
		defer cancel()
		if l, err := s.readLatestRelease(ctx, s.db); err == nil {
			st.store(l, s.now())
		}
	}()
}

// updateAvailable reports whether agent_version ver is a semver vX.Y.Z
// older than the latest release (false when unknown, "dev", "dev+…",
// untagged, or the check is off). It never touches the database
// (scanNode calls it inside transactions): it reads the instance's cached
// latest release.
//
// M8: with -update-source the latest release is that of the last verified
// manifest.
func (s *Server) updateAvailable(ver *string) bool {
	if ver != nil && s.updateSource != "" && s.updates != nil {
		c, ok := buildinfo.Compare(*ver, s.sourceLatest())
		return ok && c < 0
	}
	if ver == nil || s.release == nil || !s.releaseCfg.on {
		return false
	}
	s.rereadSoon()
	c, ok := buildinfo.Compare(*ver, s.latestTag())
	return ok && c < 0
}

// releaseJSON is the Release schema.
type releaseJSON struct {
	Enabled         bool       `json:"enabled"`
	Current         string     `json:"current"`
	Latest          *string    `json:"latest"`
	URL             *string    `json:"url"`
	CheckedAt       *time.Time `json:"checked_at"`
	Error           *string    `json:"error"`
	UpdateAvailable bool       `json:"update_available"`
	// M8 (-update-source; s.releaseStored, update_glue.go): the version of
	// the last manifest read, whether its binaries are stored here, and
	// whether its signature checks out with this binary's keys.
	Manifest *string `json:"manifest"`
	Cached   bool    `json:"cached"`
	Verified bool    `json:"verified"`
	// SelfUpdate is the update of this server from the panel
	// (self_update.go); null = it cannot be updated from here.
	SelfUpdate *selfUpdateJSON `json:"self_update"`
	// Switchable: PATCH /v1/server/release turns the check on and off.
	Switchable bool `json:"switchable"`
}

// getRelease is GET /v1/server/release (server-scoped token): {enabled,
// current, latest, url, checked_at, error, update_available} of this
// control instance; without a URL enabled is false and error says "not
// configured".
func (s *Server) getRelease(r *http.Request, c *caller) (int, any, error) {
	out, err := s.releaseNow(r.Context())
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out, nil
}

func (s *Server) releaseInfo(ctx context.Context) (releaseJSON, error) {
	out := releaseJSON{Enabled: s.releaseCfg.on, Current: s.currentVersion()}
	var err error
	if out.Manifest, out.Cached, out.Verified, err = s.releaseStored(ctx, s.db); err != nil {
		return out, err
	}
	if s.updateSource != "" { // releaseStored has just read meta
		s.sourceRelease(&out)
		return out, nil
	}
	if !s.releaseCfg.on {
		e := releaseNotConfigured
		if s.releaseCfg.url != "" {
			e = releaseDisabled
		}
		out.Error = &e
		return out, nil
	}
	// Fresh from meta (outside any transaction): the leader may be
	// another instance.
	l, err := s.readLatestRelease(ctx, s.db)
	if err != nil {
		return out, err
	}
	s.release.store(l, s.now())
	if l.Source != s.releaseCfg.url {
		l = latestRelease{}
	}
	if l.Tag != "" {
		out.Latest = &l.Tag
		if l.URL != "" {
			out.URL = &l.URL
		}
		cmp, ok := buildinfo.Compare(out.Current, l.Tag)
		out.UpdateAvailable = ok && cmp < 0
	}
	if l.CheckedAt != nil {
		t := l.CheckedAt.UTC()
		out.CheckedAt = &t
	}
	if l.Error != "" {
		out.Error = &l.Error
	}
	return out, nil
}

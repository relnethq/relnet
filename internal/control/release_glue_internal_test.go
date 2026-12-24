package control

// M7 stream I2 (PROTOCOL-M7 "Release"): the leader's release check against
// a GitHub-like "latest release" endpoint on httptest, on the fake domain
// clock. PostgreSQL cases (two instances) skip without RELNET_TEST_PG.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/pgdb/pgdbtest"
)

var relEpoch = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

// relGitHub is a GitHub-like /releases/latest that counts requests.
type relGitHub struct {
	mu         sync.Mutex
	tag        string
	prerelease bool
	draft      bool
	status     int    // 0 = 200/304
	body       string // raw body instead of the JSON (status 200)
	redirect   string // answer 302 to this URL
	requests   atomic.Int32
	notMod     atomic.Int32
	lastUA     atomic.Value
	lastAccept atomic.Value
	cookies    atomic.Int32
}

func (g *relGitHub) set(f func(*relGitHub)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f(g)
}

func (g *relGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.requests.Add(1)
	g.lastUA.Store(r.Header.Get("User-Agent"))
	g.lastAccept.Store(r.Header.Get("Accept"))
	if r.Header.Get("Cookie") != "" {
		g.cookies.Add(1)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.redirect != "" && r.URL.Path == "/repos/x/relnet/releases/latest" {
		http.SetCookie(w, &http.Cookie{Name: "track", Value: "me"})
		http.Redirect(w, r, g.redirect, http.StatusFound)
		return
	}
	if !strings.HasSuffix(r.URL.Path, "/releases/latest") {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("User-Agent") == "" {
		http.Error(w, "UA required", http.StatusForbidden)
		return
	}
	if g.status != 0 {
		w.WriteHeader(g.status)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		return
	}
	if g.body != "" {
		_, _ = w.Write([]byte(g.body))
		return
	}
	etag := `W/"` + g.tag + `"`
	if r.Header.Get("If-None-Match") == etag {
		g.notMod.Add(1)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"tag_name": g.tag, "html_url": "https://example.invalid/x/relnet/releases/tag/" + g.tag,
		"prerelease": g.prerelease, "draft": g.draft,
	})
}

type relRoundTrip func(*http.Request) (*http.Response, error)

func (f relRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// failingClient fails the test if it is ever used.
func failingClient(t *testing.T, calls *atomic.Int32) *http.Client {
	return &http.Client{Transport: relRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		t.Errorf("request to %s with the check off", r.URL)
		return nil, errors.New("must not be called")
	})}
}

// relServer is a Server on a fresh SQLite database (PostgreSQL with
// RELNET_TEST_PG) with the release check configured by cfg.
func relServer(t *testing.T, clk *fake.Clock, cfg func(*Config)) *Server {
	t.Helper()
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return relServerOn(db, clk, cfg)
}

// relServerOn is relServer on db (another instance, or a restart).
func relServerOn(db *sql.DB, clk *fake.Clock, cfg func(*Config)) *Server {
	c := Config{DB: db, Clock: clk, SecretKey: make([]byte, 32), Version: "v0.7.0", UpdateCheck: true,
		Logger: log.New(io.Discard, "", 0)}
	cfg(&c)
	return New(c)
}

// ghURL serves g and returns its latest-release URL.
func ghURL(t *testing.T, g *relGitHub) string {
	hs := httptest.NewServer(g)
	t.Cleanup(hs.Close)
	return hs.URL + "/repos/x/relnet/releases/latest"
}

func (s *Server) testMeta(t *testing.T) latestRelease {
	t.Helper()
	l, err := s.readLatestRelease(context.Background(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func vptr(s string) *string { return &s }

// One check against each kind of answer: what is cached, stored in meta
// and marked.
func TestINV_ReleaseCheckAnswers(t *testing.T) {
	ctx := context.Background()
	newS := func(t *testing.T, g *relGitHub) (*Server, *fake.Clock) {
		clk := fake.New(relEpoch)
		url := ghURL(t, g)
		return relServer(t, clk, func(c *Config) { c.UpdateCheckURL = url }), clk
	}

	t.Run("release, headers, ETag and 304", func(t *testing.T) {
		g := &relGitHub{tag: "v0.7.1"}
		s, clk := newS(t, g)
		if err := s.checkRelease(ctx); err != nil {
			t.Fatal(err)
		}
		if ua, _ := g.lastUA.Load().(string); ua != "relnet/v0.7.0" {
			t.Errorf("User-Agent %q", ua)
		}
		if a, _ := g.lastAccept.Load().(string); a != "application/vnd.github+json" {
			t.Errorf("Accept %q", a)
		}
		l := s.testMeta(t)
		if l.Tag != "v0.7.1" || l.ETag != `W/"v0.7.1"` || l.Error != "" || l.CheckedAt == nil || !l.CheckedAt.Equal(relEpoch) ||
			!strings.HasSuffix(l.URL, "/v0.7.1") {
			t.Fatalf("meta %+v", l)
		}
		if !s.updateAvailable(vptr("v0.7.0")) || s.updateAvailable(vptr("v0.7.1")) || s.updateAvailable(vptr("v0.8.0")) {
			t.Fatal("marks")
		}
		clk.Advance(time.Hour)
		if err := s.checkRelease(ctx); err != nil || g.notMod.Load() != 1 {
			t.Fatalf("revalidation: %v, 304s %d", err, g.notMod.Load())
		}
		if l := s.testMeta(t); l.Tag != "v0.7.1" || !l.CheckedAt.Equal(relEpoch.Add(time.Hour)) {
			t.Fatalf("after 304 %+v", l)
		}
		g.set(func(g *relGitHub) { g.tag = "v0.8.0" })
		if err := s.checkRelease(ctx); err != nil || s.latestTag() != "v0.8.0" || !s.updateAvailable(vptr("v0.7.1")) {
			t.Fatalf("new release: %v %q", err, s.latestTag())
		}
	})

	for _, c := range []struct {
		name string
		g    *relGitHub
		err  string
	}{
		{"prerelease", &relGitHub{tag: "v0.8.0-rc1"}, "not vX.Y.Z"},
		{"prerelease flag", &relGitHub{tag: "v0.8.0", prerelease: true}, "not vX.Y.Z"},
		{"draft", &relGitHub{tag: "v0.8.0", draft: true}, "not vX.Y.Z"},
		{"m7 tag", &relGitHub{tag: "m7"}, "not vX.Y.Z"},
		{"no release (404)", &relGitHub{status: http.StatusNotFound}, "no release published"},
		{"bad JSON", &relGitHub{body: "<html>"}, "bad answer"},
		{"server error", &relGitHub{status: http.StatusBadGateway}, "502"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := newS(t, c.g)
			err := s.checkRelease(ctx)
			l := s.testMeta(t)
			if err == nil || !strings.Contains(l.Error, c.err) || l.Tag != "" || s.updateAvailable(vptr("v0.0.1")) {
				t.Fatalf("err %v meta %+v", err, l)
			}
		})
	}

	t.Run("rate limited keeps the last tag", func(t *testing.T) {
		g := &relGitHub{tag: "v0.7.1"}
		s, clk := newS(t, g)
		_ = s.checkRelease(ctx)
		g.set(func(g *relGitHub) { g.status = http.StatusForbidden })
		clk.Advance(time.Hour)
		err := s.checkRelease(ctx)
		if l := s.testMeta(t); err == nil || l.Tag != "v0.7.1" || !strings.Contains(l.Error, "403") || !s.updateAvailable(vptr("v0.7.0")) {
			t.Fatalf("403: %v %+v", err, l)
		}
		g.set(func(g *relGitHub) { g.status = 0 })
		clk.Advance(time.Hour)
		if err := s.checkRelease(ctx); err != nil || s.testMeta(t).Error != "" {
			t.Fatalf("recovered: %v %+v", err, s.testMeta(t))
		}
	})

	t.Run("no network: error, nothing marked", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		url := "http://" + ln.Addr().String() + "/repos/x/relnet/releases/latest"
		ln.Close()
		s := relServer(t, fake.New(relEpoch), func(c *Config) { c.UpdateCheckURL = url })
		err = s.checkRelease(ctx)
		l := s.testMeta(t)
		if err == nil || l.Error == "" || l.Tag != "" || l.CheckedAt != nil || s.updateAvailable(vptr("v0.0.1")) {
			t.Fatalf("offline: %v %+v", err, l)
		}
	})

	t.Run("no redirect to another host, no cookies", func(t *testing.T) {
		other := &relGitHub{tag: "v9.0.0"}
		otherURL := ghURL(t, other)
		g := &relGitHub{redirect: strings.Replace(otherURL, "127.0.0.1", "localhost", 1)}
		s, _ := newS(t, g)
		jar := &recordingJar{}
		s.release.client.Jar = jar // a caller's jar is dropped by releaseClient; prove the copy has none
		s.release.client = releaseClient(s.release.client)
		err := s.checkRelease(ctx)
		if err == nil || other.requests.Load() != 0 || s.latestTag() != "" || !strings.Contains(s.testMeta(t).Error, "another host") {
			t.Fatalf("redirect: %v, other host asked %d times, meta %+v", err, other.requests.Load(), s.testMeta(t))
		}
		if jar.sets.Load() != 0 {
			t.Fatal("cookie jar used")
		}
	})

	t.Run("redirect on the same host is followed", func(t *testing.T) {
		g := &relGitHub{tag: "v0.7.1"}
		url := ghURL(t, g)
		g.set(func(g *relGitHub) { g.redirect = strings.Replace(url, "/repos/x/", "/repos/moved/", 1) })
		s := relServer(t, fake.New(relEpoch), func(c *Config) { c.UpdateCheckURL = url })
		if err := s.checkRelease(ctx); err != nil || s.latestTag() != "v0.7.1" || g.cookies.Load() != 0 {
			t.Fatalf("same host: %v %q, cookies sent %d", err, s.latestTag(), g.cookies.Load())
		}
	})
}

type recordingJar struct{ sets atomic.Int32 }

func (j *recordingJar) SetCookies(*url.URL, []*http.Cookie) { j.sets.Add(1) }
func (j *recordingJar) Cookies(*url.URL) []*http.Cookie     { return nil }

// The check off (no URL, or -update-check=false): runReleaseCheck returns
// at once and no request is ever made; nothing is marked even if meta
// holds a release (an earlier configuration).
func TestINV_ReleaseOffNoRequest(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  func(*Config)
		want string
	}{
		{"no url", func(c *Config) {}, releaseNotConfigured},
		{"disabled", func(c *Config) { c.UpdateCheck, c.UpdateCheckURL = false, "https://example.invalid/latest" }, releaseDisabled},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			clk := fake.New(relEpoch)
			s := relServer(t, clk, func(cfg *Config) { c.cfg(cfg); cfg.UpdateCheckClient = failingClient(t, &calls) })
			if err := s.writeLatestRelease(context.Background(), latestRelease{Tag: "v9.0.0", Source: s.releaseCfg.url}); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { s.runReleaseCheck(context.Background()); close(done) }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("runReleaseCheck did not return with the check off")
			}
			clk.Advance(10 * time.Hour)
			if calls.Load() != 0 || s.updateAvailable(vptr("v0.1.0")) {
				t.Fatalf("calls %d", calls.Load())
			}
			code, body, err := s.getRelease(httptest.NewRequest("GET", "/v1/server/release", nil), &caller{})
			r := body.(releaseJSON)
			if err != nil || code != 200 || r.Enabled || r.Error == nil || *r.Error != c.want || r.Latest != nil || r.UpdateAvailable ||
				r.Current != "v0.7.0" {
				t.Fatalf("release %d %+v %v", code, r, err)
			}
		})
	}
}

// waitRequests waits (real time) until g got n requests.
func waitRequests(t *testing.T, g *relGitHub, n int32) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); g.requests.Load() < n; {
		if time.Now().After(end) {
			t.Fatalf("%d requests, want %d", g.requests.Load(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The pace: a request when it starts leading, then one per hour ± 5 min;
// a restart within the hour does not ask again (meta says when), unless
// the URL changed.
func TestINV_ReleasePace(t *testing.T) {
	g := &relGitHub{tag: "v0.7.1"}
	url := ghURL(t, g)
	clk := fake.New(relEpoch)
	s := relServer(t, clk, func(c *Config) { c.UpdateCheckURL = url })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.runReleaseCheck(ctx); close(done) }()
	waitRequests(t, g, 1)
	for h := 1; h <= 10; h++ {
		if !clk.BlockUntil(1, 3*time.Second) {
			t.Fatal("no timer")
		}
		clk.Advance(54 * time.Minute) // before the earliest next check
		time.Sleep(10 * time.Millisecond)
		if n := g.requests.Load(); n != int32(h) {
			t.Fatalf("hour %d: %d requests before 55 min", h, n)
		}
		clk.Advance(12 * time.Minute) // past the latest
		waitRequests(t, g, int32(h+1))
	}
	cancel()
	<-done
	if n := g.requests.Load(); n != 11 {
		t.Fatalf("%d requests in 11 hours", n)
	}

	// A restart (or a new leader) 10 minutes later: meta is fresh, no
	// request yet, the tag is known at once.
	clk.Advance(10 * time.Minute)
	s2 := relServerOn(s.db, clk, func(c *Config) { c.UpdateCheckURL = url })
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { s2.runReleaseCheck(ctx); close(done) }()
	for end := time.Now().Add(3 * time.Second); s2.latestTag() != "v0.7.1"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("restart: tag %q", s2.latestTag())
		}
	}
	time.Sleep(20 * time.Millisecond)
	if n := g.requests.Load(); n != 11 {
		t.Fatalf("restart asked again: %d requests", n)
	}
	clk.Advance(51 * time.Minute) // an hour after the last check
	waitRequests(t, g, 12)
	cancel()
	<-done

	// Another URL: its first check is at once and the old tag is not used.
	g2 := &relGitHub{tag: "v0.9.0"}
	url2 := ghURL(t, g2)
	s3 := relServerOn(s.db, clk, func(c *Config) { c.UpdateCheckURL = url2 })
	if err := s3.writeLatestRelease(context.Background(), s.testMeta(t)); err != nil {
		t.Fatal(err)
	}
	_, _, _ = s3.getRelease(httptest.NewRequest("GET", "/v1/server/release", nil), &caller{})
	if s3.updateAvailable(vptr("v0.7.0")) {
		t.Fatal("another URL's cache used")
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	go s3.runReleaseCheck(ctx)
	waitRequests(t, g2, 1)
	for end := time.Now().Add(3 * time.Second); s3.latestTag() != "v0.9.0"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("tag %q", s3.latestTag())
		}
	}
}

// Two instances on one PostgreSQL database: only the leader asks (one
// request per hour for the cluster) and the other learns the release from
// meta (updateAvailable rereads it in the background; GET
// /v1/server/release at once).
func TestINV_ReleaseTwoInstances(t *testing.T) {
	dsn := haDSN(t)
	haClusterClock(t) // never advanced: the lease holds
	g := &relGitHub{tag: "v0.7.1"}
	url := ghURL(t, g)
	clk := fake.New(relEpoch)
	cfg := Config{Clock: clk, Version: "v0.7.0", UpdateCheck: true, UpdateCheckURL: url, SecretKey: make([]byte, 32)}
	a, b := cfg, cfg
	a.InstanceID, b.InstanceID = "a", "b"
	na := haStart(t, dsn, a, true)
	nb := haStart(t, dsn, b, true)
	haWait(t, "one leader", 5*time.Second, func() bool { return len(haLeaders(na, nb)) == 1 })
	waitRequests(t, g, 1)
	for range 5 {
		clk.Advance(66 * time.Minute)
		time.Sleep(30 * time.Millisecond)
	}
	if n := g.requests.Load(); n > 6 {
		t.Fatalf("%d requests in 5.5 hours with two instances", n)
	}
	follower := na
	if na.s.isLeader() {
		follower = nb
	}
	_, body, err := follower.s.getRelease(httptest.NewRequest("GET", "/v1/server/release", nil), &caller{})
	if r := body.(releaseJSON); err != nil || r.Latest == nil || *r.Latest != "v0.7.1" || !r.UpdateAvailable {
		t.Fatalf("follower release %+v %v", r, err)
	}
	follower.s.release.store(latestRelease{}, time.Time{}) // forget: updateAvailable must reread
	haWait(t, "the follower rereads meta", 3*time.Second, func() bool { return follower.s.updateAvailable(vptr("v0.7.0")) })
}

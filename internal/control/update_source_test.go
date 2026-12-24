package control

// M8 R2 (TestREL_*): reading -update-source, storing its binaries and
// serving them. PostgreSQL cases (two instances) skip without
// RELNET_TEST_PG.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/releasesig"
	sigfake "relnet/internal/releasesig/fake"
)

// mirror is an https -update-source that counts what it is asked.
type mirror struct {
	mu    sync.Mutex
	files map[string][]byte
	gets  map[string]int
	total atomic.Int32
	hs    *httptest.Server
}

func newMirror(t *testing.T, r *sigfake.Release) *mirror {
	m := &mirror{gets: map[string]int{}}
	m.publish(r)
	m.hs = httptest.NewTLSServer(m)
	t.Cleanup(m.hs.Close)
	return m
}

func (m *mirror) publish(r *sigfake.Release) {
	files := map[string][]byte{releasesig.ManifestName: r.Manifest, releasesig.SigName: r.Sig}
	for n, b := range r.Files {
		files[n] = b
	}
	m.mu.Lock()
	m.files = files
	m.mu.Unlock()
}

func (m *mirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.total.Add(1)
	name := strings.TrimPrefix(r.URL.Path, "/rel/")
	m.mu.Lock()
	m.gets[name]++
	b, ok := m.files[name]
	m.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}

func (m *mirror) binaries() (n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, c := range m.gets {
		if strings.HasPrefix(name, "relnet_") {
			n += c
		}
	}
	return n
}

func (m *mirror) url() string { return m.hs.URL + "/rel/manifest.json" }

func (m *mirror) config(v releasesig.Verifier) func(*Config) {
	return func(c *Config) {
		c.UpdateSource, c.UpdateVerifier, c.UpdateCheckClient = m.url(), v, m.hs.Client()
	}
}

// relBin is a binary of a few chunks, different for every name.
func relBin(name string) []byte { return bytes.Repeat([]byte(name+"\n"), 600_000/(len(name)+1)) }

func relBins(version string) map[string][]byte {
	return map[string][]byte{"linux/amd64": relBin("linux amd64 " + version), "darwin/arm64": relBin("darwin arm64 " + version)}
}

// readOnce is one turn of runUpdates.
func readOnce(t *testing.T, s *Server) error {
	t.Helper()
	m := s.checkSource(context.Background(), nil)
	if m == nil {
		st, _, _ := s.updates.cached()
		return errors.New(st.Error)
	}
	err := s.storeRelease(context.Background(), m)
	s.noteStored(context.Background(), err)
	return err
}

func relStatus(t *testing.T, s *Server) releaseJSON {
	t.Helper()
	_, body, err := s.getRelease(httptest.NewRequest("GET", "/v1/server/release", nil), &caller{})
	if err != nil {
		t.Fatal(err)
	}
	return body.(releaseJSON)
}

func countRows(t *testing.T, db *sql.DB, q string, args ...any) (n int) {
	t.Helper()
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// storedBytes is what an agent would download.
func storedBytes(t *testing.T, s *Server, version string, f releasesig.File) []byte {
	t.Helper()
	b, err := io.ReadAll(&blobReader{ctx: context.Background(), db: s.db, sem: s.updates.reads, version: version,
		goos: f.GOOS, goarch: f.GOARCH, size: f.Size, buf: make([]byte, blobChunk), cur: -1})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestREL_SourceFlag(t *testing.T) {
	for v, ok := range map[string]bool{
		"dir:/srv/releases":                        true,
		"https://mirror.example/rel/manifest.json": true,
		"https://mirror.example/manifest.json":     true,
		"dir:relative":                             false,
		"/srv/releases":                            false,
		"http://mirror.example/manifest.json":      false,
		"https://mirror.example/rel/":              false,
		"https://mirror.example/latest.json":       false,
		"https://u:p@mirror.example/manifest.json": false,
		"https://mirror.example/manifest.json?t=1": false,
		"https:///manifest.json":                   false,
	} {
		if _, err := parseUpdateSource(v, nil); (err == nil) != ok {
			t.Errorf("%s: %v", v, err)
		}
	}
}

// -update-check=false, or no source: not a single request.
func TestREL_NoRequests(t *testing.T) {
	sg := sigfake.NewSigner()
	mi := newMirror(t, sg.Release("v0.8.1", relBins("v0.8.1")))
	for name, cfg := range map[string]func(*Config){
		"-update-check=false": func(c *Config) { mi.config(sg.Verifier())(c); c.UpdateCheck = false },
		"no source":           func(c *Config) { mi.config(sg.Verifier())(c); c.UpdateSource = "" },
	} {
		clk := fake.New(relEpoch)
		s := relServer(t, clk, cfg)
		done := make(chan struct{})
		go func() { defer close(done); s.runUpdates(context.Background()) }()
		select {
		case <-done: // returns at once
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still running", name)
		}
		r := relStatus(t, s)
		if r.Enabled || r.Manifest != nil || r.Error == nil || !strings.Contains(*r.Error, "not configured") {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if n := mi.total.Load(); n != 0 {
		t.Fatalf("%d requests", n)
	}
}

// Read at start and every hour; each binary is downloaded once and stored
// byte for byte, over https and from a directory.
func TestREL_SourceStores(t *testing.T) {
	sg := sigfake.NewSigner()
	rel := sg.Release("v0.8.1", relBins("v0.8.1"))
	mi := newMirror(t, rel)
	dir := t.TempDir()
	for name, b := range mi.files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, cfg := range map[string]func(*Config){
		"https": mi.config(sg.Verifier()),
		"dir":   func(c *Config) { c.UpdateSource, c.UpdateVerifier = "dir:"+dir, sg.Verifier() },
	} {
		t.Run(name, func(t *testing.T) {
			clk := fake.New(relEpoch)
			s := relServer(t, clk, cfg)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); s.runUpdates(ctx) }()
			defer func() { cancel(); <-done }()
			haWait(t, "everything stored", 10*time.Second, func() bool { return relStatus(t, s).Cached })
			if name == "https" {
				for i := range 3 {
					start := clk.Now()
					haWait(t, "the hourly read", 5*time.Second, func() bool {
						clk.Advance(time.Minute)
						mi.mu.Lock()
						defer mi.mu.Unlock()
						return mi.gets[releasesig.ManifestName] >= i+2
					})
					if d := clk.Now().Sub(start); d < 55*time.Minute {
						t.Errorf("read again after %v", d)
					}
				}
				if n := mi.binaries(); n != 2 {
					t.Errorf("%d binary downloads, want 2", n)
				}
			}
			m, err := sg.Verifier().Verify(rel.Manifest, rel.Sig)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range m.Files {
				if !bytes.Equal(storedBytes(t, s, "v0.8.1", f), rel.Files[f.Name]) {
					t.Errorf("%s: stored bytes differ", f.Name)
				}
			}
			r := relStatus(t, s)
			if !r.Verified || *r.Manifest != "v0.8.1" || *r.Latest != "v0.8.1" || r.Error != nil || !s.updateAvailable(vptr("v0.8.0")) {
				t.Errorf("release %+v", r)
			}
		})
	}
}

// Nothing is downloaded from a manifest that does not check out, and it
// does not take away the last good release.
func TestREL_BadManifests(t *testing.T) {
	sg, other := sigfake.NewSigner(), sigfake.NewSigner()
	good := sg.Release("v0.8.1", relBins("v0.8.1"))
	edit := func(f func(r *sigfake.Release)) *sigfake.Release {
		r := sg.Release("v0.8.2", relBins("v0.8.2"))
		f(r)
		return r
	}
	for name, bad := range map[string]*sigfake.Release{
		"one byte":    edit(func(r *sigfake.Release) { r.Manifest[len(r.Manifest)/2] ^= 1 }),
		"another key": other.Release("v0.8.2", relBins("v0.8.2")),
		"crossed version": edit(func(r *sigfake.Release) {
			r.Sig = bytes.Replace(r.Sig, []byte("version v0.8.2"), []byte("version v0.8.3"), 1)
		}),
		"another release's signature": edit(func(r *sigfake.Release) { r.Sig = good.Sig }),
		"malformed signature":         edit(func(r *sigfake.Release) { r.Sig = []byte("hello\n") }),
		"huge manifest":               edit(func(r *sigfake.Release) { r.Manifest = make([]byte, releasesig.MaxManifestSize+10) }),
	} {
		t.Run(name, func(t *testing.T) {
			mi := newMirror(t, bad)
			s := relServer(t, fake.New(relEpoch), mi.config(sg.Verifier()))
			if err := readOnce(t, s); err == nil || !strings.Contains(err.Error(), "signature") {
				t.Fatalf("error %v", err)
			}
			r := relStatus(t, s)
			if r.Verified || r.Cached || r.Manifest != nil || r.Latest != nil || r.Error == nil {
				t.Fatalf("release %+v", r)
			}
			if n := mi.binaries(); n != 0 {
				t.Fatalf("%d binaries downloaded", n)
			}
			// Good, then bad again.
			mi.publish(good)
			if err := readOnce(t, s); err != nil {
				t.Fatal(err)
			}
			mi.publish(bad)
			n := mi.binaries()
			_ = readOnce(t, s)
			if r := relStatus(t, s); r.Verified || r.Latest == nil || *r.Latest != "v0.8.1" || mi.binaries() != n {
				t.Fatalf("after a good one: %+v", r)
			}
			if n := countRows(t, s.db, `SELECT count(*) FROM release_files WHERE version <> 'v0.8.1'`); n != 0 {
				t.Fatalf("%d rows of the bad release", n)
			}
		})
	}
}

// A binary that does not match its manifest is never verified; once the
// mirror is right the next try stores it.
func TestREL_BadBinary(t *testing.T) {
	sg := sigfake.NewSigner()
	good := sg.Release("v0.8.1", relBins("v0.8.1"))
	const name = "relnet_v0.8.1_linux_amd64"
	for what, damage := range map[string]func(b []byte) []byte{
		"one byte":  func(b []byte) []byte { b = bytes.Clone(b); b[300_000] ^= 1; return b },
		"truncated": func(b []byte) []byte { return b[:len(b)-1] },
		"longer":    func(b []byte) []byte { return append(bytes.Clone(b), 'x') },
	} {
		t.Run(what, func(t *testing.T) {
			bad := sg.Release("v0.8.1", relBins("v0.8.1"))
			bad.Files[name] = damage(bad.Files[name])
			mi := newMirror(t, bad)
			s := relServer(t, fake.New(relEpoch), mi.config(sg.Verifier()))
			if err := readOnce(t, s); !errors.Is(err, releasesig.ErrFileMismatch) {
				t.Fatalf("error %v", err)
			}
			if r := relStatus(t, s); r.Cached || !r.Verified || r.Error == nil || !strings.Contains(*r.Error, "linux/amd64") {
				t.Fatalf("release %+v", r)
			}
			if n := countRows(t, s.db, `SELECT count(*) FROM release_files WHERE goos = 'linux' AND verified_at IS NOT NULL`); n != 0 {
				t.Fatal("verified")
			}
			mi.publish(good)
			if err := readOnce(t, s); err != nil {
				t.Fatal(err)
			}
			if r := relStatus(t, s); !r.Cached || r.Error != nil {
				t.Fatalf("release %+v", r)
			}
		})
	}
}

func TestREL_Redirects(t *testing.T) {
	var hits atomic.Int32
	evil := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer evil.Close()
	hs := httptest.NewTLSServer(http.RedirectHandler(evil.URL+"/manifest.json", http.StatusFound))
	defer hs.Close()
	src, err := parseUpdateSource(hs.URL+"/manifest.json", hs.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.open(context.Background(), "manifest.json", "x"); err == nil || !strings.Contains(err.Error(), "another host") || hits.Load() != 0 {
		t.Fatalf("%v, %d requests to the other host", err, hits.Load())
	}
	ok := func(from, to string) bool {
		a, _ := http.NewRequest("GET", from, nil)
		b, _ := http.NewRequest("GET", to, nil)
		return src.client.CheckRedirect(b, []*http.Request{a}) == nil
	}
	if !ok("https://github.com/o/r/x", "https://objects.githubusercontent.com/y") ||
		ok("https://github.com/o/r/x", "https://githubusercontent.com.evil.example/y") ||
		ok("https://mirror.example/x", "https://objects.githubusercontent.com/y") ||
		ok("https://mirror.example/x", "http://mirror.example/y") {
		t.Fatal("redirect policy")
	}
}

// Who holds the claim of a file decides who downloads it.
func TestREL_Claims(t *testing.T) {
	sg := sigfake.NewSigner()
	rel := sg.Release("v0.8.1", map[string][]byte{"linux/amd64": relBin("x")})
	mi := newMirror(t, rel)
	clk := fake.New(relEpoch)
	s := relServer(t, clk, mi.config(sg.Verifier()))
	m, _ := sg.Verifier().Verify(rel.Manifest, rel.Sig)
	f, ctx := m.Files[0], context.Background()
	claim := func(at time.Time) {
		if _, err := s.db.Exec(`INSERT INTO release_files (version, goos, goarch, size, sha256, claimed_by, claimed_at)
			VALUES ('v0.8.1', 'linux', 'amd64', ?, ?, 'dead', ?) ON CONFLICT (version, goos, goarch) DO UPDATE
			SET claimed_by = 'dead', claimed_at = excluded.claimed_at`, f.Size, f.SHA256, ms(at)); err != nil {
			t.Fatal(err)
		}
	}
	claim(clk.Now())
	// Half a file of the dead instance is there too.
	if _, err := s.db.Exec(`INSERT INTO release_blobs (version, goos, goarch, chunk, data) VALUES ('v0.8.1', 'linux', 'amd64', 0, ?)`,
		[]byte("junk")); err != nil {
		t.Fatal(err)
	}
	if s.dialect == dialectPostgres {
		if err := s.storeFile(ctx, m.Version, f); !errors.Is(err, errClaimed) || mi.binaries() != 0 {
			t.Fatalf("live claim: %v", err)
		}
		clk.Advance(claimTTL - time.Second)
		if err := s.storeFile(ctx, m.Version, f); !errors.Is(err, errClaimed) {
			t.Fatalf("claim of 9m59s: %v", err)
		}
		clk.Advance(time.Second)
	}
	if err := s.storeFile(ctx, m.Version, f); err != nil {
		t.Fatalf("abandoned claim: %v", err)
	}
	if !bytes.Equal(storedBytes(t, s, "v0.8.1", f), rel.Files[f.Name]) {
		t.Fatal("stored bytes differ")
	}
	// Stored: nobody downloads it again, whatever the claim says.
	if err := s.storeFile(ctx, m.Version, f); err != nil || mi.binaries() != 1 {
		t.Fatalf("%v, %d downloads", err, mi.binaries())
	}
	// Published again with other contents: the old one stops counting.
	rel2 := sg.Release("v0.8.1", map[string][]byte{"linux/amd64": relBin("y")})
	m2, _ := sg.Verifier().Verify(rel2.Manifest, rel2.Sig)
	mi.publish(rel2)
	if err := s.storeFile(ctx, m2.Version, m2.Files[0]); err != nil {
		t.Fatal(err)
	}
	if ok, _ := fileStored(ctx, s.db, "v0.8.1", f); ok {
		t.Fatal("the replaced file still counts as stored")
	}
}

// A download that lost its claim half way never becomes verified.
func TestREL_LostClaim(t *testing.T) {
	sg := sigfake.NewSigner()
	rel := sg.Release("v0.8.1", map[string][]byte{"linux/amd64": relBin("x")})
	m, _ := sg.Verifier().Verify(rel.Manifest, rel.Sig)
	var s *Server
	hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := rel.Files[m.Files[0].Name]
		_, _ = w.Write(b[:blobChunk+10])
		w.(http.Flusher).Flush()
		if _, err := s.db.Exec(`UPDATE release_files SET claimed_by = 'other'`); err != nil {
			t.Error(err)
		}
		_, _ = w.Write(b[blobChunk+10:])
	}))
	defer hs.Close()
	s = relServer(t, fake.New(relEpoch), func(c *Config) {
		c.UpdateSource, c.UpdateCheckClient, c.UpdateVerifier = hs.URL+"/manifest.json", hs.Client(), sg.Verifier()
	})
	if err := s.storeFile(context.Background(), m.Version, m.Files[0]); !errors.Is(err, errClaimed) {
		t.Fatalf("error %v", err)
	}
	if n := countRows(t, s.db, `SELECT count(*) FROM release_files WHERE verified_at IS NOT NULL OR claimed_by <> 'other'`); n != 0 {
		t.Fatal("verified, or took the other's claim away")
	}
}

// The two newest versions stay, and the one a node is moving to.
func TestREL_Prune(t *testing.T) {
	sg := sigfake.NewSigner()
	mi := newMirror(t, sg.Release("v0.8.1", relBins("v0.8.1")))
	s := relServer(t, fake.New(relEpoch), mi.config(sg.Verifier()))
	ctx := context.Background()
	if err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		if _, err := tx.Exec(`INSERT INTO networks (id, name, created_at) VALUES ('net_a', 'a', 1)`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO nodes (id, network_pk, name, ip, public_key, key_hash, ephemeral, created_at, last_seen_at, update_target, update_state)
			SELECT 'node_a', pk, 'a', '100.64.0.1', 'k', ?, 0, 1, 1, 'v0.8.1', 'pending' FROM networks`, []byte{1})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	versions := func() string {
		a, err := queryStrings(ctx, s.db, `SELECT DISTINCT version FROM release_files ORDER BY version`)
		if err != nil {
			t.Fatal(err)
		}
		b, err := queryStrings(ctx, s.db, `SELECT DISTINCT version FROM release_blobs ORDER BY version`)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(a, " ") != strings.Join(b, " ") {
			t.Fatalf("files %q, blobs %q", a, b)
		}
		return strings.Join(a, " ")
	}
	for _, v := range []string{"v0.8.1", "v0.8.2", "v0.8.9", "v0.8.10"} {
		mi.publish(sg.Release(v, relBins(v)))
		if err := readOnce(t, s); err != nil {
			t.Fatal(err)
		}
	}
	if got := versions(); got != "v0.8.1 v0.8.10 v0.8.9" {
		t.Fatalf("stored %s", got)
	}
	if _, err := s.db.Exec(`UPDATE nodes SET update_state = 'done'`); err != nil {
		t.Fatal(err)
	}
	if err := s.pruneReleases(ctx, "v0.8.10"); err != nil {
		t.Fatal(err)
	}
	if got := versions(); got != "v0.8.10 v0.8.9" {
		t.Fatalf("stored %s", got)
	}
	if _, m, err := s.storedManifest(ctx, s.db, "v0.8.1"); m != nil || err != nil {
		t.Fatalf("manifest of a dropped version: %+v %v", m, err)
	}
}

// Two instances on one database: each binary is downloaded once, also when
// both try at the same time, and the follower knows the release.
func TestREL_TwoInstances(t *testing.T) {
	dsn := haDSN(t)
	haClusterClock(t)
	sg := sigfake.NewSigner()
	mi := newMirror(t, sg.Release("v0.8.1", relBins("v0.8.1")))
	clk := fake.New(relEpoch)
	cfg := Config{Clock: clk, Version: "v0.8.0", UpdateCheck: true, SecretKey: make([]byte, 32)}
	mi.config(sg.Verifier())(&cfg)
	a, b := cfg, cfg
	a.InstanceID, b.InstanceID = "a", "b"
	na, nb := haStart(t, dsn, a, true), haStart(t, dsn, b, true)
	haWait(t, "one leader", 5*time.Second, func() bool { return len(haLeaders(na, nb)) == 1 })
	for _, n := range []*haNode{na, nb} {
		haWait(t, "stored", 10*time.Second, func() bool { return relStatus(t, n.s).Cached })
	}
	if n := mi.binaries(); n != 2 {
		t.Fatalf("%d binary downloads, want 2", n)
	}
	// Both at once, as around a change of leader.
	rel := sg.Release("v0.8.2", relBins("v0.8.2"))
	mi.publish(rel)
	m, _ := sg.Verifier().Verify(rel.Manifest, rel.Sig)
	var wg sync.WaitGroup
	for _, n := range []*haNode{na, nb} {
		wg.Go(func() { _ = n.s.storeRelease(context.Background(), m) })
	}
	wg.Wait()
	for _, f := range m.Files {
		if !bytes.Equal(storedBytes(t, nb.s, "v0.8.2", f), rel.Files[f.Name]) {
			t.Fatalf("%s: stored bytes differ", f.Name)
		}
	}
	if n := mi.binaries(); n != 4 {
		t.Fatalf("%d binary downloads, want 4", n)
	}
}

// Storing does not wait for Server.tx nor hold it: with a transaction open
// (PostgreSQL: the cluster's writers' lock taken) a file is stored.
func TestREL_StoreOutsideTx(t *testing.T) {
	sg := sigfake.NewSigner()
	rel := sg.Release("v0.8.1", map[string][]byte{"linux/amd64": relBin("x")})
	mi := newMirror(t, rel)
	s := relServer(t, fake.New(relEpoch), mi.config(sg.Verifier()))
	if s.dialect != dialectPostgres {
		t.Skip("SQLite has one connection: needs RELNET_TEST_PG")
	}
	m, _ := sg.Verifier().Verify(rel.Manifest, rel.Sig)
	err := s.tx(context.Background(), func(tx *sql.Tx, ch *txState) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.storeFile(ctx, m.Version, m.Files[0])
	})
	if err != nil {
		t.Fatal(err)
	}
}

// GET /v1/self/update/binary: only the version ordered, only verified, with
// Range, and at most maxDownloads at once.
func TestREL_ServeBinary(t *testing.T) {
	sg := sigfake.NewSigner()
	rel := sg.Release("v0.8.1", relBins("v0.8.1"))
	mi := newMirror(t, rel)
	s := relServer(t, fake.New(relEpoch), mi.config(sg.Verifier()))
	if err := readOnce(t, s); err != nil {
		t.Fatal(err)
	}
	want := rel.Files["relnet_v0.8.1_linux_amd64"]
	get := func(n *nodeRow, version, rng string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/v1/self/update/binary?version="+version, nil)
		if rng != "" {
			r.Header.Set("Range", rng)
		}
		w := httptest.NewRecorder()
		s.updateBinary(w, r, n)
		return w
	}
	node := func(target, state, os string) *nodeRow {
		n := &nodeRow{}
		n.Update.Target, n.Update.State, n.OS = &target, state, &os
		return n
	}
	n := node("v0.8.1", updateDownloading, "linux/amd64 · Debian 12")
	if w := get(n, "v0.8.1", ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatalf("whole: %d, %d bytes", w.Code, w.Body.Len())
	}
	if w := get(n, "v0.8.1", "bytes=262100-262200"); w.Code != 206 || !bytes.Equal(w.Body.Bytes(), want[262100:262201]) {
		t.Fatalf("across a chunk: %d, %d bytes", w.Code, w.Body.Len())
	}
	for what, w := range map[string]*httptest.ResponseRecorder{
		"another version":  get(n, "v0.8.2", ""),
		"nothing ordered":  get(node("v0.8.1", updateNone, "linux/amd64"), "v0.8.1", ""),
		"already done":     get(node("v0.8.1", updateDone, "linux/amd64"), "v0.8.1", ""),
		"another platform": get(node("v0.8.1", updatePending, "linux/arm64"), "v0.8.1", ""),
		"no platform":      get(node("v0.8.1", updatePending, ""), "v0.8.1", ""),
	} {
		if w.Code != 404 || !strings.Contains(w.Body.String(), "update_not_available") {
			t.Errorf("%s: %d %s", what, w.Code, w.Body)
		}
	}
	for range maxDownloads {
		s.updates.downloads <- struct{}{}
	}
	if w := get(n, "v0.8.1", ""); w.Code != 503 || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "rate_limited") {
		t.Errorf("over the limit: %d %v", w.Code, w.Header())
	}
	<-s.updates.downloads
	if w := get(n, "v0.8.1", ""); w.Code != 200 {
		t.Errorf("a place free again: %d", w.Code)
	}
	// Without verified_at, or with a manifest these keys do not accept, the
	// file does not exist.
	if _, err := s.db.Exec(`UPDATE release_files SET verified_at = NULL`); err != nil {
		t.Fatal(err)
	}
	if w := get(n, "v0.8.1", ""); w.Code != 404 {
		t.Errorf("not verified: %d", w.Code)
	}
	if _, err := s.db.Exec(`UPDATE release_files SET verified_at = 1`); err != nil {
		t.Fatal(err)
	}
	s.updateVerifier = sigfake.NewSigner().Verifier()
	if w := get(n, "v0.8.1", ""); w.Code != 404 {
		t.Errorf("a manifest of another key: %d", w.Code)
	}
}

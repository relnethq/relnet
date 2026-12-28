package control

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	sigfake "relnet/internal/releasesig/fake"
)

func TestParseSelfUpdate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		name, in, state, version, err string
		percent                       int
	}{
		{"nothing yet", "", "none", "", "", 0},
		{"downloading", "state downloading\nversion v1.2.3\npercent 36\nat 1799999990\nerror \n", "downloading", "v1.2.3", "", 36},
		{"done long ago", "state done\nversion v1.2.3\npercent 100\nat 1700000000\n", "done", "v1.2.3", "", 100},
		{"failed", "state failed\nversion v1.2.3\npercent 0\nat 1799999990\nerror did not answer\n", "failed", "v1.2.3", "did not answer", 0},
		{"interrupted", "state installing\nversion v1.2.3\npercent 100\nat 1799990000\n", "failed", "v1.2.3", "stopped halfway", 0},
		{"garbage", "state rm\nversion ../x\npercent 900\nat x\n", "none", "", "", 100},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := parseSelfUpdate(c.in, now)
			v, e := "", ""
			if u.Version != nil {
				v = *u.Version
			}
			if u.Error != nil {
				e = *u.Error
			}
			if u.State != c.state || v != c.version || u.Percent != c.percent || !strings.Contains(e, c.err) || (e == "") != (c.err == "") {
				t.Fatalf("got %s %q %d%% %q", u.State, v, u.Percent, e)
			}
		})
	}
}

func TestSelfUpdateRequest(t *testing.T) {
	dir := t.TempDir()
	request, status := filepath.Join(dir, "update.request"), filepath.Join(dir, "status")
	s := &Server{updateRequest: request, updateStatus: status, cluster: &clusterState{}}
	if u := s.selfUpdate(); u == nil || u.State != "none" {
		t.Fatalf("before any: %+v", u)
	}
	if err := writeRequest(request, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	if u := s.selfUpdate(); u.State != selfPending || *u.Version != "v1.2.3" {
		t.Fatalf("requested: %+v", u)
	}
	old := time.Now().Add(-2 * selfUpdateStart)
	if err := os.Chtimes(request, old, old); err != nil {
		t.Fatal(err)
	}
	if u := s.selfUpdate(); u.State != selfFailed || !strings.Contains(*u.Error, "did not start") {
		t.Fatalf("nobody took it: %+v", u)
	}
	s.cluster.pg = true
	if u := s.selfUpdate(); u != nil {
		t.Fatalf("several instances: %+v", u)
	}
}

func TestReleasePage(t *testing.T) {
	if got := releasePage("https://github.com/o/r/releases/latest/download/manifest.json", "v1.2.3"); got != "https://github.com/o/r/releases/tag/v1.2.3" {
		t.Error(got)
	}
	for _, src := range []string{"dir:/srv/releases/v1", "https://mirror.example.com/releases/manifest.json"} {
		if got := releasePage(src, "v1.2.3"); got != "" {
			t.Errorf("%s: %s", src, got)
		}
	}
}

// POST /v1/server/update leaves the latest verified version for the updater,
// once, and only with an updater and a newer release; never on PostgreSQL.
func TestUpdateServer(t *testing.T) {
	sg := sigfake.NewSigner()
	mi := newMirror(t, sg.Release("v0.9.0", relBins("v0.9.0")))
	dir := t.TempDir()
	request := filepath.Join(dir, "update.request")
	server := func(version string, updater bool) *Server {
		s := relServer(t, fake.New(relEpoch), func(c *Config) {
			mi.config(sg.Verifier())(c)
			c.Version = version
			if updater {
				c.UpdateRequest, c.UpdateStatus = request, filepath.Join(dir, "status")
			}
		})
		if err := readOnce(t, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	post := func(s *Server) (int, string) {
		code, body, err := s.updateServer(httptest.NewRequest("POST", "/v1/server/update", nil), &caller{scope: "tok_1"})
		var ae *apiError
		if errors.As(err, &ae) {
			return ae.Status, ae.Code
		} else if err != nil {
			t.Fatal(err)
		}
		return code, body.(releaseJSON).SelfUpdate.State
	}
	for name, s := range map[string]*Server{"no updater": server("v0.8.0", false), "up to date": server("v0.9.0", true)} {
		if code, what := post(s); code != http.StatusConflict || what != "update_not_available" {
			t.Errorf("%s: %d %s", name, code, what)
		}
	}
	if _, err := os.Stat(request); err == nil {
		t.Fatal("a refused update left a request")
	}
	s := server("v0.8.0", true)
	if s.cluster.pg { // perhaps several instances: they are updated by hand
		if code, what := post(s); code != http.StatusConflict || what != "update_not_available" {
			t.Fatalf("on PostgreSQL: %d %s", code, what)
		}
		if _, err := os.Stat(request); err == nil {
			t.Fatal("left a request on PostgreSQL")
		}
		return
	}
	if code, state := post(s); code != http.StatusAccepted || state != selfPending {
		t.Fatalf("%d %s", code, state)
	}
	if b, _ := os.ReadFile(request); string(b) != "v0.9.0\n" {
		t.Fatalf("request: %q", b)
	}
	if code, what := post(s); code != http.StatusConflict || what != "conflict" {
		t.Fatalf("again: %d %s", code, what)
	}
	if n := countRows(t, s.db, `SELECT count(*) FROM events WHERE type = ?`, EventServerUpdateRequested); n != 1 {
		t.Fatalf("%d events", n)
	}
}

// PATCH /v1/server/release: off, nothing is asked nor announced, also after a
// restart; on again, the source is read at once.
func TestSetUpdateCheck(t *testing.T) {
	sg := sigfake.NewSigner()
	mi := newMirror(t, sg.Release("v0.9.0", relBins("v0.9.0")))
	clk := fake.New(relEpoch)
	s := relServer(t, clk, mi.config(sg.Verifier()))
	patch := func(s *Server, body string) (releaseJSON, error) {
		_, out, err := s.setUpdateCheck(httptest.NewRequest("PATCH", "/v1/server/release", strings.NewReader(body)), &caller{scope: "tok_1"})
		if err != nil {
			return releaseJSON{}, err
		}
		return out.(releaseJSON), nil
	}
	run := func(s *Server) (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); s.runUpdates(ctx) }()
		return func() { cancel(); <-done }
	}
	old := "v0.7.0"

	if r, err := patch(s, `{"enabled":false}`); err != nil || r.Enabled || !r.Switchable || r.UpdateAvailable {
		t.Fatalf("off: %+v, %v", r, err)
	}
	stop := run(s)
	time.Sleep(100 * time.Millisecond)
	stop()
	again := relServerOn(s.db, clk, mi.config(sg.Verifier())) // a restart
	stop = run(again)
	defer func() { stop() }()
	time.Sleep(100 * time.Millisecond)
	if n := mi.total.Load(); n != 0 {
		t.Fatalf("%d requests with the check off", n)
	}
	if again.updateAvailable(&old) {
		t.Fatal("announced with the check off")
	}

	if r, err := patch(again, `{"enabled":true}`); err != nil || !r.Enabled {
		t.Fatalf("on: %+v, %v", r, err)
	}
	for end := time.Now().Add(10 * time.Second); !again.updateAvailable(&old); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not read after turning it on")
		}
	}
	if _, err := patch(again, `{"enabled":false}`); err != nil {
		t.Fatal(err)
	}
	if again.updateAvailable(&old) {
		t.Fatal("still announced after turning it off")
	}
	if n := countRows(t, s.db, `SELECT count(*) FROM events WHERE type = ?`, EventServerUpdateCheckChanged); n != 3 {
		t.Fatalf("%d events", n)
	}

	if _, err := patch(s, `{}`); err == nil {
		t.Fatal("accepted without enabled")
	}
	locked := relServerOn(s.db, clk, func(c *Config) { mi.config(sg.Verifier())(c); c.UpdateCheck = false })
	var ae *apiError
	if _, err := patch(locked, `{"enabled":true}`); !errors.As(err, &ae) || ae.Code != "update_check_locked" {
		t.Fatalf("-update-check=false: %v", err)
	}
}

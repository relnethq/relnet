package control_test

// M7 SP5: the "update available" check against a
// GitHub-style "latest release" endpoint, on httptest only. The checker and
// the semver comparison here are the spike's prototypes; stream I
// implements them in internal/control/release_glue.go and
// internal/buildinfo (I2).
//
// -update-check-url has no default. No URL =
// the check is off and makes no request ("not configured").
//
// Findings against api.github.com:
//   - unauthenticated: 60 requests/h per IP; a 304 to If-None-Match DOES
//     use quota without a token (x-ratelimit-remaining drops), so ETag only
//     saves bandwidth; 1 request/h per cluster is what keeps us far below.
//   - the ETag is weak (W/"…") and must be sent back verbatim.
//   - a repo without releases answers 404 {"message":"Not Found"}: an
//     error ("no release"), nothing is marked.
//   - no User-Agent → 403.
//   - /releases/latest never returns drafts or prereleases; a fake or
//     another server may, so prereleases and non-vX.Y.Z tags are ignored.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
)

// sp5Semver parses "vX.Y.Z" (no prerelease, no build metadata).
func sp5Semver(s string) ([3]int, bool) {
	var v [3]int
	rest, ok := strings.CutPrefix(s, "v")
	if !ok {
		return v, false
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return v, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || strings.ContainsAny(p, "+-") {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// sp5Compare is buildinfo.Compare's prototype: ok only if both are vX.Y.Z.
func sp5Compare(a, b string) (int, bool) {
	va, oka := sp5Semver(a)
	vb, okb := sp5Semver(b)
	if !oka || !okb {
		return 0, false
	}
	for i := range 3 {
		if va[i] != vb[i] {
			if va[i] < vb[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func sp5UpdateAvailable(agent, latest string) bool {
	c, ok := sp5Compare(agent, latest)
	return ok && c < 0
}

func TestSpikeSP5SemverTable(t *testing.T) {
	for _, c := range []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"v0.7.0", "v0.6.10", 1, true},
		{"v0.6.10", "v0.6.9", 1, true},
		{"v0.6.9", "v0.7.0", -1, true},
		{"v0.7.0", "v0.7.0", 0, true},
		{"v1.0.0", "v0.99.99", 1, true},
		{"v0.7.0-rc1", "v0.7.0", 0, false},
		{"m6", "v0.7.0", 0, false},
		{"dev", "v0.7.0", 0, false},
		{"dev+abc1234", "v0.7.0", 0, false},
		{"v0.7.0+abc", "v0.7.0", 0, false},
		{"0.7.0", "v0.7.0", 0, false},
		{"v0.7", "v0.7.0", 0, false},
		{"v0.07.0", "v0.7.0", 0, false},
		{"v0.7.0", "", 0, false},
	} {
		cmp, ok := sp5Compare(c.a, c.b)
		if cmp != c.cmp || ok != c.ok {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d, %v", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
	}
	for _, c := range []struct {
		agent, latest string
		want          bool
	}{
		{"v0.6.0", "v0.7.0", true},
		{"v0.7.0", "v0.7.0", false},
		{"v0.8.0", "v0.7.0", false}, // current > latest never marks
		{"dev", "v0.7.0", false},
		{"dev+abc", "v0.7.0", false},
		{"v0.6.0", "v0.7.0-rc1", false}, // a prerelease never counts as latest
		{"v0.6.0", "", false},           // unknown latest
	} {
		if got := sp5UpdateAvailable(c.agent, c.latest); got != c.want {
			t.Errorf("updateAvailable(%q, %q) = %v", c.agent, c.latest, got)
		}
	}
}

// sp5Latest is meta.latest_release.
type sp5Latest struct {
	Tag, URL, ETag string
	CheckedAt      time.Time
	Err            string
}

type sp5Checker struct {
	url     string // "" = not configured: no request ever
	client  *http.Client
	version string
	now     func() time.Time
	every   time.Duration
	last    sp5Latest
}

var errSP5NotConfigured = errors.New("update check not configured (no -update-check-url)")

// check is runReleaseCheck's prototype: at most one request per period;
// If-None-Match with the stored ETag; 304 keeps the stored release.
func (c *sp5Checker) check(ctx context.Context) (sp5Latest, error) {
	if c.url == "" {
		return sp5Latest{}, errSP5NotConfigured
	}
	now := c.now()
	if !c.last.CheckedAt.IsZero() && now.Sub(c.last.CheckedAt) < c.every {
		return c.last, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return c.last, err
	}
	req.Header.Set("User-Agent", "relnet/"+c.version)
	req.Header.Set("Accept", "application/vnd.github+json")
	if c.last.ETag != "" {
		req.Header.Set("If-None-Match", c.last.ETag)
	}
	next := c.last
	next.CheckedAt = now
	resp, err := c.client.Do(req)
	if err != nil {
		next.Err = err.Error() // keep the last known tag; nothing new is marked
		c.last = next
		return next, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		next.Err = ""
	case http.StatusOK:
		var body struct {
			TagName    string `json:"tag_name"`
			HTMLURL    string `json:"html_url"`
			Prerelease bool   `json:"prerelease"`
			Draft      bool   `json:"draft"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&body); err != nil {
			next.Err = "decode: " + err.Error()
			break
		}
		if _, ok := sp5Semver(body.TagName); !ok || body.Prerelease || body.Draft {
			next.Err = fmt.Sprintf("latest release %q is not vX.Y.Z: ignored", body.TagName)
			next.Tag, next.URL, next.ETag = "", "", ""
			break
		}
		next = sp5Latest{Tag: body.TagName, URL: body.HTMLURL, ETag: resp.Header.Get("ETag"), CheckedAt: now}
	case http.StatusNotFound:
		next = sp5Latest{CheckedAt: now, Err: "no release published"}
	default:
		next.Err = "HTTP " + resp.Status
	}
	c.last = next
	if next.Err != "" {
		return next, errors.New(next.Err)
	}
	return next, nil
}

type sp5GitHub struct {
	tag        string
	prerelease bool
	status     int // 0 = 200/304
	requests   atomic.Int32
	notMod     atomic.Int32
	lastUA     atomic.Value
}

func (g *sp5GitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.requests.Add(1)
	g.lastUA.Store(r.Header.Get("User-Agent"))
	if r.URL.Path != "/repos/x/relnet/releases/latest" {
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
	etag := `W/"` + g.tag + `"`
	if r.Header.Get("If-None-Match") == etag {
		g.notMod.Add(1)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"tag_name": g.tag, "html_url": "https://example.invalid/x/relnet/releases/tag/" + g.tag,
		"prerelease": g.prerelease, "draft": false,
	})
}

func sp5New(t *testing.T, gh *sp5GitHub) (*sp5Checker, *fake.Clock) {
	t.Helper()
	srv := httptest.NewServer(gh)
	t.Cleanup(srv.Close)
	clk := fake.New(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	return &sp5Checker{url: srv.URL + "/repos/x/relnet/releases/latest", client: srv.Client(),
		version: "v0.7.0", now: clk.Now, every: time.Hour}, clk
}

func TestSpikeSP5ReleaseCheck(t *testing.T) {
	ctx := context.Background()

	t.Run("not configured: no request", func(t *testing.T) {
		var calls atomic.Int32
		c := &sp5Checker{client: &http.Client{Transport: sp5RoundTrip(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, errors.New("must not be called")
		})}, now: time.Now, every: time.Hour}
		if _, err := c.check(ctx); !errors.Is(err, errSP5NotConfigured) {
			t.Fatalf("err = %v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("%d requests with no URL", calls.Load())
		}
	})

	t.Run("one request per hour, ETag, 304", func(t *testing.T) {
		gh := &sp5GitHub{tag: "v0.7.0"}
		c, clk := sp5New(t, gh)
		l, err := c.check(ctx)
		if err != nil || l.Tag != "v0.7.0" || l.ETag == "" {
			t.Fatalf("first check: %+v, %v", l, err)
		}
		if ua, _ := gh.lastUA.Load().(string); ua != "relnet/v0.7.0" {
			t.Fatalf("User-Agent %q", ua)
		}
		for range 10 { // instances reading within the hour: cached
			clk.Advance(5 * time.Minute)
			_, _ = c.check(ctx)
		}
		if n := gh.requests.Load(); n != 1 {
			t.Fatalf("%d requests in the first hour, want 1", n)
		}
		clk.Advance(time.Hour)
		l, err = c.check(ctx)
		if err != nil || l.Tag != "v0.7.0" || gh.notMod.Load() != 1 || gh.requests.Load() != 2 {
			t.Fatalf("revalidation: %+v, %v, 304s %d, requests %d", l, err, gh.notMod.Load(), gh.requests.Load())
		}
		gh.tag = "v0.7.1"
		clk.Advance(time.Hour)
		if l, _ = c.check(ctx); l.Tag != "v0.7.1" || !sp5UpdateAvailable("v0.7.0", l.Tag) {
			t.Fatalf("new release not seen: %+v", l)
		}
	})

	t.Run("prerelease ignored", func(t *testing.T) {
		c, _ := sp5New(t, &sp5GitHub{tag: "v0.8.0-rc1", prerelease: true})
		l, err := c.check(ctx)
		if err == nil || l.Tag != "" || sp5UpdateAvailable("v0.6.0", l.Tag) {
			t.Fatalf("prerelease: %+v, %v", l, err)
		}
	})

	t.Run("non-semver tag ignored", func(t *testing.T) {
		c, _ := sp5New(t, &sp5GitHub{tag: "m7"})
		if l, err := c.check(ctx); err == nil || l.Tag != "" {
			t.Fatalf("m7: %+v, %v", l, err)
		}
	})

	t.Run("no release (404)", func(t *testing.T) {
		c, _ := sp5New(t, &sp5GitHub{status: http.StatusNotFound})
		if l, err := c.check(ctx); err == nil || l.Tag != "" || l.Err != "no release published" {
			t.Fatalf("404: %+v, %v", l, err)
		}
	})

	t.Run("rate limited keeps last tag", func(t *testing.T) {
		gh := &sp5GitHub{tag: "v0.7.0"}
		c, clk := sp5New(t, gh)
		_, _ = c.check(ctx)
		gh.status = http.StatusForbidden
		clk.Advance(time.Hour)
		l, err := c.check(ctx)
		if err == nil || l.Tag != "v0.7.0" || !strings.Contains(l.Err, "403") {
			t.Fatalf("403: %+v, %v", l, err)
		}
	})

	t.Run("no network: error, nothing marked", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		url := "http://" + ln.Addr().String() + "/repos/x/relnet/releases/latest"
		ln.Close() // connection refused
		c := &sp5Checker{url: url, client: &http.Client{}, version: "v0.7.0", now: time.Now, every: time.Hour}
		l, err := c.check(ctx)
		if err == nil || l.Err == "" || l.Tag != "" || sp5UpdateAvailable("v0.6.0", l.Tag) {
			t.Fatalf("offline: %+v, %v", l, err)
		}
	})
}

type sp5RoundTrip func(*http.Request) (*http.Response, error)

func (f sp5RoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

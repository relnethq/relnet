package e2e

// M7a scenarios (§0 goals 1 and 2): the
// version and OS every agent reports, "update available" against a fake
// GitHub, the update check that makes no request at all when it is off,
// and "managed by" (stream I). Gated on I1-I3 while I is apart.

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// TestM7aInventory (§0.1): db1 says it runs v0.6.0 and is marked "update
// available" once the control saw v0.7.0 in the fake GitHub; r1 runs this
// dev build and is never marked; both show the OS they reported. The
// control asked GitHub with its User-Agent, and GET /v1/server/release
// tells the latest release.
func TestM7aInventory(t *testing.T) {
	t.Parallel()
	gh := newFakeGitHub(t, "v0.7.0")
	m := newM7(t, m7Config{gh: gh, version: "v0.7.0"})
	m.network("lab", "open")
	db1 := m.up7("db1", m.authKey("lab"), m7Opts{version: "v0.6.0", sysInfo: "linux/arm64 · Debian GNU/Linux 12 (bookworm) · 6.1.0-28-arm64"})
	dev := m.up7("dev1", m.authKey("lab"), m7Opts{})
	db1.waitRunning()
	dev.waitRunning()

	n := m.waitNode("lab", "db1", "I1", "agent_version v0.6.0", func(n cc.Node) bool {
		return n.AgentVersion != nil && *n.AgentVersion == "v0.6.0"
	})
	if n.OS == nil || *n.OS != "linux/arm64 · Debian GNU/Linux 12 (bookworm) · 6.1.0-28-arm64" {
		t.Fatalf("db1 os %v, want what Deps.SysInfo said", n.OS)
	}
	d := m.waitNode("lab", "dev1", "I1", "an agent_version", func(n cc.Node) bool { return n.AgentVersion != nil })
	if !strings.HasPrefix(*d.AgentVersion, "dev") || d.OS == nil || *d.OS != e2eSysInfo {
		t.Fatalf("dev1 reports %v / %v, want dev… / %q", *d.AgentVersion, d.OS, e2eSysInfo)
	}

	m.requireM7(m7aRelease...)
	r := m.waitRelease("latest v0.7.0", func(r *cc.Release) bool { return r.Latest != nil && *r.Latest == "v0.7.0" })
	if !r.Enabled || r.Current != "v0.7.0" || r.UpdateAvailable || r.CheckedAt == nil {
		t.Fatalf("release %+v: want enabled, current v0.7.0, no update for the control", r)
	}
	m.waitNode("lab", "db1", "I2", "update_available", func(n cc.Node) bool { return n.UpdateAvailable })
	if m.apiNode("lab", "dev1").UpdateAvailable {
		t.Fatal("a dev agent is marked update available")
	}
	if gh.requests() == 0 {
		t.Fatal("the release is known without asking the fake GitHub")
	}
	agents, _ := gh.seen()
	if !slices.ContainsFunc(agents, func(ua string) bool { return strings.HasPrefix(ua, "relnet/") }) {
		t.Fatalf("User-Agents %q, want relnet/<version>", agents)
	}
	// The panel's view: the same fields in the raw JSON.
	raw := m.nodeJSON("lab", "db1")
	for _, k := range []string{"agent_version", "os", "update_available", "managed_by"} {
		if _, ok := raw[k]; !ok && k != "managed_by" {
			t.Errorf("GET node has no %q: %v", k, raw)
		}
	}
}

// TestM7aUpdateCheckOff (off by default): with -update-check=false
// (URL set) and without a URL, the control makes no request at all, says
// why in GET /v1/server/release and marks no node.
func TestM7aUpdateCheckOff(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, want string
		off        bool
	}{
		{"disabled", "disabled", true},
		{"no url", "not configured", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var gh *fakeGitHub
			if c.off {
				gh = newFakeGitHub(t, "v0.7.0")
			}
			m := newM7(t, m7Config{gh: gh, checkOff: c.off})
			m.requireM7(m7aRelease...)
			m.network("lab", "open")
			db1 := m.up7("db1", m.authKey("lab"), m7Opts{version: "v0.6.0"})
			db1.waitRunning()
			// What would be the leader's first check and a couple of hourly
			// ones on the scenario's clock.
			for range 3 {
				m.clk.Advance(65 * time.Minute)
				m.sweep()
				time.Sleep(100 * time.Millisecond)
			}
			r := m.release()
			if r.Enabled || r.Error == nil || !strings.Contains(*r.Error, c.want) || r.Latest != nil {
				t.Fatalf("release %+v, want disabled with an error saying %q", r, c.want)
			}
			if m.apiNode("lab", "db1").UpdateAvailable {
				t.Fatal("a node is marked update available with the check off")
			}
			if n := m.netCalls.Load(); n != 0 {
				t.Fatalf("%d requests through the control's update-check client, want 0", n)
			}
			if gh != nil && gh.requests() != 0 {
				t.Fatalf("the fake GitHub got %d requests with -update-check=false", gh.requests())
			}
		})
	}
}

// TestM7aReleaseFailures (§0.1, PROTOCOL-M7 §2.3): GitHub down keeps the
// last tag and shows the error; a prerelease or a repository without
// releases marks nothing.
func TestM7aReleaseFailures(t *testing.T) {
	t.Parallel()
	gh := newFakeGitHub(t, "")
	m := newM7(t, m7Config{gh: gh})
	m.requireM7(m7aRelease...)
	m.network("lab", "open")
	db1 := m.up7("db1", m.authKey("lab"), m7Opts{version: "v0.6.0"})
	db1.waitRunning()
	m.waitNode("lab", "db1", "I1", "agent_version", func(n cc.Node) bool { return n.AgentVersion != nil })

	r := m.waitRelease("an error (no release published)", func(r *cc.Release) bool { return r.Error != nil })
	if r.Latest != nil || m.apiNode("lab", "db1").UpdateAvailable {
		t.Fatalf("with no release: %+v, db1 marked %v", r, m.apiNode("lab", "db1").UpdateAvailable)
	}
	gh.setTag("v0.8.0-rc1", true)
	m.nextReleaseCheck()
	time.Sleep(200 * time.Millisecond)
	if m.apiNode("lab", "db1").UpdateAvailable {
		t.Fatal("a prerelease marks db1")
	}
	gh.setTag("v0.7.0", false)
	m.nextReleaseCheck()
	m.waitRelease("latest v0.7.0", func(r *cc.Release) bool { return r.Latest != nil && *r.Latest == "v0.7.0" })
	m.waitNode("lab", "db1", "I2", "update_available", func(n cc.Node) bool { return n.UpdateAvailable })
	gh.fail(http.StatusBadGateway)
	m.nextReleaseCheck()
	r = m.waitRelease("an error (502) keeping v0.7.0", func(r *cc.Release) bool {
		return r.Error != nil && r.Latest != nil && *r.Latest == "v0.7.0"
	})
	if !m.apiNode("lab", "db1").UpdateAvailable {
		t.Fatalf("a failed check forgot the last release: %+v", r)
	}
}

// TestM7aManagedBy (§0.2, Q5): a machine that entered with an auth key a
// person created from their login is managed by user:<email>; one whose
// key an API token created, by token:<id>; one enrolled by SSO, by its
// owner. AuthKey.created_by says the same.
func TestM7aManagedBy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM7(t, m7Config{sso: true})
	m.network("lab", "grants")
	m.putACL("lab", m5ACL{
		TagOwners: m7Tags(),
		Members:   []string{"user:alice@example.com"},
		Rules:     []aclRule{{ID: "none", Src: []string{"tag:ci"}, Dst: []string{"tag:nothing"}, Ports: []int{1}}},
	})
	adminTok := m.adminLogin("admin@example.com")
	personal := m.authKeyAs(adminTok, "lab", "ci")
	if personal.CreatedBy == nil || *personal.CreatedBy != "user:admin@example.com" {
		m.need7("I3", false, "auth key created by admin@example.com's login: created_by %v", personal.CreatedBy)
	}
	tok, err := m.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Description: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	byToken := m.authKeyAs(tok.Token, "lab", "ci")
	if byToken.CreatedBy == nil || *byToken.CreatedBy != "token:"+tok.ID {
		t.Fatalf("auth key created by API token %s: created_by %v", tok.ID, byToken.CreatedBy)
	}

	runner := m.up7("ci-runner", personal.Key, m7Opts{})
	bot := m.up7("bot", byToken.Key, m7Opts{})
	runner.waitRunning()
	bot.waitRunning()
	m.idp.SetUser("alice@example.com", "alice", true, "dba-team")
	lap := m.enroll5("laptop", newBrowser(t), m5Opts{})
	_ = lap

	for _, c := range []struct{ node, want string }{
		{"ci-runner", "user:admin@example.com"},
		{"bot", "token:" + tok.ID},
		{"laptop", "user:alice@example.com"},
	} {
		n := m.apiNode("lab", c.node)
		if n.ManagedBy == nil || *n.ManagedBy != c.want {
			m.need7("I3", false, "%s managed_by %v, want %s", c.node, n.ManagedBy, c.want)
		}
	}
}

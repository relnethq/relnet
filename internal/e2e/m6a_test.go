package e2e

// M6a scenarios (§0 goals 5 and 7): the
// management CLI (stream K: auth key rotation, API tokens, removing nodes
// and networks) and the refresh of the IdP's groups (stream G).

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// relnetBin is the relnet binary of the CLI checks (RELNET_BIN; CI and
// the demo build it). "" = skip them: the API checks run anyway.
func relnetBin(t *testing.T) string {
	t.Helper()
	b := os.Getenv("RELNET_BIN")
	if b == "" {
		t.Log("RELNET_BIN not set: the CLI part is skipped (the API part runs)")
		return ""
	}
	if _, err := os.Stat(b); err != nil {
		t.Fatalf("RELNET_BIN=%s: %v", b, err)
	}
	return b
}

// cli runs `relnet args...` against the scenario's control with the admin
// token, stdin not a terminal; it returns the combined output and exit code.
func (m *m6env) cli(bin string, args ...string) (string, int) {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "RELNET_API="+m.hs.URL, "RELNET_API_TOKEN="+m.admin.Token)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		m.t.Fatalf("relnet %v: %v", args, err)
	}
	if strings.Contains(string(out), "not implemented yet (M6)") {
		m.need6("K", false, "relnet %s: %s", strings.Join(args, " "), out)
	}
	return string(out), code
}

func apiStatus(err error) int {
	var ce *cc.Error
	if errors.As(err, &ce) {
		return ce.Status
	}
	return 0
}

// TestM6aManagement (§0.7): rotating an auth key with grace 0 retires the
// old one at once (401 on register), with the same configuration; API
// tokens are listed without secrets and a network token does not see
// another network's (404); removing a primary router hands its prefix
// over at once; removing a network takes everything. With RELNET_BIN the
// same through the CLI, with its confirmation (no TTY and no -yes: an
// error that shows what would go).
func TestM6aManagement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM6(t)
	m.requireM6(m6aCLI...)
	m.network("lab", "grants")
	m.network("other", "grants")
	m.putACL("lab", officeACL())

	// auth key rotate -grace 0
	old, err := m.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, Tags: []string{"ci"}, Description: "ci runners"})
	if err != nil {
		t.Fatal(err)
	}
	nw, err := m.admin.RotateAuthKey(ctx, "lab", old.ID, cc.AuthKeyRotate{})
	if err != nil {
		m.need6("K1", false, "authkey rotate: %v", err)
	}
	if nw.Key == "" || nw.ID == old.ID || !nw.Reusable || !slices.Equal(nw.Tags, old.Tags) || nw.Description != old.Description {
		t.Fatalf("rotated %+v from %+v", nw, old)
	}
	if _, err := m.client(old.Key).Register(ctx, cc.RegisterRequest{PublicKey: randomKey(), Name: "late"}); apiStatus(err) != http.StatusUnauthorized {
		t.Fatalf("old key after rotate -grace 0: %v, want 401", err)
	}
	if _, err := m.client(nw.Key).Register(ctx, cc.RegisterRequest{PublicKey: randomKey(), Name: "fresh"}); err != nil {
		t.Fatalf("new key: %v", err)
	}

	// API tokens: list without secrets, scoped to their network.
	labTok, err := m.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Description: "relnet-demo"})
	if err != nil || labTok.Token == "" {
		t.Fatalf("token create: %+v %v", labTok, err)
	}
	otherTok, err := m.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "other", Description: "other"})
	if err != nil {
		t.Fatal(err)
	}
	all, err := m.admin.ListAPITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range all {
		if tk.Token != "" {
			t.Fatalf("token list shows a secret: %+v", tk)
		}
	}
	if !slices.ContainsFunc(all, func(tk cc.APIToken) bool { return tk.ID == labTok.ID && tk.Description == "relnet-demo" }) {
		t.Fatalf("token list %+v lacks relnet-demo", all)
	}
	labc := m.client(labTok.Token)
	if mine, err := labc.ListAPITokens(ctx); err == nil &&
		slices.ContainsFunc(mine, func(tk cc.APIToken) bool { return tk.ID == otherTok.ID }) {
		t.Fatalf("a lab token lists other's tokens: %+v", mine)
	}
	if err := labc.RevokeAPIToken(ctx, otherTok.ID); apiStatus(err) != http.StatusNotFound {
		t.Fatalf("lab token revoking other's token: %v, want 404", err)
	}
	if err := m.admin.RevokeAPIToken(ctx, otherTok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.client(otherTok.Token).ListNodes(ctx, "other"); apiStatus(err) != http.StatusUnauthorized {
		t.Fatalf("revoked token: %v, want 401", err)
	}

	// nodes rm of a primary router: the standby takes over at once.
	m.upRouter6("router1", false, m6Opts{})
	m.waitPrimary("lab", "router1", officePrefix, convergeTimeout)
	m.upRouter6("router2", false, m6Opts{})
	if err := m.admin.DeleteNode(ctx, "lab", m.nodeID("lab", "router1")); err != nil {
		t.Fatalf("nodes rm router1: %v", err)
	}
	m.waitPrimary("lab", "router2", officePrefix, 2*time.Second)

	// The CLI, when there is a binary.
	if bin := relnetBin(t); bin != "" {
		out, code := m.cli(bin, "token", "list", "-json")
		if code != 0 || strings.Contains(out, labTok.Token) {
			t.Fatalf("relnet token list -json (%d): %s", code, out)
		}
		if out, code = m.cli(bin, "authkey", "list", "-network", "lab"); code != 0 || !strings.Contains(out, nw.ID) {
			t.Fatalf("relnet authkey list (%d): %s", code, out)
		}
		if out, code = m.cli(bin, "network", "rm", "other"); code == 0 || !strings.Contains(out, "other") {
			t.Fatalf("relnet network rm without a TTY nor -yes must fail showing what goes (%d): %s", code, out)
		}
		if out, code = m.cli(bin, "network", "rm", "other", "-yes"); code != 0 {
			t.Fatalf("relnet network rm -yes (%d): %s", code, out)
		}
	} else if err := m.admin.DeleteNetwork(ctx, "other"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.admin.GetNetwork(ctx, "other"); apiStatus(err) != http.StatusNotFound {
		t.Fatalf("network other after rm: %v, want 404", err)
	}
}

// ---- groups refresh ----

// refreshACL: group:dbas = idp:dba-team are the network's members and
// reach tag:db:5432.
func refreshACL() m6ACL {
	return m6ACL{
		TagOwners: labTags(),
		Groups:    map[string][]string{"group:dbas": {"idp:dba-team"}},
		Members:   []string{"group:dbas"},
		Rules:     []aclRule{{ID: "dbas", Src: []string{"group:dbas"}, Dst: []string{"tag:db"}, Ports: []int{5432}}},
	}
}

// enroll6 is enroll5 for an M6 agent (relnet up -login -network lab).
func (m *m6env) enroll6(name string, b *browser, o m6Opts) *m6node {
	m.t.Helper()
	o.login, o.network = true, "lab"
	lap := m.up6(name, "", o)
	pr := lap.waitPrompt()
	pr.url = m.abs(pr.url)
	b.approve(pr)
	lap.waitRunning()
	return lap
}

// refreshLab: alice (dba-team) enrolled "laptop", which reaches db:5432.
func refreshLab(t *testing.T) (*m6env, *m6node, *m6node) {
	m := newM6(t, m6SSO)
	m.requireM6(m6aRefresh...)
	m.network("lab", "grants")
	m.putACL("lab", refreshACL())
	db := m.up6("db", m.authKey("lab", "db"), m6Opts{})
	db.listen(5432)
	lap := m.enroll6("laptop", newBrowser(t), m6Opts{})
	lap.connect(db.node, 5432)
	u := m.user("alice@example.com")
	m.need6("G2", u.Refresh != nil && u.Refresh.Enabled, "alice after login: refresh %+v (no refresh token stored)", u.Refresh)
	return m, lap, db
}

// TestM6aGroupsRefresh (§0.5): alice leaves dba-team at the IdP without
// doing anything; `relnet users refresh alice` sees it: groups [] from a
// refresh, she loses access to db and, no longer a member, her laptop is
// disabled with idp_group_removed (M5.1).
func TestM6aGroupsRefresh(t *testing.T) {
	t.Parallel()
	m, lap, db := refreshLab(t)
	m.idp.SetGroups()
	u := m.refresh("alice@example.com")
	if len(u.Groups) != 0 || u.GroupsSource != "refresh" {
		t.Fatalf("alice after refresh: groups %v source %q", u.Groups, u.GroupsSource)
	}
	lap.eventuallyUnreachableNode(db.node, 5432, refreshWithin)
	m.waitDisabled("lab", "laptop", "idp_group_removed", refreshWithin)
}

// TestM6aGroupsRefreshSweep (§0.5, "sin que ella haga nada"): the same
// without the command: the leader's sweep refreshes her within the hour
// (-oidc-groups-refresh 1h, ±10 % jitter) on the fake clock.
func TestM6aGroupsRefreshSweep(t *testing.T) {
	t.Parallel()
	m, lap, db := refreshLab(t)
	m.idp.SetGroups()
	before := m.idp.RefreshRequests()
	deadline := time.Now().Add(convergeTimeout * 2)
	for m.idp.RefreshRequests() == before {
		if time.Now().After(deadline) {
			m.need6("G2", false, "no refresh at the IdP after 70 min of fake time (sweepGroups)")
		}
		m.clk.Advance(time.Minute)
		time.Sleep(20 * time.Millisecond)
	}
	lap.eventuallyUnreachableNode(db.node, 5432, refreshWithin)
	m.waitDisabled("lab", "laptop", "idp_group_removed", refreshWithin)
}

// TestM6aIdPUserInactive (§0.5, Q10): alice disabled at the IdP: the
// refresh gets invalid_grant, her laptop is disabled with
// idp_user_inactive (by idp) and she loses access.
func TestM6aIdPUserInactive(t *testing.T) {
	t.Parallel()
	m, lap, db := refreshLab(t)
	m.idp.DisableUser("alice")
	m.refresh("alice@example.com")
	m.waitDisabled("lab", "laptop", "idp_user_inactive", refreshWithin)
	if d := m.apiNode("lab", "laptop").Disabled; d == nil || d.By != "idp" {
		t.Fatalf("laptop disabled %+v, want by idp", d)
	}
	lap.eventuallyUnreachableNode(db.node, 5432, refreshWithin)
}

// TestM6aRefreshTransient (Q23): the IdP answering 503 changes nothing:
// alice keeps her groups and her access.
func TestM6aRefreshTransient(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, lap, db := refreshLab(t)
	m.idp.SetRefreshFailure(http.StatusServiceUnavailable)
	m.idp.SetGroups()
	u := m.user("alice@example.com")
	if _, err := m.admin.RefreshUser(ctx, u.ID); apiStatus(err) != http.StatusBadGateway {
		m.need6("G3", false, "refresh against a 503 IdP: %v, want 502 idp_unavailable", err)
	}
	if u := m.user("alice@example.com"); !slices.Equal(u.Groups, []string{"dba-team"}) {
		t.Fatalf("alice's groups after a temporary error: %v", u.Groups)
	}
	if d := m.apiNode("lab", "laptop").Disabled; d != nil {
		t.Fatalf("laptop disabled by a temporary error: %+v", d)
	}
	lap.connect(db.node, 5432)
}

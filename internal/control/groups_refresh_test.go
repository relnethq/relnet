package control_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// M6 stream G (docs/PROTOCOL-M6.md "Refresco de grupos"): the leader's
// sweep, POST /v1/users/{id}/refresh, invalid_grant, temporary failures,
// -oidc-groups-max-stale, Q24 and the refresh token's secrecy.

func grfRefresh(o *control.OIDCConfig, _ *control.Config) {
	o.GroupsRefresh = time.Hour
	o.Admins = []string{"admin@x.com", "idp:relnet-admins"}
}

// grfNet: alice (groups of her sign-in) enrolled "laptop" in network lab
// whose members are group:eng (idp:eng) and bob.
func grfNet(t *testing.T, groups []string, opts ...ssoOpt) *ssoT {
	t.Helper()
	s := newSSO(t, false, append([]ssoOpt{grfRefresh}, opts...)...)
	ctx := context.Background()
	must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	s.grpPutACL("lab", `{"groups": {"group:eng": ["idp:eng"]}, "members": ["group:eng", "user:bob@x.com"]}`)
	if st, _ := s.grpEnrol("alice@x.com", "sub-alice", groups, cc.InteractiveRegister{Name: "laptop"}); st != http.StatusOK {
		t.Fatalf("alice enrols: %d", st)
	}
	return s
}

// grfAdminToken signs alice in with relnet login (admin by idp:relnet-admins).
func (s *ssoT) grfAdminToken(groups ...string) string {
	s.t.Helper()
	s.idp.SetUser("alice@x.com", "sub-alice", true, groups...)
	st, verifier := s.startAdmin("cli-state")
	resp, _ := get(s.t, s.browser(nil), st.URL)
	code := ""
	if loc := resp.Header.Get("Location"); resp.StatusCode == http.StatusFound {
		if i := strings.Index(loc, "code="); i >= 0 {
			code = strings.SplitN(loc[i+5:], "&", 2)[0]
		}
	}
	if code == "" {
		s.t.Fatalf("admin sign-in stopped at %d", resp.StatusCode)
	}
	return must[*cc.LoginTokenResult](s.t)(s.api("").FinishLogin(context.Background(), st.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier})).Token
}

func (s *ssoT) sweepGroups() {
	s.t.Helper()
	if err := s.srv.SweepGroups(context.Background()); err != nil {
		s.t.Fatalf("sweep: %v", err)
	}
}

func (s *ssoT) laptopDisabled() *cc.NodeDisabled {
	s.t.Helper()
	return must[*cc.Node](s.t)(s.admin.GetNode(context.Background(), "lab", "laptop")).Disabled
}

func TestGRF_SweepRefreshesDueUsers(t *testing.T) {
	s := grfNet(t, []string{"eng"})
	u := s.grpUser("alice@x.com")
	now := s.clock.Now()
	if u.Refresh == nil || !u.Refresh.Enabled || u.Refresh.NextAt == nil || u.GroupsSource != "login" || u.GroupsRefreshedAt != nil {
		t.Fatalf("after login: %+v %+v", u, u.Refresh)
	}
	if d := u.Refresh.NextAt.Sub(now); d < 54*time.Minute || d > 66*time.Minute {
		t.Fatalf("first refresh in %s, want 1h ±10%%", d)
	}
	s.idp.SetGroups() // out of every group at the provider
	before := s.idp.RefreshRequests()
	s.sweepGroups() // not due yet
	if s.idp.RefreshRequests() != before || s.laptopDisabled() != nil {
		t.Fatal("refreshed before it was due")
	}
	s.clock.Advance(67 * time.Minute)
	seq := s.lastSeq()
	s.sweepGroups()
	if s.idp.RefreshRequests() != before+1 {
		t.Fatalf("refresh requests %d, want %d", s.idp.RefreshRequests(), before+1)
	}
	// The node is disabled by the same transaction as the refresh.
	if d := s.laptopDisabled(); d == nil || d.Reason != "idp_group_removed" || d.By != "idp" {
		t.Fatalf("laptop %+v", d)
	}
	ups := grpEvents(s.env, seq, "user.updated")
	if len(ups) != 1 || ups[0].Data["source"] != "refresh" || !slices.Equal(strs(ups[0].Data["groups_removed"]), []string{"eng"}) {
		t.Fatalf("user.updated %+v", ups)
	}
	u = s.grpUser("alice@x.com")
	if len(u.Groups) != 0 || u.GroupsSource != "refresh" || u.GroupsRefreshedAt == nil || u.Refresh.Failures != 0 || u.Refresh.Error != nil {
		t.Fatalf("after refresh %+v %+v", u, u.Refresh)
	}
	if d := u.Refresh.NextAt.Sub(s.clock.Now()); d < 54*time.Minute || d > 66*time.Minute {
		t.Fatalf("next refresh in %s", d)
	}
	// Nothing changed at the provider: a refresh without a change emits
	// nothing.
	s.clock.Advance(67 * time.Minute)
	seq = s.lastSeq()
	s.sweepGroups()
	if ev := s.events(seq); len(ev) != 0 {
		t.Fatalf("an unchanged refresh emitted %+v", ev)
	}
	// Signing in again (back in eng) wins over the refresh and resets the source.
	if st, _ := s.grpEnrol("alice@x.com", "sub-alice", []string{"eng"}, cc.InteractiveRegister{Name: "laptop2"}); st != http.StatusOK {
		t.Fatalf("enrol again: %d", st)
	}
	if u := s.grpUser("alice@x.com"); u.GroupsSource != "login" || !slices.Equal(u.Groups, []string{"eng"}) {
		t.Fatalf("after a new sign-in %+v", u)
	}
}

// Q10 + Q24: invalid_grant → no groups, nodes disabled with
// idp_user_inactive, the refresh token dropped, relnet login tokens revoked.
func TestGRF_InvalidGrantMakesInactive(t *testing.T) {
	s := grfNet(t, []string{"eng", "relnet-admins"})
	tok := s.grfAdminToken("eng", "relnet-admins")
	ctx := context.Background()
	must[*cc.Whoami](t)(s.api(tok).Whoami(ctx))
	s.idp.DisableUser("sub-alice")
	s.clock.Advance(67 * time.Minute)
	seq := s.lastSeq()
	s.sweepGroups()
	if d := s.laptopDisabled(); d == nil || d.Reason != "idp_user_inactive" || d.By != "idp" {
		t.Fatalf("laptop %+v", d)
	}
	if _, err := s.api(tok).Whoami(ctx); err == nil {
		t.Fatal("relnet login token still works after invalid_grant")
	}
	if len(grpEvents(s.env, seq, "api_token.revoked")) != 1 {
		t.Fatalf("api_token.revoked events: %+v", s.events(seq))
	}
	u := s.grpUser("alice@x.com")
	if len(u.Groups) != 0 || u.Refresh.Enabled || u.Refresh.Error == nil || !strings.Contains(*u.Refresh.Error, "invalid_grant") {
		t.Fatalf("inactive user %+v %+v", u, u.Refresh)
	}
	if tk, _ := s.srv.StoredRefreshToken(ctx, "alice@x.com"); tk != "" {
		t.Fatal("refresh token kept after invalid_grant")
	}
	before := s.idp.RefreshRequests()
	s.clock.Advance(2 * time.Hour)
	s.sweepGroups()
	if s.idp.RefreshRequests() != before {
		t.Fatal("refreshed a dropped token")
	}
	_, err := s.admin.RefreshUser(ctx, u.ID)
	wantCode(t, err, "no_refresh_token")
}

// Q24: leaving the -oidc-admin idp: group revokes the 12 h admin token at
// the refresh; nodes stay (still in eng).
func TestGRF_AdminLeavesGroupLosesLoginToken(t *testing.T) {
	s := grfNet(t, []string{"eng", "relnet-admins"})
	tok := s.grfAdminToken("eng", "relnet-admins")
	ctx := context.Background()
	s.idp.SetGroups("eng", "relnet-admins")
	u := must[*cc.User](t)(s.admin.RefreshUser(ctx, s.grpUser("alice@x.com").ID))
	must[*cc.Whoami](t)(s.api(tok).Whoami(ctx)) // still an admin: kept
	s.idp.SetGroups("eng")
	u = must[*cc.User](t)(s.admin.RefreshUser(ctx, u.ID))
	if !slices.Equal(u.Groups, []string{"eng"}) || u.GroupsSource != "refresh" {
		t.Fatalf("after refresh %+v", u)
	}
	if _, err := s.api(tok).Whoami(ctx); err == nil {
		t.Fatal("admin token kept after leaving relnet-admins")
	}
	if d := s.laptopDisabled(); d != nil {
		t.Fatalf("laptop disabled though still in eng: %+v", d)
	}
}

// Q23: temporary failures never change groups or nodes; backoff 5 min → 6 h;
// user.groups_refresh_failed at most once a day; a success resets.
func TestGRF_TransientNeverDisables(t *testing.T) {
	s := grfNet(t, []string{"eng"})
	s.idp.SetGroups()
	s.idp.SetRefreshFailure(http.StatusServiceUnavailable)
	seq := s.lastSeq()
	start := s.clock.Now()
	var waits []time.Duration
	for s.clock.Now().Sub(start) < 50*time.Hour {
		u := s.grpUser("alice@x.com")
		d := u.Refresh.NextAt.Sub(s.clock.Now())
		s.clock.Advance(d + time.Second)
		s.sweepGroups()
		waits = append(waits, d)
	}
	u := s.grpUser("alice@x.com")
	if !slices.Equal(u.Groups, []string{"eng"}) || s.laptopDisabled() != nil || !u.Refresh.Enabled {
		t.Fatalf("a 503 changed something: %+v", u)
	}
	if u.Refresh.Failures != len(waits) || u.Refresh.Error == nil || !strings.Contains(*u.Refresh.Error, "503") {
		t.Fatalf("failures %d (want %d), error %v", u.Refresh.Failures, len(waits), u.Refresh.Error)
	}
	if waits[1] < 5*time.Minute-time.Second || waits[1] > 5*time.Minute+time.Second || waits[len(waits)-1] > 6*time.Hour+time.Second {
		t.Fatalf("waits %v", waits)
	}
	evs := grpEvents(s.env, seq, "user.groups_refresh_failed")
	if len(evs) < 2 || len(evs) > 3 {
		t.Fatalf("%d failure events in ~50 h", len(evs))
	}
	if evs[0].Data["failures"].(float64) != 1 || evs[0].Data["error"] == "" {
		t.Fatalf("first failure event %+v", evs[0].Data)
	}
	if len(grpEvents(s.env, seq, "node.disabled")) != 0 || len(grpEvents(s.env, seq, "user.updated")) != 0 {
		t.Fatal("a temporary failure disabled or updated something")
	}
	// The manual refresh says so (502) and still changes nothing.
	_, err := s.admin.RefreshUser(context.Background(), u.ID)
	wantCode(t, err, "idp_unavailable")
	s.idp.SetRefreshFailure(0)
	u = must[*cc.User](t)(s.admin.RefreshUser(context.Background(), u.ID))
	if u.Refresh.Failures != 0 || u.Refresh.Error != nil || len(u.Groups) != 0 {
		t.Fatalf("after the provider came back %+v %+v", u, u.Refresh)
	}
}

// Q23 (b): with -oidc-groups-max-stale, failing for that long = inactive.
func TestGRF_MaxStale(t *testing.T) {
	s := grfNet(t, []string{"eng"}, func(o *control.OIDCConfig, _ *control.Config) { o.GroupsMaxStale = 24 * time.Hour })
	s.idp.SetRefreshFailure(http.StatusBadGateway)
	start := s.clock.Now()
	for s.laptopDisabled() == nil {
		if s.clock.Now().Sub(start) > 40*time.Hour {
			t.Fatal("still enabled 40 h after the last success with -oidc-groups-max-stale 24h")
		}
		u := s.grpUser("alice@x.com")
		if !u.Refresh.Enabled {
			break
		}
		s.clock.Advance(u.Refresh.NextAt.Sub(s.clock.Now()) + time.Second)
		s.sweepGroups()
	}
	if s.clock.Now().Sub(start) < 24*time.Hour {
		t.Fatalf("inactive after %s", s.clock.Now().Sub(start))
	}
	if d := s.laptopDisabled(); d == nil || d.Reason != "idp_user_inactive" {
		t.Fatalf("laptop %+v", d)
	}
}

// The refresh token never shows: logs, events, API; a rotated one replaces
// the stored one.
func TestGRF_RefreshTokenNeverLeaks(t *testing.T) {
	s := grfNet(t, []string{"eng"}, func(_ *control.OIDCConfig, _ *control.Config) {})
	s.idp.SetRefreshRotation(true)
	ctx := context.Background()
	first, err := s.srv.StoredRefreshToken(ctx, "alice@x.com")
	if err != nil || first == "" {
		t.Fatalf("stored token: %q %v", first, err)
	}
	id := s.grpUser("alice@x.com").ID
	must[*cc.User](t)(s.admin.RefreshUser(ctx, id))
	second, _ := s.srv.StoredRefreshToken(ctx, "alice@x.com")
	if second == "" || second == first {
		t.Fatal("rotated refresh token not stored")
	}
	must[*cc.User](t)(s.admin.RefreshUser(ctx, id)) // the rotated one works
	s.idp.SetRefreshFailure(http.StatusInternalServerError)
	_, _ = s.admin.RefreshUser(ctx, id)
	s.idp.SetRefreshFailure(0)
	s.idp.DisableUser("sub-alice")
	third, _ := s.srv.StoredRefreshToken(ctx, "alice@x.com")
	must[*cc.User](t)(s.admin.RefreshUser(ctx, id))
	var api strings.Builder
	for _, u := range must[[]cc.User](t)(s.admin.ListUsers(ctx)) {
		b, _ := json.Marshal(u)
		api.Write(b)
	}
	var events strings.Builder
	for _, ev := range s.events(0) {
		events.WriteString(ev.Raw)
	}
	var stored int
	if err := s.db.QueryRow(`SELECT count(*) FROM users WHERE idp_refresh IS NOT NULL`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, tk := range []string{first, second, third} {
		for where, text := range map[string]string{"logs": s.logs.String(), "events": events.String(), "API": api.String()} {
			if tk != "" && strings.Contains(text, tk) {
				t.Errorf("a refresh token in the %s", where)
			}
		}
	}
	if stored != 0 {
		t.Fatal("token kept after invalid_grant")
	}
}

// Refresh off, or no token stored: 409 no_refresh_token; unknown user 404.
func TestGRF_NoRefreshToken(t *testing.T) {
	s := newSSO(t, false) // GroupsRefresh 0: M5 behaviour
	ctx := context.Background()
	must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	s.grpPutACL("lab", `{"members": ["user:alice@x.com"]}`)
	if st, _ := s.grpEnrol("alice@x.com", "sub-alice", nil, cc.InteractiveRegister{Name: "laptop"}); st != http.StatusOK {
		t.Fatalf("enrol: %d", st)
	}
	u := s.grpUser("alice@x.com")
	if u.Refresh == nil || u.Refresh.Enabled || u.Refresh.NextAt != nil {
		t.Fatalf("refresh off: %+v", u.Refresh)
	}
	if tk, _ := s.srv.StoredRefreshToken(ctx, "alice@x.com"); tk != "" {
		t.Fatal("token stored with refresh off")
	}
	for _, a := range s.idp.AuthRequests() {
		if strings.Contains(a.Get("scope"), "offline_access") {
			t.Fatal("offline_access asked with refresh off")
		}
	}
	_, err := s.admin.RefreshUser(ctx, u.ID)
	wantCode(t, err, "no_refresh_token")
	_, err = s.admin.RefreshUser(ctx, "usr_nope")
	wantCode(t, err, "not_found")
	if err := s.srv.SweepGroups(ctx); err != nil || s.idp.RefreshRequests() != 0 {
		t.Fatalf("sweep with refresh off: %v, %d requests", err, s.idp.RefreshRequests())
	}
	// With refresh on, the sign-in asks for offline_access.
	on := grfNet(t, []string{"eng"})
	reqs := on.idp.AuthRequests()
	if len(reqs) == 0 || !strings.Contains(reqs[len(reqs)-1].Get("scope"), "offline_access") {
		t.Fatal("no offline_access with refresh on")
	}
	// A network token may not refresh.
	_, err = s.api("").RefreshUser(ctx, u.ID)
	if err == nil {
		t.Fatal("refresh without a token")
	}
}

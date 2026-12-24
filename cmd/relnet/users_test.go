package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// G3: relnet users list shows each person's provider groups as idp: names.
func TestGRP_UsersListGroups(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var b bytes.Buffer
	printUsers(&b, []cc.User{
		{ID: "usr_1", Email: "alice@x.com", Issuer: "https://idp", LastLoginAt: &at, Groups: []string{"dba-team", "/eng/ops"},
			Refresh: &cc.UserRefresh{Enabled: true}},
		{ID: "usr_2", Email: "bob@x.com", Issuer: "https://idp", Groups: []string{}},
		{ID: "usr_3", Email: "carol@x.com", Issuer: "https://idp", Groups: []string{"a", "b", "c", "d", "e", "f", "g"}},
		{ID: "usr_4", Email: "dave@x.com", Issuer: "https://idp", Groups: []string{"x\ty", "a,b"}},
	})
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("table:\n%s", b.String())
	}
	for i, want := range []string{
		"GROUPS",
		"2026-12-01T10:00:00Z  ok       idp:dba-team,idp:/eng/ops",
		"https://idp  -                     -        -",
		"idp:a,idp:b,idp:c,idp:d,idp:e (+2)",
		`idp:"x\ty",idp:"a,b"`,
	} {
		if !strings.HasSuffix(lines[i], want) {
			t.Errorf("line %d %q, want suffix %q", i, lines[i], want)
		}
	}
}

// M6 G3: the REFRESH column and the outcome of users refresh.
func TestGRF_UsersRefreshOutput(t *testing.T) {
	e := "invalid_grant: the identity provider refused the refresh token"
	for _, tc := range []struct {
		r    *cc.UserRefresh
		want string
	}{
		{nil, "-"},
		{&cc.UserRefresh{}, "-"},
		{&cc.UserRefresh{Enabled: true}, "ok"},
		{&cc.UserRefresh{Enabled: true, Failures: 3, Error: &e}, "failing x3"},
		{&cc.UserRefresh{Error: &e, Failures: 1}, "stopped"},
	} {
		if got := refreshCell(tc.r); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.r, got, tc.want)
		}
	}
	var b bytes.Buffer
	printRefreshed(&b, &cc.User{Email: "alice@x.com", Groups: []string{"eng"}, Refresh: &cc.UserRefresh{Enabled: true}})
	if got := b.String(); got != "refreshed user:alice@x.com: groups idp:eng\n" {
		t.Fatalf("refreshed: %q", got)
	}
	b.Reset()
	printRefreshed(&b, &cc.User{Email: "alice@x.com", Groups: []string{}, Refresh: &cc.UserRefresh{Error: &e, Failures: 1}})
	if !strings.Contains(b.String(), "inactive at the identity provider") || !strings.Contains(b.String(), "invalid_grant") {
		t.Fatalf("inactive: %q", b.String())
	}
}

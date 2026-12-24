package control

import (
	"database/sql"
	"testing"
	"time"

	"relnet/internal/acl"
)

// Q9: an ACL with idp: members in a network whose people keep their keys
// for more than 30 days gets a warning (for the integrator to show in
// acl validate / PUT).
func TestGRP_IdPExpiryWarning(t *testing.T) {
	withIdP := &acl.Doc{Groups: map[string][]string{"group:dbas": {"idp:dba-team"}}}
	without := &acl.Doc{Groups: map[string][]string{"group:dbas": {"user:a@x.com"}}}
	days := func(n int) sql.NullInt64 {
		return sql.NullInt64{Int64: (time.Duration(n) * 24 * time.Hour).Milliseconds(), Valid: true}
	}
	for _, tc := range []struct {
		d       *acl.Doc
		exp     sql.NullInt64
		refresh bool
		warn    bool
	}{
		{withIdP, days(180), false, true},
		{withIdP, sql.NullInt64{}, false, true}, // off = never expires
		{withIdP, days(31), false, true},
		{withIdP, days(30), false, false},
		{withIdP, days(7), false, false},
		{without, days(180), false, false},
		{nil, days(180), false, false},
		{withIdP, days(180), true, false}, // M6: the periodic refresh cuts it
		{withIdP, sql.NullInt64{}, true, false},
	} {
		w := idpExpiryWarnings(tc.d, tc.exp, tc.refresh)
		if (len(w) == 1 && w[0].Code == "idp_groups_stale") != tc.warn || (!tc.warn && len(w) != 0) || w == nil {
			t.Errorf("expiry %v, idp %v: %+v", tc.exp, acl.UsesIdP(tc.d), w)
		}
	}
}

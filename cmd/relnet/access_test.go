package main

import (
	"testing"

	cc "relnet/internal/controlclient"
)

func TestAccessCheckLine(t *testing.T) {
	via := "router1"
	for _, tc := range []struct {
		res  cc.AccessCheckResult
		want string
	}{
		{cc.AccessCheckResult{Allowed: true, Reason: "acl", Policy: "acl", ACLRules: []string{"v7:ci-db"}, Via: &via},
			"allowed (acl: v7:ci-db; policy acl; via router1)"},
		{cc.AccessCheckResult{Allowed: true, Reason: "grant", Policy: "grants", AccessIDs: []string{"acc_1", "acc_2"}},
			"allowed (grant: acc_1, acc_2; policy grants)"},
		{cc.AccessCheckResult{Allowed: true, Reason: "open_mesh", Policy: "open"},
			"allowed (open_mesh; policy open)"},
		{cc.AccessCheckResult{Reason: "no_grant", Policy: "acl"},
			"denied (no_grant; policy acl)"},
	} {
		if got := accessCheckLine(&tc.res); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

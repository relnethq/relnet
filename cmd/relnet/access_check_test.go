package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

// U12: access check exits 1 when the answer is denied, text or -json.
func TestAccessCheckExitCode(t *testing.T) {
	allowed := false
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/networks/lab/access/check" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if allowed {
			_, _ = w.Write([]byte(`{"allowed":true,"reason":"open_mesh","policy":"open","access_ids":[],"acl_rules":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"allowed":false,"reason":"no_grant","policy":"grants","access_ids":[],"acl_rules":[]}`))
	}))
	defer hs.Close()
	c := &cc.Client{BaseURL: hs.URL}
	req := cc.AccessCheck{From: "node:a", To: "node:b", Port: 5432}
	for _, tc := range []struct {
		allowed, json bool
		code          int
		out           string
	}{
		{false, false, 1, "denied (no_grant; policy grants)"},
		{false, true, 1, `"allowed": false`},
		{true, false, 0, "allowed (open_mesh; policy open)"},
		{true, true, 0, `"allowed": true`},
	} {
		allowed = tc.allowed
		var out bytes.Buffer
		code, err := accessCheck(context.Background(), c, "lab", req, tc.json, &out)
		if err != nil || code != tc.code || !strings.Contains(out.String(), tc.out) {
			t.Errorf("%+v: exit %d %v %q", tc, code, err, out.String())
		}
	}
}

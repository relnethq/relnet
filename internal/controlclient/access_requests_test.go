package controlclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Each access request method sends the method, path and body of the contract.
func TestAccessRequestCalls(t *testing.T) {
	var got string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.RequestURI() + " " + string(b)
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, `{"data":[],"next_cursor":null}`)
	}))
	defer hs.Close()
	ctx, c := context.Background(), &Client{BaseURL: hs.URL, Token: "rlg_x"}
	for _, x := range []struct {
		want string
		call func() error
	}{
		{"GET /v1/me/targets ", func() error { _, err := c.GetMyTargets(ctx, ""); return err }},
		{"GET /v1/me/targets?network=a+b ", func() error { _, err := c.GetMyTargets(ctx, "a b"); return err }},
		{"GET /v1/me/access?limit=200 ", func() error { _, err := c.ListMyAccess(ctx); return err }},
		{`POST /v1/me/access/check {"target":"node:db","port":22}`, func() error {
			_, err := c.CheckMyAccess(ctx, MyAccessCheck{Target: "node:db", Port: 22})
			return err
		}},
		{`POST /v1/me/access-requests {"target":"node:db","ports":[22],"reason":"r"}`, func() error {
			_, err := c.CreateAccessRequest(ctx, AccessRequestCreate{Target: "node:db", Ports: []int{22}, Reason: "r"})
			return err
		}},
		{"GET /v1/me/access-requests?status=pending&limit=200 ", func() error { _, err := c.ListMyAccessRequests(ctx, RequestPending); return err }},
		{"GET /v1/me/access-requests/a%2Fb ", func() error { _, err := c.GetMyAccessRequest(ctx, "a/b"); return err }},
		{"DELETE /v1/me/access-requests/a ", func() error { return c.CancelMyAccessRequest(ctx, "a") }},
		{"POST /v1/me/access-requests/a/claim ", func() error { _, err := c.ClaimAccessRequest(ctx, "a"); return err }},
		{"GET /v1/networks/lab/access-requests?limit=200 ", func() error { _, err := c.ListAccessRequests(ctx, "lab", ""); return err }},
		{"GET /v1/networks/lab/access-requests/a ", func() error { _, err := c.GetAccessRequest(ctx, "lab", "a"); return err }},
		{`POST /v1/networks/lab/access-requests/a/approve {}`, func() error {
			_, err := c.ApproveAccessRequest(ctx, "lab", "a", AccessRequestApprove{})
			return err
		}},
		{`POST /v1/networks/lab/access-requests/a/deny {"reason":"no"}`, func() error {
			_, err := c.DenyAccessRequest(ctx, "lab", "a", AccessRequestDeny{Reason: "no"})
			return err
		}},
	} {
		if err := x.call(); err != nil || got != x.want {
			t.Errorf("sent %q (%v), want %q", got, err, x.want)
		}
	}
}

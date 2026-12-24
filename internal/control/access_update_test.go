package control_test

import (
	"testing"
	"time"
)

func TestAccessUpdate(t *testing.T) {
	e := newEnv(t)
	b := setupAdmin(t, e)
	b.want(201, "POST", "/v1/networks", map[string]string{"name": "lab"}, nil)
	var a struct {
		ID          string    `json:"id"`
		Subject     string    `json:"subject"`
		Target      string    `json:"target"`
		Ports       []int     `json:"ports"`
		Description string    `json:"description"`
		Status      string    `json:"status"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	b.want(201, "POST", "/v1/networks/lab/access", map[string]any{"subject": "tag:pre", "target": "tag:db", "ports": []int{22}}, &a)
	path := "/v1/networks/lab/access/" + a.ID
	seq := e.lastSeq()

	e.clock.Advance(10 * time.Minute)
	b.want(200, "PATCH", path, map[string]any{"target": "tag:prod", "ports": []int{443, 22, 443}, "ttl": "7d", "description": "deploys"}, &a)
	if a.Subject != "tag:pre" || a.Target != "tag:prod" || len(a.Ports) != 2 || a.Ports[0] != 22 || a.Ports[1] != 443 ||
		a.Description != "deploys" || !a.ExpiresAt.Equal(testEpoch.Add(10*time.Minute+7*24*time.Hour)) {
		t.Fatalf("after PATCH: %+v", a)
	}
	evs := e.events(seq)
	if len(evs) != 1 || evs[0].Type != "access.updated" || evs[0].Data["target"] != "tag:prod" {
		t.Fatalf("events %+v", evs)
	}

	// Omitted fields stay; the subject cannot change; bad values are 422.
	b.want(200, "PATCH", path, map[string]any{"description": ""}, &a)
	if a.Target != "tag:prod" || len(a.Ports) != 2 || a.Description != "" {
		t.Fatalf("partial PATCH: %+v", a)
	}
	b.wantCode(400, "invalid_request", "PATCH", path, map[string]any{"subject": "tag:x"})
	b.wantCode(422, "validation_failed", "PATCH", path, map[string]any{"ports": []int{}})
	b.wantCode(422, "validation_failed", "PATCH", path, map[string]any{"ttl": "91d"})
	b.wantCode(422, "validation_failed", "POST", "/v1/networks/lab/access", map[string]any{"subject": "tag:pre", "target": "tag:db", "ports": []int{23}, "ttl": "91d"})
	b.want(201, "POST", "/v1/networks/lab/access", map[string]any{"subject": "tag:pre", "target": "tag:db", "ports": []int{23}, "ttl": "90d"}, nil)
	b.wantCode(422, "validation_failed", "PATCH", path, map[string]any{"target": "node:ghost"})

	// Revoked: no longer editable.
	b.want(204, "DELETE", path, nil, nil)
	b.wantCode(409, "access_not_active", "PATCH", path, map[string]any{"ports": []int{22}})
	b.wantCode(404, "not_found", "PATCH", "/v1/networks/lab/access/acc_nope", map[string]any{"ports": []int{22}})
}

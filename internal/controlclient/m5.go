package controlclient

import (
	"context"
	"net/url"
	"time"
)

// M5 types (api/openapi.yaml 0.6.0) and calls. Frozen in M5 F0.

// Route is one advertised prefix of a node (the Route schema, GET
// /v1/networks/{network}/routes). ApprovedBy is "token:<id>",
// "user:<email>" or "auto:tag:<x>" (auto_approvers); Primary: this node
// serves the prefix now (exit nodes: every approved live one).
type Route struct {
	NodeID       string     `json:"node_id"`
	Node         string     `json:"node"` // name
	Prefix       string     `json:"prefix"`
	AdvertisedAt time.Time  `json:"advertised_at"`
	Approved     bool       `json:"approved"`
	ApprovedAt   *time.Time `json:"approved_at"`
	ApprovedBy   *string    `json:"approved_by"`
	Primary      bool       `json:"primary"`
	ExitNode     bool       `json:"exit_node"` // prefix is 0.0.0.0/0
	Online       bool       `json:"online"`
	// M6: the router lets this prefix's LAN hosts into the mesh.
	LANIngress bool `json:"lan_ingress,omitempty"`
	// M8: the router's site (nil = none) and "routes_overlap_no_site" when
	// other routers offer the same prefix and they are not all in one site.
	SiteID  *uint32 `json:"site_id,omitempty"`
	Warning *string `json:"warning,omitempty"`
}

// RoutesApproval is PUT .../nodes/{id}/routes: the full set of approved
// prefixes of the node (each must be advertised; [] revokes all).
type RoutesApproval struct {
	Approved []string `json:"approved"`
}

// Instance is a control instance sharing the database (GET
// /v1/server/instances). Leader: holds the leader lease now.
type Instance struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	Version   string    `json:"version"`
	Schema    int       `json:"schema"` // schema version it runs
	StartedAt time.Time `json:"started_at"`
	SeenAt    time.Time `json:"seen_at"`
	Leader    bool      `json:"leader"`
	// M6: "relay_mesh", and its relay at its last heartbeat.
	Capabilities []string       `json:"capabilities,omitempty"`
	Relay        *InstanceRelay `json:"relay,omitempty"`
}

// Health is GET /healthz (no auth): 200 when the database answers, 503
// otherwise. Leader tells a load balancer nothing it must act on (every
// instance serves the API).
type Health struct {
	Status     string `json:"status"` // ok | db_unavailable
	DB         string `json:"db"`     // ok | unavailable
	InstanceID string `json:"instance_id"`
	Leader     bool   `json:"leader"`
	Version    string `json:"version"`
}

func (c *Client) ListRoutes(ctx context.Context, network string) ([]Route, error) {
	return all[Route](ctx, c, netPath(network)+"/routes")
}

// ApproveRoutes sets the approved prefixes of node id.
func (c *Client) ApproveRoutes(ctx context.Context, network, id string, req RoutesApproval) (*Node, error) {
	if req.Approved == nil {
		req.Approved = []string{}
	}
	var n Node
	_, err := c.Do(ctx, "PUT", netPath(network)+"/nodes/"+url.PathEscape(id)+"/routes", req, &n, nil)
	return &n, err
}

func (c *Client) ListInstances(ctx context.Context) ([]Instance, error) {
	return all[Instance](ctx, c, "/v1/server/instances")
}

func (c *Client) Health(ctx context.Context) (*Health, error) {
	var h Health
	_, err := c.Do(ctx, "GET", "/healthz", nil, &h, nil)
	return &h, err
}

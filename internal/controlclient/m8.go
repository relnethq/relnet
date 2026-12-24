package controlclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// M8 F0 (api/openapi.yaml 0.11.0): types and methods of the M8 endpoints.

// States of an agent update (NodeUpdateStatus.State; an agent reports only
// downloading, applying and failed).
const (
	UpdateNone        = "none"
	UpdatePending     = "pending"
	UpdateDownloading = "downloading"
	UpdateApplying    = "applying"
	UpdateFailed      = "failed"
	UpdateDone        = "done"
)

// NodeUpdateStatus is Node.Update. Target, Error and At are nil with state
// "none".
type NodeUpdateStatus struct {
	Target *string    `json:"target"`
	State  string     `json:"state"`
	Error  *string    `json:"error"`
	At     *time.Time `json:"at"`
}

// UpdateReport is SelfUpdate.UpdateStatus.
// Order is NetMapUpdate.Order of the order it
// is about: the control ignores a report of any other.
type UpdateReport struct {
	Order  string `json:"order"`
	Target string `json:"target"`
	State  string `json:"state"` // downloading | applying | failed
	Error  string `json:"error,omitempty"`
}

// NodeUpdateRequest orders an update; Version "" = the newest verified
// release.
type NodeUpdateRequest struct {
	Version string `json:"version,omitempty"`
}

// NetMapUpdate is the update this agent must install. URL is a path on the
// control (GET /v1/self/update/binary?version=...); Manifest and Sig are
// the signed files, byte for byte (base64 in JSON): the agent verifies them
// with its own keys and takes size and sha256 from them, never from Size
// and SHA256, which are only there to show. Downgrade: an admin named this
// older version. Order changes with every order, also one of the same
// version.
type NetMapUpdate struct {
	Order     string `json:"order"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	URL       string `json:"url"`
	Manifest  []byte `json:"manifest"`
	Sig       []byte `json:"sig"`
	Downgrade bool   `json:"downgrade,omitempty"`
}

// NetMapVia is self as a router with a site: Prefix is the installation's
// via /64 and Route the site's /96.
type NetMapVia struct {
	Prefix string `json:"prefix"`
	Site   uint32 `json:"site"`
	Route  string `json:"route"`
}

// NetMapDNSVia are the synthetic names of sites.
type NetMapDNSVia struct {
	Prefix string `json:"prefix"`
	Suffix string `json:"suffix"`
}

// NodeRoutesUpdate is PUT .../nodes/{id}/routes with what changes: nil
// Approved and unset SiteID stay as they are (one of them is required);
// Null[uint32]() takes the site away.
type NodeRoutesUpdate struct {
	Approved []string         `json:"approved,omitzero"`
	SiteID   Nullable[uint32] `json:"site_id,omitzero"`
}

// PutNodeRoutes sets the approved prefixes, the site, or both, of a router.
func (c *Client) PutNodeRoutes(ctx context.Context, network, id string, req NodeRoutesUpdate) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "PUT", netPath(network)+"/nodes/"+url.PathEscape(id)+"/routes", req, &n, nil)
	return &n, err
}

// RequestUpdate orders node id to update (202, the node).
func (c *Client) RequestUpdate(ctx context.Context, network, id string, req NodeUpdateRequest) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "POST", netPath(network)+"/nodes/"+url.PathEscape(id)+"/update", req, &n, nil)
	return &n, err
}

// CancelUpdate forgets the update of node id.
func (c *Client) CancelUpdate(ctx context.Context, network, id string) error {
	_, err := c.Do(ctx, "DELETE", netPath(network)+"/nodes/"+url.PathEscape(id)+"/update", nil, nil, nil)
	return err
}

// UpdateBinary opens the binary of the calling node's update (u =
// NetMapUpdate.URL, a path on this control) from byte offset on: the body is
// not read into memory and the caller closes it. Bound it with ctx; any
// http.Client timeout would cut a slow download. resumed is false when the
// server sent the whole file instead of the rest (start over).
func (c *Client) UpdateBinary(ctx context.Context, u string, offset int64) (body io.ReadCloser, resumed bool, err error) {
	if len(u) < 2 || u[0] != '/' || u[1] == '/' {
		return nil, false, &RequestError{errors.New("the update's url is not a path on the control")}
	}
	token := c.CurrentToken()
	if !validToken(token) {
		return nil, false, &RequestError{errors.New("token contains spaces, control or non-ASCII characters")}
	}
	req, err := http.NewRequestWithContext(ctx, "GET", c.BaseURL+u, nil)
	if err != nil {
		return nil, false, &RequestError{err}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	hc := sameOrigin(c.HTTP) // audit A8
	hc.Timeout = 0
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
		return resp.Body, resp.StatusCode == http.StatusPartialContent, nil
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	e := &Error{Status: resp.StatusCode}
	if json.Unmarshal(data, e) != nil || e.Code == "" {
		e.Code, e.Detail = "http_error", string(data)
	}
	return nil, false, e
}

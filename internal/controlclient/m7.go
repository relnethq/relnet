package controlclient

import (
	"context"
	"time"
)

// M7 F0 (api/openapi.yaml 0.9.0): types and methods of the M7 endpoints.

// Release is GET /v1/server/release: this control's version (Current),
// the latest release seen (nil = unknown) and whether Current is older.
// Enabled is false without -update-check-url or with -update-check=false;
// Error then says why ("not configured", "disabled"), or the last failed
// check otherwise.
type Release struct {
	Enabled         bool       `json:"enabled"`
	Current         string     `json:"current"`
	Latest          *string    `json:"latest"`
	URL             *string    `json:"url"`
	CheckedAt       *time.Time `json:"checked_at"`
	Error           *string    `json:"error"`
	UpdateAvailable bool       `json:"update_available"`
	// M8 (-update-source): the last manifest read, whether its binaries
	// are all stored and whether its signature checks out.
	Manifest *string `json:"manifest"`
	Cached   bool    `json:"cached"`
	Verified bool    `json:"verified"`
	// SelfUpdate is the update of the server from the panel (nil = it has
	// no updater).
	SelfUpdate *ServerUpdate `json:"self_update"`
	// Switchable: the check is turned on and off from the panel.
	Switchable bool `json:"switchable"`
}

// ServerUpdate is the last update of the control ordered from the panel.
type ServerUpdate struct {
	State   string     `json:"state"`
	Version *string    `json:"version"`
	Percent int        `json:"percent"`
	Error   *string    `json:"error"`
	At      *time.Time `json:"at"`
}

// Release is GET /v1/server/release (server-scoped token).
func (c *Client) Release(ctx context.Context) (*Release, error) {
	var out Release
	_, err := c.Do(ctx, "GET", "/v1/server/release", nil, &out, nil)
	return &out, err
}

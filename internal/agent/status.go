package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	cc "relnet/internal/controlclient"
)

// Status is what a running agent publishes in <state-dir>/status.json (0600)
// for `relnet status` and `relnet down`. It never holds secrets.
type Status struct {
	PID       int          `json:"pid"`
	Phase     string       `json:"phase"` // starting | running
	Ifname    string       `json:"ifname,omitempty"`
	NodeID    string       `json:"node_id,omitempty"`
	Name      string       `json:"name,omitempty"`
	IP        string       `json:"ip,omitempty"`
	NetworkID string       `json:"network_id,omitempty"`
	Version   int64        `json:"netmap_version"`
	Policy    string       `json:"policy,omitempty"`
	Peers     []StatusPeer `json:"peers"`
	UpdatedAt time.Time    `json:"updated_at"`
	// M4 (frozen in M4 F0): the resolver (nil = DNS off) and the node's
	// key. Filled by a.dnsStatus (stream D) and a.keyStatus (stream K).
	DNS *StatusDNS `json:"dns,omitempty"`
	Key *StatusKey `json:"key,omitempty"`
	// M5 (frozen in M5 F0): subnet routes and exit node (nil = none of
	// them in use or offered). Filled by a.routesStatus (stream C).
	Routes *StatusRoutes `json:"routes,omitempty"`
	// M5.1: set while the control has this node disabled (NetMap.disabled:
	// out of the network, no peers until an admin enables it).
	Disabled *cc.NodeDisabled `json:"disabled,omitempty"`
	// M6: the node's mesh IPv6 address ("" = none; a.ipv6OnMap, V).
	IP6 string `json:"ip6,omitempty"`
	// M7: this binary's version (buildinfo.Version, as reported to the
	// control).
	AgentVersion string `json:"agent_version,omitempty"`
	// M8 (frozen in M8 F0): the update in progress or the last one (nil =
	// none; a.updateStatus, U) and this router's site (nil = none;
	// a.viaStatus, T).
	Update *StatusUpdate `json:"update,omitempty"`
	Via    *StatusVia    `json:"via,omitempty"`
}

// StatusUpdate is the agent's update (M8): State as cc.UpdateReport's, or
// "confirming" while the new binary has not been confirmed yet.
type StatusUpdate struct {
	Target string `json:"target"`
	State  string `json:"state"`
	Error  string `json:"error,omitempty"`
}

// StatusVia is this router as 4via6 translator (M8). Dropped counts packets
// by via.Reason.
type StatusVia struct {
	Site    uint32            `json:"site"`
	Route   string            `json:"route"`
	Ifname  string            `json:"ifname"`
	Error   string            `json:"error,omitempty"`
	Dropped map[string]uint64 `json:"dropped,omitempty"`
}

// logDisabled logs when the control disables or enables this node
// (NetMap.disabled changes between prev and m).
func logDisabled(logf func(string, ...any), prev, m *cc.NetMap) {
	was := prev != nil && prev.Disabled != nil
	switch {
	case m.Disabled != nil && !was:
		logf("relnet: this node was disabled by the control server (%s, by %s): no peers until an admin enables it (relnet nodes enable)",
			m.Disabled.Reason, m.Disabled.By)
	case m.Disabled == nil && was:
		logf("relnet: this node was enabled again")
	}
}

// StatusRoutes is this node's routing state (M5): what it advertises, what
// the control approved and made primary (as a router), what it accepted
// from others, and the exit node in use (name; "" = none). Warning
// explains a skipped prefix or a lost exit node.
type StatusRoutes struct {
	Advertised    []string `json:"advertised"`
	Approved      []string `json:"approved"`
	Primary       []string `json:"primary"`
	Accepted      []string `json:"accepted,omitempty"`
	ExitNodeInUse string   `json:"exit_node_in_use,omitempty"`
	// ExitNode is the one asked for (-exit-node; "" = none), in use or not.
	ExitNode string `json:"exit_node,omitempty"`
	Warning  string `json:"warning,omitempty"`
	// M6: LAN ingress prefixes this router offers (-lan-ingress).
	LANIngress []string `json:"lan_ingress,omitempty"`
	// M6: the exit node in use carries this node's IPv6 Internet too (NAT66,
	// Q27); false = IPv6 Internet stays blocked as in M5.
	ExitNodeV6 bool `json:"exit_node_v6,omitempty"`
	// M7 (stream F). SNAT: as subnet router, whether it masquerades its
	// routes (nil = not a router). Return: LAN prefixes installed to
	// answer sources that keep their real address (return_routes);
	// ReturnWarnings: those not installed and why (over a connected
	// network or another peer's route: those flows fail closed). Site:
	// destination prefixes of this router's site-to-site rules installed
	// (site_routes).
	SNAT           *bool    `json:"snat,omitempty"`
	Return         []string `json:"return,omitempty"`
	ReturnWarnings []string `json:"return_warnings,omitempty"`
	Site           []string `json:"site,omitempty"`
}

// StatusDNS is the internal resolver's state. Mode is dnscfg's
// (resolved, resolver-dir, none); Warning explains a partial setup (no
// systemd-resolved, another agent owns the suffix, fallback port).
type StatusDNS struct {
	Mode    string   `json:"mode"`
	Server  string   `json:"server"` // ip:port
	Domains []string `json:"domains"`
	Search  []string `json:"search,omitempty"` // M5: search domains applied to the OS (short names)
	Warning string   `json:"warning,omitempty"`
	// M6: the exit node every other query goes through ("" = the
	// system's DNS) and the split DNS domains forwarded through routers.
	ExitVia string             `json:"exit_via,omitempty"`
	Forward []StatusDNSForward `json:"forward,omitempty"`
}

// StatusDNSForward is one split DNS domain and the routers' resolvers it
// goes to (M6).
type StatusDNSForward struct {
	Domain string   `json:"domain"`
	Via    []string `json:"via"`
}

// StatusKey is the node's key state.
type StatusKey struct {
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Expired   bool       `json:"expired,omitempty"` // waiting for renew/reauth (403 key_expired)
}

// StatusPeer is one applied peer. Path and RTTMs are frozen in M3 F0:
// Path is "direct", "relay", "none" or "legacy" (pathsel.Kind); RTTMs is
// the last probe round trip in milliseconds, when known.
type StatusPeer struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	IP            string     `json:"ip"`
	Endpoint      string     `json:"endpoint,omitempty"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	Path          string     `json:"path"`
	RTTMs         *float64   `json:"rtt_ms,omitempty"`
	// ExitNode: approved, online and allowed by the ACL as this node's
	// exit node (relnet exit-node list).
	ExitNode bool `json:"exit_node,omitempty"`
}

// ReadStatus reads dir/status.json and reports whether its agent is still
// running. (nil, false, nil) if there is none.
func ReadStatus(dir string) (*Status, bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, statusFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, false, fmt.Errorf("%s: %w", filepath.Join(dir, statusFile), err)
	}
	return &s, alive(s.PID), nil
}

func writeStatus(dir string, s *Status) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(dir, statusFile, append(b, '\n'))
}

// alive reports whether process pid exists (possibly owned by someone else).
func alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

// signalProcess is replaced in tests.
var signalProcess = func(pid int, sig os.Signal) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Signal(sig)
}

// Down implements `relnet down` (P16): it stops the agent running on dir
// (SIGTERM, then waits for it to exit), which brings its interface down and
// keeps the node and its state. With leave it also deletes the node from
// the network and removes the local state. It reports what it did.
func Down(ctx context.Context, dir string, leave bool, httpClient *http.Client) (string, error) {
	msg := "not running"
	st, running, err := ReadStatus(dir)
	if err != nil {
		return "", err
	}
	if running {
		if err := signalProcess(st.PID, syscall.SIGTERM); err != nil {
			return "", fmt.Errorf("stopping pid %d: %w", st.PID, err)
		}
		// The agent removes status.json when it exits.
		for {
			cur, _, _ := ReadStatus(dir)
			if cur == nil || cur.PID != st.PID || !alive(st.PID) {
				break
			}
			select {
			case <-ctx.Done():
				return "", fmt.Errorf("pid %d did not stop: %w", st.PID, ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
		msg = "stopped"
	}
	if !leave {
		return msg, nil
	}
	s, err := LoadState(dir)
	if err != nil {
		return "", err
	}
	if s == nil {
		return msg + "; no node state to leave", nil
	}
	c := &cc.Client{BaseURL: s.ControlURL, Token: s.NodeKey, HTTP: httpClient}
	if err := c.Leave(ctx); err != nil && !isStatus(err, http.StatusUnauthorized) {
		return "", fmt.Errorf("leaving the network: %w", err)
	}
	if err := RemoveState(dir); err != nil {
		return "", err
	}
	return msg + "; node " + s.NodeID + " left the network", nil
}

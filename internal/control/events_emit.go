package control

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// Event types (EventType in api/openapi.yaml). Frozen in M2 F0, extended
// in M4 F0, M5 F0 and M5.1.
const (
	EventNetworkCreated  = "network.created"
	EventNetworkUpdated  = "network.updated"
	EventNetworkDeleted  = "network.deleted"
	EventNodeRegistered  = "node.registered"
	EventNodeUpdated     = "node.updated"
	EventNodeRemoved     = "node.removed"
	EventAccessCreated   = "access.created"
	EventAccessRevoked   = "access.revoked"
	EventAccessExpired   = "access.expired"
	EventAuthKeyCreated  = "auth_key.created"
	EventAuthKeyRevoked  = "auth_key.revoked"
	EventWebhookTest     = "webhook.test"
	EventWebhookDisabled = "webhook.disabled"

	// M4
	EventACLUpdated           = "acl.updated"             // {network_id, version, author}
	EventNodeKeyRotated       = "node.key_rotated"        // Node + previous_public_key
	EventNodeKeyExpired       = "node.key_expired"        // Node
	EventNodeKeyReuseDetected = "node.key_reuse_detected" // Node + kind + remote_ip
	EventAPITokenRotated      = "api_token.rotated"       // ApiToken
	EventUserCreated          = "user.created"            // User (server-level event)
	EventUserDeleted          = "user.deleted"            // User (server-level event)
	EventUserRoleChanged      = "user.role_changed"       // User + previous_role, previous_role_name, by (server-level event)
	EventUserPasswordChanged  = "user.password_changed"   // User + by, via (server-level event)
	// User + by: an admin made a link to set a new password (server-level event).
	EventUserPasswordResetCreated = "user.password_reset_created"
	EventUserTOTPEnabled          = "user.totp_enabled"  // User + by, via (server-level event)
	EventUserTOTPDisabled         = "user.totp_disabled" // User + by, via (server-level event)
	EventRoleCreated              = "role.created"       // Role + by (server-level event)
	EventRoleUpdated              = "role.updated"       // Role + by (server-level event)
	EventRoleDeleted              = "role.deleted"       // Role + by (server-level event)
	// M5.
	EventNodeRoutesChanged   = "node.routes_changed"   // {node, advertised, approved, primary, reason}
	EventUserUpdated         = "user.updated"          // {user, groups_added, groups_removed} (server-level event)
	EventServerLeaderChanged = "server.leader_changed" // {instance_id, epoch} (server-level event)
	// M5.1.
	EventNodeDisabled  = "node.disabled"   // Node (with disabled set)
	EventNodeEnabled   = "node.enabled"    // Node (disabled null)
	EventAPITokenReset = "api_token.reset" // {token, revoked} (server-level event; relnet control reset-admin-token)
	// M6 (api/openapi.yaml 0.8.0).
	EventAuthKeyRotated          = "auth_key.rotated"           // {old, new} AuthKey (no secret)
	EventAPITokenCreated         = "api_token.created"          // ApiToken (network-level for network tokens)
	EventAPITokenRevoked         = "api_token.revoked"          // ApiToken (network-level for network tokens)
	EventUserGroupsRefreshFailed = "user.groups_refresh_failed" // {user, error, failures} (server-level event)
	EventServerRelayLinkChanged  = "server.relay_link_changed"  // {a, b, up} (server-level event)
	// M8 (api/openapi.yaml 0.11.0).
	EventNodeUpdateRequested = "node.update_requested" // Node (update.target; by: user:<email> | token:<id> | auto)
	EventNodeUpdateFailed    = "node.update_failed"    // Node (update.error)
	EventNodeAgentUpdated    = "node.agent_updated"    // Node + previous_version
	// {version, previous_version, by}: from the panel (server-level event).
	EventServerUpdateRequested = "server.update_requested"
	// {enabled, by}: looking for new versions, on or off (server-level event).
	EventServerUpdateCheckChanged = "server.update_check_changed"
	EventAccessUpdated            = "access.updated" // Access (PATCH .../access/{id})
	// API 0.13.0 (api/openapi.yaml): AccessRequest + url (the panel's page,
	// null without a public URL).
	EventAccessRequestCreated   = "access_request.created"
	EventAccessRequestApproved  = "access_request.approved"
	EventAccessRequestDenied    = "access_request.denied"
	EventAccessRequestCancelled = "access_request.cancelled"
	EventAccessRequestExpired   = "access_request.expired"
)

// user.updated sources (data.source, M6).
const (
	GroupsSourceLogin   = "login"
	GroupsSourceRefresh = "refresh"
	GroupsSourceAdmin   = "admin"
)

// node.routes_changed reasons (data.reason, M5).
const (
	RoutesReasonAdvertised = "advertised"
	RoutesReasonApproved   = "approved"
	RoutesReasonFailover   = "failover"
)

// EventTypes lists every event type, in documentation order.
var EventTypes = []string{
	EventNetworkCreated, EventNetworkUpdated, EventNetworkDeleted,
	EventNodeRegistered, EventNodeUpdated, EventNodeRemoved,
	EventAccessCreated, EventAccessRevoked, EventAccessExpired,
	EventAuthKeyCreated, EventAuthKeyRevoked,
	EventWebhookTest, EventWebhookDisabled,
	EventACLUpdated, EventNodeKeyRotated, EventNodeKeyExpired, EventNodeKeyReuseDetected,
	EventAPITokenRotated, EventUserCreated, EventUserDeleted,
	EventNodeRoutesChanged, EventUserUpdated, EventServerLeaderChanged,
	EventNodeDisabled, EventNodeEnabled,
	EventAPITokenReset,
	EventAuthKeyRotated, EventAPITokenCreated, EventAPITokenRevoked,
	EventUserGroupsRefreshFailed, EventServerRelayLinkChanged,
	EventUserRoleChanged, EventUserPasswordChanged, EventUserPasswordResetCreated, EventUserTOTPEnabled, EventUserTOTPDisabled, EventRoleCreated, EventRoleUpdated, EventRoleDeleted,
	EventNodeUpdateRequested, EventNodeUpdateFailed, EventNodeAgentUpdated,
	EventAccessUpdated, EventServerUpdateRequested, EventServerUpdateCheckChanged,
	EventAccessRequestCreated, EventAccessRequestApproved, EventAccessRequestDenied, EventAccessRequestCancelled, EventAccessRequestExpired,
}

// Reasons of node.removed (data.reason).
const (
	ReasonDeleted       = "deleted"        // DELETE /v1/networks/{n}/nodes/{id}
	ReasonLeft          = "left"           // DELETE /v1/self
	ReasonExpired       = "expired"        // node TTL
	ReasonInactive      = "inactive"       // ephemeral node stopped polling
	ReasonAccessRevoked = "access_revoked" // its join key's grant was revoked
	ReasonAccessExpired = "access_expired" // its join key's grant expired
	ReasonUserDeleted   = "user_deleted"   // M4: its SSO owner was deleted
)

// nodeRemovedJSON is the data of node.removed: the node snapshot plus why.
type nodeRemovedJSON struct {
	nodeJSON
	Reason string `json:"reason"`
}

// emit appends an event to the outbox inside the transaction. data is a
// snapshot of the resource and must never contain secrets (tokens, keys,
// webhook secrets). netID is the network's public ID (nil = server-level
// event). For network.deleted, emit before deleting the network row (its pk
// is looked up to wake that network's event long-polls).
//
// An error is remembered and fails the transaction.
func (ch *txState) emit(netID *string, typ string, data any) {
	if ch.err != nil {
		return
	}
	b, err := json.Marshal(data)
	if err != nil {
		ch.err = err
		return
	}
	var network sql.NullString
	if netID != nil {
		network = sql.NullString{String: *netID, Valid: true}
		var pk int64
		err := ch.tx.QueryRowContext(ch.ctx, `SELECT pk FROM networks WHERE id = ?`, *netID).Scan(&pk)
		switch {
		case err == nil:
			ch.evNets[pk] = true
		case !errors.Is(err, sql.ErrNoRows):
			ch.err = err
			return
		}
	}
	// M5 (PROTOCOL-M5 "Transactions"): before the first event of the
	// transaction, take the events lock, so seq order is commit order (H6).
	if ch.events == 0 {
		if err := ch.s.lockEvents(ch.ctx, ch.tx); err != nil {
			ch.err = err
			return
		}
	}
	err = ch.tx.QueryRowContext(ch.ctx, `INSERT INTO events (id, network_id, type, data, created_at) VALUES (?, ?, ?, ?, ?)
		RETURNING seq`, newID("evt"), network, typ, string(b), ms(ch.s.now())).Scan(&ch.lastSeq)
	if err != nil {
		ch.err = err
		return
	}
	ch.events++
}

// emitNodeRemoved emits node.removed for n (snapshot taken before deletion)
// and notes its key for s.onNodesRemoved after commit.
func (ch *txState) emitNodeRemoved(n *nodeRow, reason string) {
	ch.emit(&n.NetworkID, EventNodeRemoved, nodeRemovedJSON{n.nodeJSON, reason})
	ch.noteRemoved(n.PublicKey)
}

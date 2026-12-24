package control

import (
	"context"
	"database/sql"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Inventory glue (M7, stream I; docs/PROTOCOL-M7.md "Inventario").
// Signatures frozen by the assertions in server.go; bodies are I's.

// Caps of what an agent reports (PROTOCOL-M7 §2.2), in bytes.
const (
	maxAgentVersion = 64
	maxAgentOS      = 128
)

// inventorySeen stores what n's agent says it runs (register, PATCH
// /v1/self): agent_version (≤ 64 bytes, printable) and os (≤ 128 bytes),
// trimmed and without control characters; nil fields leave the stored
// value. It never bumps the map nor emits an event (Q24) and is never used
// for permissions (Q26). n is refreshed (n.AgentVersion, n.OS,
// n.UpdateAvailable).
//
// A value that is empty once cleaned counts as not reported (the stored
// one stays). Nothing is written when nothing changes.
func (s *Server) inventorySeen(ctx context.Context, tx *sql.Tx, n *nodeRow, rep inventoryReport) error {
	ver, os := n.AgentVersion, n.OS
	if v := cleanReported(rep.AgentVersion, maxAgentVersion); v != nil {
		ver = v
	}
	if v := cleanReported(rep.OS, maxAgentOS); v != nil {
		os = v
	}
	if eqOpt(ver, n.AgentVersion) && eqOpt(os, n.OS) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET agent_version = ?, os = ? WHERE pk = ?`,
		optNull(ver), optNull(os), n.pk); err != nil {
		return err
	}
	n.AgentVersion, n.OS = ver, os
	n.UpdateAvailable = s.nodeUpdateAvailable(n)
	return nil
}

// nodeUpdateAvailable is Node.update_available: a newer release exists and
// the network wants to hear about it (auto_update off says nothing).
func (s *Server) nodeUpdateAvailable(n *nodeRow) bool {
	return n.netAutoUpdate != autoUpdateOff && s.updateAvailable(n.AgentVersion)
}

// cleanReported is a reported string without control or invalid
// characters, trimmed and cut to max bytes on a rune boundary; nil when
// absent or empty once cleaned.
func cleanReported(v *string, max int) *string {
	if v == nil {
		return nil
	}
	c := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError || !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return -1
		}
		return r
	}, *v)
	c = strings.TrimSpace(c)
	if len(c) > max {
		n := max
		for n > 0 && !utf8.RuneStart(c[n]) {
			n--
		}
		c = strings.TrimSpace(c[:n])
	}
	if c == "" {
		return nil
	}
	return &c
}

func eqOpt[T comparable](a, b *T) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func optNull(v *string) sql.NullString {
	if v == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: *v, Valid: true}
}

// managedBy is Node.managed_by (Q5): "user:<email>" of the SSO owner;
// else the created_by of the auth key the node registered with
// (user:<email> | token:<id>); nil for keys from before M7. Pure: reads
// only n (nodeCols joins auth_keys.created_by).
func managedBy(n *nodeRow) *string {
	src := n.Owner // "user:<email>" (scanNode)
	if src == nil {
		src = n.keyCreatedBy
	}
	if src == nil || *src == "" {
		return nil
	}
	v := *src
	return &v
}

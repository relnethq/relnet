// Package dnscfg points the operating system's resolver at the agent's DNS
// server for the mesh domains only (split DNS, Q1): Linux systemd-resolved
// per interface (resolvectl dns/domain/default-route, ~<domain> routing),
// macOS /etc/resolver/<domain> files marked "managed by relnet". It never
// rewrites /etc/resolv.conf or /etc/hosts. Without systemd-resolved on Linux
// it touches nothing (mode "none") and the agent warns.
//
// Frozen in M4 F0: only types here. New (dnscfg.go) belongs to stream O.
// dnscfg/fake records calls. M5 F0 added Settings.Search (stream N, N2;
// docs/PROTOCOL-M5.md "DNS"). M6 F0 added Settings.Default (stream D, D2;
// docs/PROTOCOL-M6.md "DNS": DNS through the exit node; F0: ignored).
package dnscfg

import (
	"context"
	"net/netip"

	"relnet/internal/execx"
)

// Modes (Configurator.Mode).
const (
	ModeResolved    = "resolved"     // Linux systemd-resolved, per interface
	ModeResolverDir = "resolver-dir" // macOS /etc/resolver/<domain>
	ModeNone        = "none"         // nothing configured (warned)
)

// Settings is what Set configures: queries for Domains ("mesh",
// "lab.mesh") go to Server (the agent's resolver on the mesh IP; port 53
// or the fallback port) through interface Iface.
type Settings struct {
	Iface   string
	Server  netip.AddrPort
	Domains []string
	// Search (M5, Q10) are search domains for short names ("db" →
	// "db.mesh"); empty = none, exactly the M4 behaviour. resolved: the
	// domain without "~" after a `resolvectl revert` (SP9: a domain-only
	// change leaves a stale stub resolv.conf); macOS: SearchDomains of a
	// scutil State key (SP9, pending on a real Mac).
	Search []string
	// Default (M6) sends every query to Server, not only Domains' (DNS
	// through the exit node, SP5): resolved "~." with default-route on
	// Iface; macOS the primary resolver through scutil. false = only
	// Domains, exactly M5. Domains still win by the longest match
	// (other networks' suffixes, split DNS).
	Default bool
}

// Configurator configures the OS resolver. Set replaces the previous
// settings; Clear undoes everything Set did and is idempotent.
type Configurator interface {
	Mode() string
	Set(ctx context.Context, s Settings) error
	Clear(ctx context.Context) error
}

// NewFunc is the frozen signature of New: r runs resolvectl; root is the
// filesystem root ("/"; tests pass t.TempDir()) for /etc/resolver and
// /etc/resolv.conf detection.
type NewFunc func(r execx.Runner, root string) (Configurator, error)

var _ NewFunc = New

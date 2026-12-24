package main

import (
	"bytes"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

func sp(s string) *string { return &s }

func TestINV_PrintNodes(t *testing.T) {
	seen := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	keyExp := time.Date(2027, 6, 14, 10, 0, 0, 0, time.UTC)
	past := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	nodes := []cc.Node{
		{Peer: cc.Peer{ID: "nod_1", Name: "db1", IP: "100.64.0.2", Tags: []string{"db"}, LastSeenAt: seen},
			AgentVersion: sp("v0.6.0"), OS: sp("linux/amd64 · Ubuntu 24.04.5 LTS · 6.8.0-45-generic"), UpdateAvailable: true,
			ManagedBy: sp("token:tok_abc"), KeyExpiresAt: &keyExp, KeyStatus: "active"},
		{Peer: cc.Peer{ID: "nod_2", Name: "old", IP: "100.64.0.3", LastSeenAt: seen, Ephemeral: true, ExpiresAt: &past},
			KeyExpiresAt: &past, KeyStatus: "expired", Disabled: &cc.NodeDisabled{Reason: "admin"}},
		{Peer: cc.Peer{ID: "nod_3", Name: "laptop", IP: "100.64.0.4", LastSeenAt: seen},
			AgentVersion: sp("dev+1a2b3c4"), OS: sp("darwin/arm64 · macOS 26.6.2 · 25.6.0"), ManagedBy: sp("user:bob@example.com")},
	}
	var b bytes.Buffer
	printNodes(&b, nodes)
	want := `ID     NAME    IP          TAGS  VERSION                    OS                                                   MANAGED BY            LAST SEEN             EXPIRES                           KEY EXPIRES                     STATE             UPDATE
nod_1  db1     100.64.0.2  db    v0.6.0 (update available)  linux/amd64 · Ubuntu 24.04.5 LTS · 6.8.0-45-generic  token:tok_abc         2026-12-16T10:00:00Z  -                                 2027-06-14T10:00:00Z            enabled           -
nod_2  old     100.64.0.3        -                          -                                                    -                     2026-12-16T10:00:00Z  2026-12-01T00:00:00Z (ephemeral)  2026-12-01T00:00:00Z (expired)  disabled (admin)  -
nod_3  laptop  100.64.0.4        dev+1a2b3c4                darwin/arm64 · macOS 26.6.2 · 25.6.0                 user:bob@example.com  2026-12-16T10:00:00Z  -                                 never                           enabled           -
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestINV_PrintVersionCheck(t *testing.T) {
	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, local string
		r           cc.Release
		want        string
	}{
		{"both behind", "v0.6.0", cc.Release{Enabled: true, Current: "v0.7.0", Latest: sp("v0.7.1"), URL: sp("https://x/releases/v0.7.1"),
			CheckedAt: &at, UpdateAvailable: true},
			"relnet:  v0.6.0 (update available)\ncontrol: v0.7.0 (update available)\nlatest:  v0.7.1 https://x/releases/v0.7.1\nchecked: 2026-12-16T10:00:00Z\n"},
		{"dev and current", "dev+1a2b3c4", cc.Release{Enabled: true, Current: "v0.7.1", Latest: sp("v0.7.1"), CheckedAt: &at},
			"relnet:  dev+1a2b3c4\ncontrol: v0.7.1\nlatest:  v0.7.1\nchecked: 2026-12-16T10:00:00Z\n"},
		{"not configured", "v0.7.0", cc.Release{Current: "v0.7.0", Error: sp("update check not configured (-update-check-url)")},
			"relnet:  v0.7.0\ncontrol: v0.7.0\nlatest:  unknown (update check not configured (-update-check-url))\n"},
		{"failing", "v0.7.0", cc.Release{Enabled: true, Current: "v0.7.0", Error: sp("no release published"), CheckedAt: &at},
			"relnet:  v0.7.0\ncontrol: v0.7.0\nlatest:  unknown\nchecked: 2026-12-16T10:00:00Z\nerror:   no release published\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var b bytes.Buffer
			printVersionCheck(&b, c.local, &c.r)
			if b.String() != c.want {
				t.Fatalf("got:\n%s\nwant:\n%s", b.String(), c.want)
			}
		})
	}
}

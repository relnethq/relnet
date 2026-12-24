package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
)

// Key rotation and expiry commands (stream K).

// durationFlag is a -key-* flag of network update: unset (absent from the
// PATCH), a duration ("90d", "12h") or "off" (null: never).
type durationFlag struct{ v cc.Nullable[string] }

func (f *durationFlag) String() string {
	switch {
	case !f.v.Set:
		return ""
	case f.v.Null:
		return "off"
	}
	return f.v.V
}

func (f *durationFlag) Set(s string) error {
	if s == "" {
		return fmt.Errorf("want a duration (e.g. 90d, 12h) or off")
	}
	if s == "off" {
		f.v = cc.Null[string]()
	} else {
		f.v = cc.Some(s)
	}
	return nil
}

func optDuration(p *string) string {
	if p == nil {
		return "off"
	}
	return *p
}

// relnet network update <name> [-key-rotation D|off] [-key-expiry D|off]
// [-human-key-expiry D|off] [-ipv6 on|off] (M6, server-scoped tokens)
func runNetworkUpdate(args []string) {
	fs := flag.NewFlagSet("network update", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	var rot, exp, human durationFlag
	fs.Var(&rot, "key-rotation", "rotate node keys this often (e.g. 90d), or off")
	fs.Var(&exp, "key-expiry", "machine keys expire this long after their last rotation, or off")
	fs.Var(&human, "human-key-expiry", "keys of nodes signed in by a person expire this long after their last rotation, or off")
	var ipv6 *bool
	fs.Func("ipv6", "on|off: IPv6 addresses inside the mesh (M6; server-scoped token)", onOff(&ipv6))
	autoUpdate := ""
	fs.Func("auto-update", "off|notify|auto: what to do when a newer signed release exists (M8)", func(s string) error {
		if s != "off" && s != "notify" && s != "auto" {
			return fmt.Errorf("must be off, notify or auto")
		}
		autoUpdate = s
		return nil
	})
	pos := parseInterleaved(fs, args)
	if len(pos) != 1 {
		fail(fmt.Errorf("usage: relnet network update <name> [-key-rotation D|off] [-key-expiry D|off] [-human-key-expiry D|off] [-ipv6 on|off] [-auto-update off|notify|auto]"))
	}
	req := cc.NetworkUpdate{KeyRotation: rot.v, KeyExpiry: exp.v, HumanKeyExpiry: human.v, IPv6: ipv6, AutoUpdate: autoUpdate}
	if !rot.v.Set && !exp.v.Set && !human.v.Set && ipv6 == nil && autoUpdate == "" {
		fail(fmt.Errorf("nothing to change: give -key-rotation, -key-expiry, -human-key-expiry, -ipv6 or -auto-update"))
	}
	n, err := c.UpdateNetwork(context.Background(), pos[0], req)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
		return
	}
	fmt.Printf("network %s: key rotation %s, key expiry %s, human key expiry %s\n",
		n.Name, optDuration(n.KeyRotation), optDuration(n.KeyExpiry), optDuration(n.HumanKeyExpiry))
	if n.AutoUpdate != "" {
		fmt.Printf("network %s: agent updates %s\n", n.Name, n.AutoUpdate)
	}
	if n.IPv6 != nil && n.IPv6.Enabled && n.IPv6.Prefix != nil {
		fmt.Printf("network %s: IPv6 %s\n", n.Name, *n.IPv6.Prefix)
	}
}

// nodeFlags parses -network NET <id|name> and resolves a name to its ID.
func nodeFlags(cmd string, args []string) (*cc.Client, *bool, string, string) {
	fs := flag.NewFlagSet("nodes "+cmd, flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	pos := parseInterleaved(fs, args)
	requireNetwork(c, network)
	if len(pos) != 1 {
		fail(fmt.Errorf("usage: relnet nodes %s -network NET <id|name>", cmd))
	}
	id := pos[0]
	nodes, err := c.ListNodes(context.Background(), *network)
	if err != nil {
		fail(err)
	}
	found := false
	for _, n := range nodes {
		if n.ID == id || n.Name == id {
			id, found = n.ID, true
			break
		}
	}
	if !found {
		fail(fmt.Errorf("no node %q in network %s", pos[0], *network))
	}
	return c, asJSON, *network, id
}

// relnet nodes rotate -network NET <id|name>
func runNodesRotate(args []string) {
	c, asJSON, network, id := nodeFlags("rotate", args)
	n, err := c.RotateNode(context.Background(), network, id)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
		return
	}
	fmt.Printf("asked node %s (%s) to rotate its keys: it does so with its next netmap\n", n.ID, n.Name)
}

// relnet nodes renew -network NET <id|name>
func runNodesRenew(args []string) {
	c, asJSON, network, id := nodeFlags("renew", args)
	n, err := c.RenewNode(context.Background(), network, id)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
		return
	}
	until := "never expires"
	if n.KeyExpiresAt != nil {
		until = "key valid until " + n.KeyExpiresAt.Format(time.RFC3339)
	}
	fmt.Printf("renewed node %s (%s): %s\n", n.ID, n.Name, until)
}

// relnet token rotate <id> [-grace 1h]
func runToken(args []string) {
	if len(args) > 0 && (args[0] == "list" || args[0] == "create" || args[0] == "revoke") {
		runTokenM6(args) // M6, token.go (K)
		return
	}
	if len(args) == 0 || args[0] != "rotate" {
		fail(fmt.Errorf("usage: relnet token rotate <id> [-grace 1h]"))
	}
	fs := flag.NewFlagSet("token rotate", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	grace := fs.String("grace", "", "how long the old secret keeps working (server default 1h, at most 7d)")
	pos := parseInterleaved(fs, args[1:])
	if len(pos) != 1 {
		fail(fmt.Errorf("usage: relnet token rotate <id> [-grace 1h]"))
	}
	t, err := c.RotateAPIToken(context.Background(), pos[0], *grace)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(t)
		return
	}
	g := *grace
	if g == "" {
		g = "1h"
	}
	fmt.Fprintf(os.Stderr, "rotated API token %s; the old secret works for %s more\n", t.ID, g)
	fmt.Println(t.Token)
}

// printStatusKey prints relnet status's key block.
func printStatusKey(s *agent.StatusKey) {
	if s == nil {
		return
	}
	rotated := "never"
	if s.RotatedAt != nil {
		rotated = s.RotatedAt.Format(time.RFC3339)
	}
	expires := "never"
	if s.ExpiresAt != nil {
		expires = s.ExpiresAt.Format(time.RFC3339)
	}
	if s.Expired {
		expires += " (EXPIRED: relnet nodes renew)"
	}
	fmt.Printf("key      rotated %s, expires %s\n", rotated, expires)
}

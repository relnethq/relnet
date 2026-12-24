package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	cc "relnet/internal/controlclient"
)

// runNodesUpdate is `relnet nodes update -network NET <id|name> [-name NEW]
// [-tags t1,t2 | -tags ""]`.
//
// M8 (stream R, R3): also `[-version vX.Y.Z|latest | -cancel]`, the agent's
// update (cc.RequestUpdate, cc.CancelUpdate); they exclude -name and -tags.
func runNodesUpdate(args []string) {
	fs := flag.NewFlagSet("nodes update", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	name := fs.String("name", "", "new name (no auto-suffix: fails if taken)")
	tags := fs.String("tags", "", `comma-separated tags, replacing the current ones ("" clears them)`)
	version := fs.String("version", "", "order the agent to update to this signed release (vX.Y.Z, or latest); an older one only when named")
	cancel := fs.Bool("cancel", false, "cancel the agent's update")
	pos := parseInterleaved(fs, args)
	requireNetwork(c, network)
	if len(pos) != 1 {
		fail(fmt.Errorf("usage: relnet nodes update -network NET <id|name> [-name NEW] [-tags t1,t2] | -version vX.Y.Z|latest | -cancel"))
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["version"] || *cancel {
		if set["name"] || set["tags"] || set["version"] && *cancel {
			fail(fmt.Errorf("-version and -cancel go alone: they are about the agent's version, not the node's name or tags"))
		}
		if err := nodeAgentUpdate(os.Stdout, os.Stderr, c, *network, pos[0], *version, *cancel, *asJSON); err != nil {
			fail(err)
		}
		return
	}
	var req cc.NodeUpdate
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "name":
			req.Name = name
		case "tags":
			t := []string{}
			for _, s := range strings.Split(*tags, ",") {
				if s = strings.TrimSpace(s); s != "" {
					t = append(t, s)
				}
			}
			req.Tags = &t
		}
	})
	if req.Name == nil && req.Tags == nil {
		fail(fmt.Errorf("nothing to change: pass -name and/or -tags"))
	}
	ctx := context.Background()
	id := pos[0]
	if !strings.HasPrefix(id, "node_") {
		nodes, err := c.ListNodes(ctx, *network)
		if err != nil {
			fail(err)
		}
		id = ""
		for _, n := range nodes {
			if n.Name == pos[0] {
				id = n.ID
			}
		}
		if id == "" {
			fail(fmt.Errorf("no node named %q in network %s", pos[0], *network))
		}
	}
	n, err := c.UpdateNode(ctx, *network, id, req)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
		return
	}
	fmt.Fprintf(os.Stderr, "node %s: name %s, tags [%s]\n", n.ID, n.Name, strings.Join(n.Tags, ","))
}

// nodeAgentUpdate orders the agent of node ref (ID or name) to update to
// version ("latest" = the newest verified release), or cancels it.
func nodeAgentUpdate(out, msg io.Writer, c *cc.Client, network, ref, version string, cancel, asJSON bool) error {
	ctx := context.Background()
	if cancel {
		if err := c.CancelUpdate(ctx, network, ref); err != nil {
			return err
		}
		fmt.Fprintf(msg, "node %s: update cancelled\n", ref)
		return nil
	}
	switch version {
	case "":
		return errors.New("-version: want vX.Y.Z or latest")
	case "latest":
		version = ""
	}
	n, err := c.RequestUpdate(ctx, network, ref, cc.NodeUpdateRequest{Version: version})
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(n)
	}
	fmt.Fprintf(msg, "node %s: update %s\n", n.Name, updateText(n))
	return nil
}

// updateText is a node's agent update in one cell: its state and target
// and, for a failed one, why; without one, why a newer release cannot be
// installed from here; "-" otherwise.
func updateText(n *cc.Node) string {
	u := n.Update
	if u.State == "" || u.State == cc.UpdateNone {
		if n.UpdateAvailable && n.UpdateBlocked != nil {
			return "blocked: " + *n.UpdateBlocked
		}
		return "-"
	}
	out := u.State
	if u.Target != nil {
		out += " " + *u.Target
	}
	if u.State == cc.UpdateFailed && u.Error != nil {
		out += " (" + *u.Error + ")"
	}
	return out
}

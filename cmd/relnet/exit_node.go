package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"relnet/internal/agent"
)

// exitNodeInfo is one exit node of relnet exit-node list (-json).
type exitNodeInfo struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Path   string `json:"path,omitempty"` // as in relnet status; "" = not offered now
	Online bool   `json:"online"`
	InUse  bool   `json:"in_use"`
}

// runExitNode is `relnet exit-node list`: the exit nodes this machine may
// use, from the local agent's status.
func runExitNode(args []string) {
	if len(args) == 0 || args[0] != "list" {
		fmt.Fprintln(os.Stderr, "usage: relnet exit-node list [-iface NAME] [-state-dir DIR] [-json]\n(choose one with relnet set -exit-node NAME|off)")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("exit-node list", flag.ExitOnError)
	dir := stateDirFlags(fs)
	asJSON := fs.Bool("json", false, "print raw JSON")
	_ = fs.Parse(args[1:])
	st, running, err := agent.ReadStatus(dir())
	if err != nil {
		log.Fatalf("relnet exit-node list: %v%s", err, sudoHint(err))
	}
	if !running {
		log.Fatal("relnet exit-node list: relnet is not running on this machine")
	}
	list := exitNodes(st)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return
	}
	writeExitNodes(os.Stdout, st, list)
}

// exitNodes lists the peers offered as exit nodes (the control server only
// offers those approved, online and allowed by the policy), plus the one
// asked for with -exit-node when it is not among them.
func exitNodes(st *agent.Status) []exitNodeInfo {
	out := []exitNodeInfo{}
	want, using := "", ""
	if st.Routes != nil {
		want, using = st.Routes.ExitNode, st.Routes.ExitNodeInUse
	}
	for _, p := range st.Peers {
		if want != "" && (p.Name == want || p.IP == want || p.ID == want) && p.ExitNode {
			want = ""
		}
		if p.ExitNode {
			out = append(out, exitNodeInfo{Name: p.Name, IP: p.IP, Path: p.Path, Online: true, InUse: using != "" && (p.Name == using || p.IP == using)})
		}
	}
	if want != "" {
		out = append(out, exitNodeInfo{Name: want})
	}
	return out
}

func writeExitNodes(w io.Writer, st *agent.Status, list []exitNodeInfo) {
	usable, using := 0, false
	if len(list) > 0 {
		fmt.Fprintf(w, "%-20s %-15s %-6s %s\n", "EXIT NODE", "IP", "PATH", "STATUS")
	}
	for _, e := range list {
		state := "online"
		switch {
		case e.InUse:
			state, using = "online, in use", true
		case !e.Online:
			state = "chosen, but not available"
		}
		if e.Online {
			usable++
		}
		dash := func(s string) string {
			if s == "" {
				return "-"
			}
			return s
		}
		fmt.Fprintf(w, "%-20s %-15s %-6s %s\n", e.Name, dash(e.IP), dash(e.Path), state)
	}
	if len(list) > 0 {
		fmt.Fprintln(w)
	}
	if st.Disabled != nil {
		fmt.Fprintln(w, "This machine is disabled: it sees no other machine until an admin enables it.")
		return
	}
	if usable == 0 {
		fmt.Fprint(w, `There is no exit node this machine may use now. A machine shows here when:
  1. it offers itself, on that machine:  sudo relnet set -advertise-exit-node
  2. an admin approves it, in the panel (Routes) or with relnet routes approve
  3. the policy lets this machine use it (a rule with dst autogroup:internet)
  4. it is online
`)
		return
	}
	if using {
		fmt.Fprintln(w, "Stop using it:  sudo relnet set -exit-node off")
	} else {
		fmt.Fprintln(w, "Use one:  sudo relnet set -exit-node NAME")
	}
}

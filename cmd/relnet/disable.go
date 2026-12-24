package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	cc "relnet/internal/controlclient"
)

// M5.1: disabled nodes (docs/PROTOCOL-M51.md). An ACL change that takes
// people with nodes out of members answers 409 members_have_nodes; the
// CLI shows who and which nodes, asks, and repeats it with
// ?disable_nodes=true.

// countNodes is how many nodes ms lists.
func countNodes(ms []cc.MemberNodes) int {
	n := 0
	for _, m := range ms {
		n += len(m.Nodes)
	}
	return n
}

// printNodesToDisable writes, per person, the nodes an ACL change
// disables.
func printNodesToDisable(w io.Writer, ms []cc.MemberNodes) {
	for _, m := range ms {
		names := make([]string, 0, len(m.Nodes))
		for _, n := range m.Nodes {
			names = append(names, fmt.Sprintf("%s (%s)", n.Name, n.ID))
		}
		fmt.Fprintf(w, "%d node(s) of %s will be disabled (no longer in the ACL's members): %s\n",
			len(m.Nodes), m.User, strings.Join(names, ", "))
	}
}

// nodeIDs are the IDs of the nodes ms lists.
func nodeIDs(ms []cc.MemberNodes) []string {
	var out []string
	for _, m := range ms {
		for _, n := range m.Nodes {
			out = append(out, n.ID)
		}
	}
	return out
}

// withDisableConfirm runs apply(false); when the server answers 409
// members_have_nodes it prints the list to w and runs apply(true) if
// confirmed: yes (-yes), every listed node already in confirmed (the
// preview the person said yes to), or ask answering yes. ask nil = no
// terminal to ask on: it fails with the list.
func withDisableConfirm(w io.Writer, yes bool, confirmed []string, ask func(question string) bool, apply func(disable bool) error) error {
	err := apply(false)
	var ae *cc.Error
	if !errors.As(err, &ae) || ae.Code != "members_have_nodes" {
		return err
	}
	ids := nodeIDs(ae.NodesToDisable)
	known := len(ids) > 0
	for _, id := range ids {
		known = known && slices.Contains(confirmed, id)
	}
	if !known {
		printNodesToDisable(w, ae.NodesToDisable)
	}
	if !yes && !known {
		n := countNodes(ae.NodesToDisable)
		if ask == nil {
			return fmt.Errorf("not applied: it would disable %d node(s); run again with -yes to apply it and disable them", n)
		}
		if !ask(fmt.Sprintf("apply it and disable these %d node(s)?", n)) {
			return errors.New("not applied")
		}
	}
	return apply(true)
}

// ttyAsk asks on the terminal; nil when stdin is not one (or carries the
// document: file "-").
func ttyAsk(file string) func(string) bool {
	if file == "-" {
		return nil
	}
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return nil
	}
	return func(q string) bool {
		fmt.Fprintf(os.Stderr, "%s [y/N] ", q)
		var answer string
		_, _ = fmt.Fscanln(os.Stdin, &answer)
		return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
	}
}

// disabledText describes Node.disabled for people ("" when enabled).
func disabledText(d *cc.NodeDisabled) string {
	if d == nil {
		return ""
	}
	why := map[string]string{
		"member_removed":    "its owner was removed from the ACL's members",
		"idp_group_removed": "its owner left an identity provider group",
		"admin":             "by an admin",
	}[d.Reason]
	if why == "" {
		why = d.Reason
	}
	by := ""
	if d.By != "" {
		by = ", " + d.By
	}
	return fmt.Sprintf("disabled since %s: %s (%s%s)", d.At.Local().Format(time.DateTime), why, d.Reason, by)
}

// relnet nodes disable -network NET <id|name>
func runNodesDisable(args []string) {
	c, asJSON, network, id := nodeFlags("disable", args)
	n, err := c.DisableNode(context.Background(), network, id)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
		return
	}
	fmt.Printf("node %s (%s) %s; it stays registered (relnet nodes enable)\n", n.ID, n.Name, disabledText(n.Disabled))
}

// relnet nodes enable -network NET <id|name>
func runNodesEnable(args []string) {
	c, asJSON, network, id := nodeFlags("enable", args)
	n, err := c.EnableNode(context.Background(), network, id)
	var ae *cc.Error
	if errors.As(err, &ae) && ae.Code == "not_member" {
		fail(fmt.Errorf("%s (add the owner back to the ACL's members first)", ae.Detail))
	}
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(n)
		return
	}
	fmt.Printf("node %s (%s) enabled\n", n.ID, n.Name)
}

// nodeState is the STATE column of relnet nodes list: enabled, or
// disabled (<reason>) (M5.1).
func nodeState(n *cc.Node) string {
	if n.Disabled == nil {
		return "enabled"
	}
	return "disabled (" + n.Disabled.Reason + ")"
}

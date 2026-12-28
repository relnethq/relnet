package fwd

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"relnet/internal/execx"
)

// Other firewalls (Docker, ufw) set the policy of iptables' FORWARD chain to
// DROP, and an accept in relnet's own nftables tables does not override a
// drop in another one: a router on a Docker host forwarded nothing. So while
// forwarding is on, a chain of our own, "relnet-<ifname>", first in FORWARD,
// accepts what enters or leaves by the mesh interface (and the 4via6
// translator's). It opens nothing in relnet: the filter, which is there
// before forwarding goes on, still drops what the rules do not allow.
//
// It is there even if nothing drops yet: Docker may start after relnet, and
// it keeps the rules it finds in FORWARD.

// hasTool reports whether a command is installed. A variable for tests.
var hasTool = func(name string) bool { _, err := exec.LookPath(name); return err == nil }

func fwChain(ifname string) string { return "relnet-" + ifname }

// syncFirewall loads the chain of the families being forwarded. Without
// iptables there is nothing to do. A failure does not stop the router, which
// works if no other firewall drops: Warning tells it.
func (f *forwarder) syncFirewall(ctx context.Context) {
	var errs []error
	if err := f.firewallOn(ctx, "iptables"); err != nil {
		errs = append(errs, err)
	} else {
		f.fw4 = hasTool("iptables")
	}
	if f.v6 || f.fwd6Via {
		if err := f.firewallOn(ctx, "ip6tables"); err != nil {
			errs = append(errs, err)
		} else {
			f.fw6 = hasTool("ip6tables")
		}
	} else if f.fw6 {
		if err := f.firewallOff(ctx, "ip6tables"); err != nil {
			errs = append(errs, err)
		} else {
			f.fw6 = false
		}
	}
	f.warning = ""
	if err := errors.Join(errs...); err != nil {
		f.warning = fmt.Sprintf("if another firewall (Docker, ufw) drops forwarded packets, this router will not work: %v", err)
	}
}

// Warning is what the last Up or SetVia could not do and may matter ("" =
// nothing).
func (f *forwarder) Warning() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.warning
}

// firewallOn loads the chain in one transaction, replacing the one a crashed
// run left, and jumps to it from the top of FORWARD.
func (f *forwarder) firewallOn(ctx context.Context, tool string) error {
	if !hasTool(tool) {
		return nil
	}
	chain := fwChain(f.ifname)
	var b strings.Builder
	fmt.Fprintf(&b, "*filter\n:%s - [0:0]\n", chain)
	for _, i := range []string{f.ifname, f.via} {
		if i != "" {
			fmt.Fprintf(&b, "-A %s -i %s -j ACCEPT\n-A %s -o %s -j ACCEPT\n", chain, i, chain, i)
		}
	}
	b.WriteString("COMMIT\n")
	if _, err := f.x.RunInput(ctx, []byte(b.String()), tool+"-restore", "-w", "5", "--noflush"); err != nil {
		return fmt.Errorf("fwd: %s: %w", tool, err)
	}
	if _, err := f.x.Run(ctx, tool, "-w", "5", "-C", "FORWARD", "-j", chain); err == nil {
		return nil // already there
	}
	if _, err := f.x.Run(ctx, tool, "-w", "5", "-I", "FORWARD", "1", "-j", chain); err != nil {
		dropFirewallChain(ctx, f.x, tool, chain)
		return fmt.Errorf("fwd: %s: %w", tool, err)
	}
	return nil
}

func dropFirewallChain(ctx context.Context, x execx.Runner, tool, chain string) {
	_, _ = x.Run(ctx, tool, "-w", "5", "-F", chain)
	_, _ = x.Run(ctx, tool, "-w", "5", "-X", chain)
}

// firewallOff removes the jump and the chain. Somebody may have flushed them
// already: what counts is that the chain is gone.
func (f *forwarder) firewallOff(ctx context.Context, tool string) error {
	chain := fwChain(f.ifname)
	_, _ = f.x.Run(ctx, tool, "-w", "5", "-D", "FORWARD", "-j", chain)
	dropFirewallChain(ctx, f.x, tool, chain)
	if _, err := f.x.Run(ctx, tool, "-w", "5", "-S", chain); err == nil {
		return fmt.Errorf("fwd: %s: chain %s could not be removed", tool, chain)
	}
	return nil
}

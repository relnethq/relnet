package agent

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"relnet/internal/execx"
	"relnet/internal/fwd"
)

// osForwarder is the forwarder of a macOS subnet router or exit node (M6,
// stream X; docs/PROTOCOL-M6.md "Router en macOS"): net.inet.ip.forwarding
// and NAT in pf's anchor com.apple/relnet (fwd_darwin.go). The filter is
// the userspace engine (macOS is always the userspace backend). The uplink
// follows the default route (rebind_glue.go, routerUplink). Beta (Q17).
func osForwarder() (fwd.Forwarder, error) { return fwd.New(execx.New()), nil }

func init() { routerSleeps = pmsetSleeps }

// pmsetSleeps reports whether this Mac may go to sleep on its own (Q17:
// a sleeping router cuts its LAN off the mesh).
func pmsetSleeps(ctx context.Context) (string, bool, error) {
	out, err := execx.New().Run(ctx, "pmset", "-g")
	if err != nil {
		return "", false, err
	}
	return parsePmsetSleep(string(out))
}

// parsePmsetSleep reads the system sleep timer of `pmset -g` (" sleep  10
// (...)"; 0 = never). The display and disk timers do not count.
func parsePmsetSleep(out string) (string, bool, error) {
	for line := range strings.SplitSeq(out, "\n") {
		fs := strings.Fields(line)
		if len(fs) < 2 || fs[0] != "sleep" {
			continue
		}
		n, err := strconv.Atoi(fs[1])
		if err != nil {
			return "", false, fmt.Errorf("pmset: sleep %q", fs[1])
		}
		if n == 0 {
			return "", false, nil
		}
		return fmt.Sprintf("system sleep after %d min idle", n), true, nil
	}
	return "", false, fmt.Errorf("pmset: no sleep setting")
}

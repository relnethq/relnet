package control_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// TestACLApplyCostDense measures what applying an ACL change costs the
// control server in a large network (< 200 ms of CPU): the
// dense SP6 network (1000 nodes, 2 of 50 tags each, 1000 tag→tag rules),
// PUT /acl, then every node's map (what the bump's long-polls build) and
// the relay's visibility. Opt-in: RELNET_ACL_COST=1 (it registers 1000
// nodes).
func TestACLApplyCostDense(t *testing.T) {
	if os.Getenv("RELNET_ACL_COST") == "" {
		t.Skip("set RELNET_ACL_COST=1 to measure")
	}
	const nNodes, nTags, nRules = 1000, 50, 1000
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "big", Policy: "grants"}))
	keys := map[string]string{}
	var pks []int64
	for i := range nNodes {
		tags := []string{fmt.Sprintf("t%d", i%nTags), fmt.Sprintf("t%d", (i/nTags+i)%nTags)}
		k := strings.Join(tags, ",")
		if keys[k] == "" {
			keys[k] = must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "big", cc.AuthKeyCreate{Reusable: true, Tags: tags})).Key
		}
		r := must[*cc.RegisterResponse](t)(e.client(keys[k]).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: fmt.Sprintf("n%d", i)}))
		pks = append(pks, must[int64](t)(e.srv.NodePK(ctx, r.Node.ID)))
	}
	doc := func(shift int) []byte {
		var rules []string
		for i := range nRules {
			rules = append(rules, fmt.Sprintf(`{"id": "r%d", "src": ["tag:t%d"], "dst": ["tag:t%d"], "ports": [%d]}`,
				i, i%nTags, (i*7+3+shift)%nTags, 1000+i))
		}
		return []byte(`{"rules": [` + strings.Join(rules, ",") + `], "tests": [{"from": "tag:t0", "to": "tag:t` + fmt.Sprint((3+shift)%nTags) + `", "port": 1000, "expect": "allow"}]}`)
	}
	bump := func() (time.Duration, int) {
		start, size := cpuTime(), 0
		for _, pk := range pks {
			b, err := e.srv.NetMapJSON(ctx, pk)
			if err != nil {
				t.Fatal(err)
			}
			size += len(b)
		}
		if _, err := e.srv.VisibleTo(ctx, "big"); err != nil {
			t.Fatal(err)
		}
		return cpuTime() - start, size
	}
	put := func(shift int) time.Duration {
		start := cpuTime()
		if _, err := e.admin.Do(ctx, "PUT", "/v1/networks/big/acl", rawJSON(string(doc(shift))), nil, nil); err != nil {
			t.Fatal(err)
		}
		return cpuTime() - start
	}
	put(0)
	bump() // warm caches and the SQLite page cache
	for round := 1; round <= 3; round++ {
		p := put(round)
		b, size := bump()
		t.Logf("round %d: PUT %s CPU, 1000 maps + relay %s CPU (%.1f MB of JSON), total %s",
			round, p.Round(time.Millisecond), b.Round(time.Millisecond), float64(size)/1e6, (p + b).Round(time.Millisecond))
	}
}

// cpuTime is the process's user+system CPU time.
func cpuTime() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

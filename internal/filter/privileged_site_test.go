//go:build privileged && linux

package filter_test

// M7 F0 spike SP4: nft sets with concatenated intervals
// (ip saddr . ip daddr . th dport with prefixes on both sides), the shape
// the site-to-site LAN → mesh chain needs (filter/lan.go today matches
// daddr = one node IP). Self-contained: plain nft, no relnet filter types.
//
//	scripts/dev-linux.sh go test -tags privileged -run TestPrivilegedSiteSpike -v ./internal/filter/
//
// or, per distro, a test binary built with GOOS=linux in a privileged
// container with nftables installed.
//
// It checks (1) atomic load of a table with the interval set, (2) correct
// match with real packets (a dummy interface in the test's netns, counters
// per verdict), (3) nft get element, (4) load time of 1000 interval
// elements and of plan B (one rule per pair, 1000 rules), (5) cleanup.

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const siteTable = "relnet_sp4"

func nftRun(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("nft", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func sh(t *testing.T, s string) {
	t.Helper()
	if out, err := exec.Command("sh", "-c", s).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", s, err, out)
	}
}

func siteCleanup(t *testing.T) {
	nftRun(t, "", "delete", "table", "inet", siteTable)
	exec.Command("ip", "link", "del", "sp4dm").Run()
}

func TestPrivilegedSiteSpike(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nft")
	}
	ver, _ := nftRun(t, "", "--version")
	uname, _ := exec.Command("uname", "-r").Output()
	t.Logf("nft: %s; kernel: %s", strings.TrimSpace(ver), strings.TrimSpace(string(uname)))
	siteCleanup(t)
	t.Cleanup(func() { siteCleanup(t) })

	// Office A 10.1.0.0/24 (only 10.1.0.0/25 allowed) → office B 10.2.0.0/24:443,
	// plus a single host pair (printer 10.1.0.200/32 → 10.2.0.9/32 :514).
	// Counters: "hit" when the set matches, "miss" otherwise (output hook,
	// so locally sent UDP is enough; the dummy device swallows it).
	rules := `
table inet ` + siteTable + ` {
	set site {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval
		elements = { 10.1.0.0/25 . 10.2.0.0/24 . 443,
		             10.1.0.200/32 . 10.2.0.9/32 . 514 }
	}
	chain out {
		type filter hook output priority 0; policy accept;
		oifname "sp4dm" ip saddr . ip daddr . th dport @site counter name hit accept
		oifname "sp4dm" counter name miss
	}
	counter hit {}
	counter miss {}
}
`
	start := time.Now()
	if out, err := nftRun(t, rules, "-f", "-"); err != nil {
		t.Fatalf("atomic load of the interval set: %v\n%s", err, out)
	}
	t.Logf("load (2 elements): %v", time.Since(start))

	sh(t, "ip link add sp4dm type dummy && ip link set sp4dm up && "+
		"ip addr add 10.1.0.7/24 dev sp4dm && ip addr add 10.1.0.130/24 dev sp4dm && "+
		"ip addr add 10.1.0.200/24 dev sp4dm && ip route add 10.2.0.0/16 dev sp4dm")

	cases := []struct {
		src, dst string
		port     int
		hit      bool
	}{
		{"10.1.0.7", "10.2.0.5", 443, true},     // inside both prefixes
		{"10.1.0.7", "10.2.0.254", 443, true},   // last host of B
		{"10.1.0.7", "10.2.0.5", 22, false},     // wrong port
		{"10.1.0.130", "10.2.0.5", 443, false},  // src outside 10.1.0.0/25
		{"10.1.0.7", "10.2.1.5", 443, false},    // dst outside 10.2.0.0/24
		{"10.1.0.200", "10.2.0.9", 514, true},   // /32 . /32 pair
		{"10.1.0.200", "10.2.0.10", 514, false}, // /32 dst, neighbour
		{"10.1.0.200", "10.2.0.9", 443, false},  // port of the other element
	}
	for _, c := range cases {
		before := counters(t)
		sendUDP(t, c.src, c.dst, c.port)
		after := counters(t)
		gotHit := after[0] > before[0]
		gotMiss := after[1] > before[1]
		if gotHit != c.hit || gotMiss == c.hit {
			t.Errorf("%s → %s:%d: hit=%v miss=%v, want hit=%v", c.src, c.dst, c.port, gotHit, gotMiss, c.hit)
		}
	}

	// nft get element with a point inside an interval.
	if out, err := nftRun(t, "", "get", "element", "inet", siteTable, "site", "{ 10.1.0.7 . 10.2.0.5 . 443 }"); err != nil {
		t.Logf("nft get element (inside): not supported/failed: %v: %s", err, strings.TrimSpace(out))
	} else {
		t.Logf("nft get element (inside): %s", oneLine(out))
	}
	if out, err := nftRun(t, "", "get", "element", "inet", siteTable, "site", "{ 10.1.0.130 . 10.2.0.5 . 443 }"); err == nil {
		t.Errorf("nft get element (outside) found something: %s", oneLine(out))
	}

	// Atomic replace of the set contents (what Set(rules) will do), then
	// a deleted element stops matching.
	repl := "flush set inet " + siteTable + " site\nadd element inet " + siteTable + " site { 10.1.0.200/32 . 10.2.0.9/32 . 514 }\n"
	if out, err := nftRun(t, repl, "-f", "-"); err != nil {
		t.Fatalf("atomic flush+add: %v\n%s", err, out)
	}
	before := counters(t)
	sendUDP(t, "10.1.0.7", "10.2.0.5", 443)
	if after := counters(t); after[0] != before[0] {
		t.Errorf("removed element still matches")
	}

	// Load cost: 1000 interval elements (one set, one rule) vs plan B (1000 rules).
	var set, planB strings.Builder
	fmt.Fprintf(&set, "table inet %s_n {\n set site {\n  type ipv4_addr . ipv4_addr . inet_service\n  flags interval\n  elements = { ", siteTable)
	fmt.Fprintf(&planB, "table inet %s_b {\n chain out {\n  type filter hook output priority 0; policy accept;\n", siteTable)
	for i := 0; i < 1000; i++ {
		src := fmt.Sprintf("10.%d.%d.0/24", 10+i/250, i%250)
		dst := fmt.Sprintf("10.%d.%d.0/24", 100+i/250, i%250)
		if i > 0 {
			set.WriteString(",\n")
		}
		fmt.Fprintf(&set, "%s . %s . %d", src, dst, 1+i%1000)
		fmt.Fprintf(&planB, "  ip saddr %s ip daddr %s th dport %d accept\n", src, dst, 1+i%1000)
	}
	set.WriteString(" }\n }\n chain out {\n  type filter hook output priority 0; policy accept;\n  ip saddr . ip daddr . th dport @site accept\n }\n}\n")
	planB.WriteString(" }\n}\n")
	for _, l := range []struct{ name, tbl, text string }{
		{"interval set, 1000 elements", siteTable + "_n", set.String()},
		{"plan B, 1000 rules", siteTable + "_b", planB.String()},
	} {
		best := time.Duration(1 << 62)
		for r := 0; r < 5; r++ {
			nftRun(t, "", "delete", "table", "inet", l.tbl)
			s := time.Now()
			if out, err := nftRun(t, l.text, "-f", "-"); err != nil {
				t.Fatalf("%s: %v\n%s", l.name, err, out)
			}
			if d := time.Since(s); d < best {
				best = d
			}
		}
		nftRun(t, "", "delete", "table", "inet", l.tbl)
		t.Logf("load %s: best of 5 = %v", l.name, best)
		if best > 50*time.Millisecond {
			t.Errorf("%s: load %v > 50 ms", l.name, best)
		}
	}

	siteCleanup(t)
	if out, _ := nftRun(t, "", "list", "tables"); strings.Contains(out, siteTable) {
		t.Errorf("tables left behind: %s", out)
	}
}

func sendUDP(t *testing.T, src, dst string, port int) {
	t.Helper()
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(src)}, &net.UDPAddr{IP: net.ParseIP(dst), Port: port})
	if err != nil {
		t.Fatalf("dial %s → %s:%d: %v", src, dst, port, err)
	}
	defer c.Close()
	c.Write([]byte("sp4"))
}

var counterRe = regexp.MustCompile(`counter (hit|miss) \{\s*packets (\d+)`)

func counters(t *testing.T) [2]int {
	t.Helper()
	out, err := nftRun(t, "", "list", "counters", "table", "inet", siteTable)
	if err != nil {
		t.Fatalf("list counters: %v: %s", err, out)
	}
	var r [2]int
	for _, m := range counterRe.FindAllStringSubmatch(out, -1) {
		n, _ := strconv.Atoi(m[2])
		if m[1] == "hit" {
			r[0] = n
		} else {
			r[1] = n
		}
	}
	return r
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

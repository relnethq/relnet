package netcfg

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"relnet/internal/execx"
)

// Inbound connections while an exit node is in use (Linux). Without this
// the answers of a server to somebody on the Internet (an SSH session, a
// published port) would leave through the exit node, with an address the
// exit does not forward: using an exit node would cut off whoever set it up.
//
// An nftables table gives ExitMark, and so the main table, to what answers a
// connection somebody else opened, and to nothing else:
//
//	prerouting: what arrives for this host outside the mesh (the strict
//	            reverse-path check then looks at the main table), and the
//	            answers of what is behind it (published container ports)
//	output:     this host's answers (ct direction reply)
//
// The connection decides, not the source address: `ip rule from <address>`
// would also let a program bound to that address around the exit node, and
// would have to follow address changes. A connection this host opens is
// never a reply, so it goes through the exit node whatever it binds to.
//
// Connections older than the table may be unknown to conntrack (nothing
// used it before), which could then take an answer for a new connection.
// Those accepted by a listening TCP port are listed by address and port.
//
// The table only sets marks: left behind by an agent that died it changes
// nothing, and RemoveExitLeftovers removes it on the next start. The name of
// an empty chain keeps the sysctl's previous value for it.

func inboundTable(ifname string) string {
	return "relnet_exit_" + strings.NewReplacer(".", "_", "-", "_").Replace(ifname)
}

// svmChain + the value src_valid_mark had.
const svmChain = "src_valid_mark_was_"

func inboundScript(ifname string, mark uint32, svmWas string) string {
	t := inboundTable(ifname)
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	set open4 { type ipv4_addr . inet_service . ipv4_addr . inet_service; }
	set open6 { type ipv6_addr . inet_service . ipv6_addr . inet_service; }
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname %[2]q return
		meta mark != 0 return
		fib daddr type local meta mark set %#[3]x
		ct direction reply meta mark set %#[3]x
	}
	chain output {
		type route hook output priority mangle; policy accept;
		meta mark != 0 return
		ct direction reply meta mark set %#[3]x
		ip saddr . tcp sport . ip daddr . tcp dport @open4 meta mark set %#[3]x
		ip6 saddr . tcp sport . ip6 daddr . tcp dport @open6 meta mark set %#[3]x
	}
	chain %[4]s { }
}
`, t, ifname, mark, svmChain+svmWas)
}

// keepInbound loads the table. It is done before the routing changes, so
// conntrack sees the connections that start meanwhile.
func (c *configurator) keepInbound(ctx context.Context, ifname string, mark uint32, svmWas string) (step, error) {
	t := inboundTable(ifname)
	s := step{undo: []string{"nft", "delete", "table", "inet", t}}
	if _, err := c.r.RunInput(ctx, []byte(inboundScript(ifname, mark, svmWas)), "nft", "-f", "-"); err != nil {
		return s, err
	}
	// tcp6 is missing without IPv6: what cat could read is enough.
	out, _ := c.r.Run(ctx, "cat", "/proc/net/tcp", "/proc/net/tcp6")
	var elems [2][]string
	for _, f := range acceptedTCP(string(out)) {
		i := 0
		if f[0].Addr().Is6() {
			i = 1
		}
		elems[i] = append(elems[i], fmt.Sprintf("%s . %d . %s . %d", f[0].Addr(), f[0].Port(), f[1].Addr(), f[1].Port()))
	}
	var b strings.Builder
	for i, set := range []string{"open4", "open6"} {
		if len(elems[i]) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", t, set, strings.Join(elems[i], ", "))
		}
	}
	if b.Len() > 0 {
		if _, err := c.r.RunInput(ctx, []byte(b.String()), "nft", "-f", "-"); err != nil {
			_ = c.undo(ctx, []step{s})
			return s, err
		}
	}
	return s, nil
}

// acceptedTCP returns the open connections (local, remote) of the listening
// ports in /proc/net/tcp and tcp6, loopback aside.
func acceptedTCP(proc string) [][2]netip.AddrPort {
	const listen = "0A"
	var all [][2]netip.AddrPort
	listening, seen := map[uint16]bool{}, map[[2]netip.AddrPort]bool{}
	for line := range strings.Lines(proc) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local, ok1 := procAddr(f[1])
		remote, ok2 := procAddr(f[2])
		switch {
		case !ok1 || !ok2:
		case f[3] == listen:
			listening[local.Port()] = true
		case f[3] == "02" || f[3] == "06" || f[3] == "07": // SYN_SENT, TIME_WAIT, CLOSE
		case !local.Addr().IsLoopback() && local.Addr().Is4() == remote.Addr().Is4() && !seen[[2]netip.AddrPort{local, remote}]:
			seen[[2]netip.AddrPort{local, remote}] = true
			all = append(all, [2]netip.AddrPort{local, remote})
		}
	}
	var out [][2]netip.AddrPort
	for _, c := range all {
		if listening[c[0].Port()] {
			out = append(out, c)
		}
	}
	return out
}

// procAddr reads "0A0071CB:1F90": the address as 32-bit words in the
// machine's byte order, then the port.
func procAddr(s string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(s, ":")
	port, err := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil || (len(h) != 8 && len(h) != 32) {
		return netip.AddrPort{}, false
	}
	var b []byte
	for i := 0; i < len(h); i += 8 {
		w, err := strconv.ParseUint(h[i:i+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		b = binary.NativeEndian.AppendUint32(b, uint32(w))
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), true
}

// InboundWarning says why connections opened from outside are not kept on
// the normal connection while ifname's exit node is in use ("" = they are,
// or there is no exit node; macOS never reports it).
func InboundWarning(c Configurator, ifname string) string {
	if w, ok := c.(interface{ inboundWarning(string) string }); ok {
		return w.inboundWarning(ifname)
	}
	return ""
}

func (c *configurator) inboundWarning(ifname string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.ifs[ifname]
	if st == nil || st.exit == nil || st.exit.inbound == nil {
		return ""
	}
	return "connections from the Internet to this machine (SSH included) do not work while the exit node is in use: nftables: " + st.exit.inbound.Error()
}

func (k *KernelWG) inboundWarning(ifname string) string {
	return InboundWarning(k.Configurator, ifname)
}

// RemoveExitLeftovers removes what an agent that was killed with an exit
// node in use left behind on Linux. Call it once ifname is new: its routes
// went with the old interface. The rules are the same for every interface,
// so they stay while another agent has its default route in ExitTable.
func RemoveExitLeftovers(ctx context.Context, r execx.Runner, ifname string) {
	if execx.CheckIfname(ifname) != nil {
		return
	}
	if out, err := r.Run(ctx, "nft", "list", "table", "inet", inboundTable(ifname)); err == nil {
		if _, v, ok := strings.Cut(string(out), svmChain); ok {
			v, _, _ = strings.Cut(v, " ")
			_, _ = r.Run(ctx, "sysctl", "-qw", srcValidMark+"="+v)
		}
		_, _ = r.Run(ctx, "nft", "delete", "table", "inet", inboundTable(ifname))
	}
	for _, fam := range []string{"-4", "-6"} {
		if out, _ := r.Run(ctx, "ip", fam, "route", "show", "table", strconv.Itoa(ExitTable)); strings.Contains(string(out), "default") {
			continue
		}
		for _, rule := range exitRules(ExitMark) {
			_, _ = r.Run(ctx, "ip", append([]string{fam, "rule", "del"}, rule...)...)
		}
	}
}

// exitRules are the policy rules of an exit node, in the order they go on.
func exitRules(mark uint32) [][]string {
	return [][]string{
		{"table", "main", "suppress_prefixlength", "0", "pref", strconv.Itoa(exitPrefSuppress)},
		{"not", "fwmark", fmt.Sprintf("0x%x", mark), "table", strconv.Itoa(ExitTable), "pref", strconv.Itoa(exitPrefTable)},
	}
}

#!/usr/bin/env bash
# M5 F0 spike SP7: exit node client on macOS. Manual,
# on a real Mac with sudo.
#
#   sudo scripts/spike-exit-macos.sh <utun> [control-host:port]
#
# <utun> is an up utun interface whose peer sends Internet traffic onwards
# (e.g. a running `relnet up` whose peer is a Linux exit, or any WireGuard
# app's utun). Without a real exit the "via utun" checks still show the
# route choice (route get), but connections through the utun fail: that is
# expected, the point is the routing table and IP_BOUND_IF.
#
# Checks (PROTOCOL-M5 "Cliente", stream C4):
#  1. snapshot of `netstat -rn -f inet`;
#  2. adds 0/1 and 128/1 via <utun> (more specific than default, so the
#     default route stays untouched): `route get 1.1.1.1` → utun;
#  3. `route get <control host>` → utun too (this is why relnet's own
#     sockets need IP_BOUND_IF): a socket bound with IP_BOUND_IF to the
#     physical interface reaches the control host directly (bypass);
#  4. a plain socket to the same host goes through the utun;
#  5. manual: change Wi-Fi network (or toggle Wi-Fi) while the routes are
#     in place; re-run the IP_BOUND_IF dial (the physical interface index
#     may change: relnet must re-resolve it);
#  6. removes the routes and diffs the table against the snapshot (must be
#     empty except for lines macOS rewrote by itself, e.g. ARP/cloned).
set -euo pipefail

[ "$(uname)" = Darwin ] || { echo "spike-exit-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "spike-exit-macos: run with sudo" >&2; exit 2; }
UTUN=${1:?usage: sudo $0 <utun> [control-host:port]}
CONTROL=${2:-example.com:443}
CHOST=${CONTROL%:*}
ifconfig "$UTUN" >/dev/null || { echo "no interface $UTUN" >&2; exit 2; }
command -v go >/dev/null || { echo "spike-exit-macos: needs go in PATH (sudo -E or full path)" >&2; exit 2; }

PHYS=$(route -n get default | awk '/interface:/ {print $2}')
GW=$(route -n get default | awk '/gateway:/ {print $2}')
CIP=$(dig +short "$CHOST" A 2>/dev/null | grep -E '^[0-9.]+$' | head -1 || true)
[ -n "$CIP" ] || CIP=$CHOST
echo "physical interface: $PHYS (gateway $GW); control $CHOST → $CIP; tunnel $UTUN"

work=$(mktemp -d)
added=0
cleanup() {
	if [ "$added" = 1 ]; then
		route -q -n delete -net 0.0.0.0/1 -interface "$UTUN" || true
		route -q -n delete -net 128.0.0.0/1 -interface "$UTUN" || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

cat >"$work/bound.go" <<'GO'
// bound <ifname|""> <host:port>: dial TCP with IP_BOUND_IF=<ifname> (none
// if ""), print the local address used.
package main

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

func main() {
	ifname, addr := os.Args[1], os.Args[2]
	d := net.Dialer{Timeout: 4 * time.Second}
	if ifname != "" {
		ifi, err := net.InterfaceByName(ifname)
		if err != nil {
			fmt.Println("FAIL", err)
			os.Exit(1)
		}
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var serr error
			c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, ifi.Index)
			})
			return serr
		}
	}
	c, err := d.Dial("tcp4", addr)
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	defer c.Close()
	fmt.Println("ok, local", c.LocalAddr())
}
GO
(cd "$work" && GOFLAGS='' CGO_ENABLED=0 go build -o bound bound.go)

rget() { route -n get "$1" | awk '/interface:/ {print $2}'; }
row() { printf '%-55s %s\n' "$1" "$2"; }

netstat -rn -f inet >"$work/before"
row "before: route get 1.1.1.1" "$(rget 1.1.1.1)"
row "before: route get $CIP" "$(rget "$CIP")"
row "before: dial $CONTROL (plain)" "$("$work/bound" "" "$CONTROL")"

route -q -n add -net 0.0.0.0/1 -interface "$UTUN"
route -q -n add -net 128.0.0.0/1 -interface "$UTUN"
added=1
row "exit on: route get 1.1.1.1 (want $UTUN)" "$(rget 1.1.1.1)"
row "exit on: route get $CIP (want $UTUN: needs bypass)" "$(rget "$CIP")"
row "exit on: route get default gw $GW (want $PHYS)" "$(rget "$GW")"
row "exit on: dial $CONTROL with IP_BOUND_IF=$PHYS (want ok)" "$("$work/bound" "$PHYS" "$CONTROL" || true)"
row "exit on: dial $CONTROL plain (goes via $UTUN)" "$("$work/bound" "" "$CONTROL" || true)"
echo
echo "Manual: switch Wi-Fi network now (or toggle Wi-Fi off/on), wait until"
echo "connected, then press Enter. Ctrl-C aborts (routes are removed)."
read -r _
PHYS2=$(route -n get "$GW" 2>/dev/null | awk '/interface:/ {print $2}' || true)
row "after Wi-Fi change: physical interface" "${PHYS2:-?} (was $PHYS)"
row "after Wi-Fi change: route get 1.1.1.1" "$(rget 1.1.1.1)"
row "after Wi-Fi change: dial with IP_BOUND_IF=$PHYS" "$("$work/bound" "$PHYS" "$CONTROL" || true)"
netstat -rn -f inet | grep -E "^(0/1|128.0/1|default)" || true

route -q -n delete -net 0.0.0.0/1 -interface "$UTUN"
route -q -n delete -net 128.0.0.0/1 -interface "$UTUN"
added=0
netstat -rn -f inet >"$work/after"
echo
echo "diff routing table before/after (ignore cloned host/ARP lines):"
diff "$work/before" "$work/after" && echo "(identical)"
echo
echo "Keep the output above (SP7)."

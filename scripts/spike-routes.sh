#!/usr/bin/env bash
# M5 F0 spikes SP5 (subnet router) and SP6 (exit node, Linux client)
#. Plain netns + WireGuard, no relnet code: it checks
# the kernel recipe that streams F (router) and C (client) will implement.
#
#   scripts/dev-linux.sh routes-spike          (privileged container)
#   BACKENDS=kernel scripts/spike-routes.sh    (Linux root)
#
# Topology (all on one host, one netns each):
#
#   client ─ 192.0.2.0/24 ─ isp ─ 198.51.100.0/24 ─ router ─ 10.20.0.0/24 ─ lan (10.20.0.5)
#                            └── 203.0.113.0/24 ── inet (203.0.113.10, .53)
#   client relnet0 100.64.0.1 ══ WireGuard over the isp ══ router relnet0 100.64.0.2
#
# Backends: "kernel" (ip link type wireguard) and "userspace" (wireguard-go
# on a TUN, built from the module in go.mod; the router's forwarding is the
# kernel's in both: relnet's userspace engine only filters what reaches its
# TUN, the nft forward chain is what guards the reenvío).
#
# SP5: (1) ip_forward=1 with only relnet's M4 table (chain input) lets the
# client reach lan:5432 and lan:22: forwarded traffic never crosses input
# (H19). (2) chain forward default-deny + per-(src,dst,port) set elements +
# masquerade: 5432 ok and seen from the router, 22 dropped, the LAN cannot
# open connections to the mesh, an element timeout closes it (fail closed).
# (3) order: table before ip_forward=1, ip_forward restored before the
# table goes; nothing left behind.
# SP6: wg-quick style policy routing on the client (wg fwmark, rule "not
# fwmark → table", suppress_prefixlength 0): Internet leaves with the exit's
# address, WireGuard's own UDP does not loop, a socket with SO_MARK bypasses
# the tunnel, the exit's internet rule does not open its LAN; cleanup leaves
# the client's rules as they were.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "spike-routes: needs root" >&2; exit 2; }
command -v nft >/dev/null || { echo "spike-routes: needs nft" >&2; exit 2; }
command -v wg >/dev/null || { echo "spike-routes: needs wireguard-tools" >&2; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BACKENDS=${BACKENDS:-kernel userspace}
# Client relnet0, router relnet1: wireguard-go's UAPI socket
# (/var/run/wireguard/<if>.sock) is shared by every netns.
IF=relnet0
RIF=relnet1
TABLE=relnet_relnet1
ifn() { if [ "$1" = client ]; then echo "$IF"; else echo "$RIF"; fi; }
MARK=0xca6c
RT=51820
umask 077
work=$(mktemp -d)
fails=0
results=()

ns() { local n=$1; shift; ip netns exec "spr-$n" "$@"; }
netns_down() {
	for n in client router lan inet isp; do
		ip netns pids "spr-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "spr-$n" 2>/dev/null || true
	done
}
trap 'netns_down; rm -rf "$work"' EXIT

check() { # check <name> <ok|fail> <cmd...>: the command must succeed (ok) or fail (fail)
	local name=$1 want=$2 got
	shift 2
	if "$@" >"$work/out" 2>&1; then got=ok; else got=fail; fi
	if [ "$got" = "$want" ]; then
		results+=("PASS  $name")
	else
		results+=("FAIL  $name (want $want, got $got: $(tr '\n' ' ' <"$work/out" | cut -c1-120))")
		fails=$((fails + 1))
	fi
}
# seen <want> <ns> <addr> [mark]: the server at addr answers with the source
# address it saw; it must be want.
seen() {
	local want=$1 got
	got=$(ns "$2" "$work/spk" dial "$3" "${4:-0}") || return 1
	[ "$got" = "$want" ] || { echo "saw $got, want $want"; return 1; }
}
reach() { ns "$1" "$work/spk" dial "$2" "${3:-0}" >/dev/null; }
eq() { [ "$1" = "$2" ] || { printf 'differs:\n%s\n---\n%s\n' "$1" "$2"; return 1; }; }

cat >"$work/spk.go" <<'GO'
// spk server ADDR...      accept TCP; write the peer's IP and close.
// spk dial ADDR MARK      dial (SO_MARK=MARK if != 0), print what it says.
package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if os.Args[1] == "server" {
		for _, a := range os.Args[2:] {
			ln, err := net.Listen("tcp", a)
			if err != nil {
				panic(err)
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
					fmt.Fprintln(c, host)
					c.Close()
				}
			}()
		}
		select {}
	}
	mark, _ := strconv.ParseInt(os.Args[3], 0, 64)
	d := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if mark != 0 {
			c.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark)) })
		}
		return serr
	}}
	c, err := d.Dial("tcp", os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(line[:len(line)-1])
}
GO
(cd "$work" && CGO_ENABLED=0 go build -o spk spk.go)
if [[ " $BACKENDS " == *" userspace "* ]]; then
	(cd "$ROOT" && CGO_ENABLED=0 go build -o "$work/wireguard-go" golang.zx2c4.com/wireguard)
fi

topo_up() {
	for n in client router lan inet isp; do
		ip netns add "spr-$n"
		ns "$n" ip link set lo up
	done
	link() { # link <ns-a> <addr-a> <ns-b> <addr-b>
		ip link add "v-$1-$3" netns "spr-$1" type veth peer name "v-$3-$1" netns "spr-$3"
		ns "$1" ip addr add "$2" dev "v-$1-$3"
		ns "$3" ip addr add "$4" dev "v-$3-$1"
		ns "$1" ip link set "v-$1-$3" up
		ns "$3" ip link set "v-$3-$1" up
	}
	link client 192.0.2.1/24 isp 192.0.2.254/24
	link router 198.51.100.2/24 isp 198.51.100.254/24
	link inet 203.0.113.10/24 isp 203.0.113.254/24
	link router 10.20.0.1/24 lan 10.20.0.5/24
	ns inet ip addr add 203.0.113.53/24 dev v-inet-isp
	ns isp sysctl -qw net.ipv4.ip_forward=1
	# A new netns may inherit ip_forward=1 from the host (Docker sets it;
	# devconf_inherit_init_net): the router starts as a fresh host would.
	echo "netns ip_forward inicial (router): $(ns router sysctl -n net.ipv4.ip_forward)"
	ns router sysctl -qw net.ipv4.ip_forward=0
	ns client ip route add default via 192.0.2.254
	ns router ip route add default via 198.51.100.254
	ns inet ip route add default via 203.0.113.254
	# The LAN knows nothing about 100.64/10 (needs SNAT), except for the
	# "LAN initiates" check, which adds the route itself.
	ns lan "$work/spk" server 10.20.0.5:5432 10.20.0.5:22 10.20.0.5:7000 &
	ns inet "$work/spk" server 203.0.113.10:80 203.0.113.53:53 &
	ns client "$work/spk" server 0.0.0.0:8080 &
	sleep 0.3
}

wg_up() { # wg_up <backend>
	for n in client router; do
		if [ "$1" = kernel ]; then
			ns "$n" ip link add "$(ifn "$n")" type wireguard
		else
			ns "$n" env WG_PROCESS_FOREGROUND=1 "$work/wireguard-go" -f "$(ifn "$n")" >"$work/wg-$n.log" 2>&1 &
			for _ in $(seq 50); do ns "$n" ip link show "$(ifn "$n")" >/dev/null 2>&1 && break; sleep 0.1; done
		fi
		wg genkey >"$work/$n.key"
		wg pubkey <"$work/$n.key" >"$work/$n.pub"
	done
	ns client ip addr add 100.64.0.1/32 dev "$IF"
	ns router ip addr add 100.64.0.2/32 dev "$RIF"
	ns client wg set "$IF" listen-port 51820 private-key "$work/client.key" \
		peer "$(cat "$work/router.pub")" endpoint 198.51.100.2:51820 \
		allowed-ips 100.64.0.2/32,10.20.0.0/24 persistent-keepalive 1
	ns router wg set "$RIF" listen-port 51820 private-key "$work/router.key" \
		peer "$(cat "$work/client.pub")" allowed-ips 100.64.0.1/32
	for n in client router; do ns "$n" ip link set "$(ifn "$n")" mtu 1280 up; done
	ns client ip route add 100.64.0.2/32 dev "$IF"
	ns client ip route add 10.20.0.0/24 dev "$IF" # the accepted route (Peer.routes)
	ns router ip route add 100.64.0.1/32 dev "$RIF"
}

wg_down() {
	ns client ip link del "$IF" 2>/dev/null || true
	ns router ip link del "$RIF" 2>/dev/null || true
	wait_quiet
}
wait_quiet() { sleep 0.2; }

# relnet's M4 table (chain input only), as filter/nft.go renders it, with
# the client allowed every port: the router itself is reachable.
nft_m4_input() {
	ns router nft -f - <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "$RIF" accept
		ct direction reply accept
		ip daddr != 100.64.0.2 drop
		ip saddr 100.64.0.1 accept
		drop
	}
}
EOF
}

# The M5 router table: input as M4 plus forward default-deny with
# (src . dst . port) and (src . dst) interval sets with timeouts, the
# internet set for exit nodes, and masquerade (Q13). One atomic nft -f.
nft_m5() { # nft_m5 <fwd_port elements> <internet elements>
	local fp="" inet=""
	[ -z "$1" ] || fp="elements = { $1 }"
	[ -z "$2" ] || inet="elements = { $2 }"
	ns router nft -f - <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
	set fwd_port {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval,timeout
		$fp
	}
	set fwd_all {
		type ipv4_addr . ipv4_addr
		flags interval,timeout
	}
	set internet {
		type ipv4_addr
		flags timeout
		$inet
	}
	set not_internet {
		type ipv4_addr
		flags interval
		elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
			172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "$RIF" accept
		ct direction reply accept
		ip daddr != 100.64.0.2 drop
		ip saddr 100.64.0.1 accept
		drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname != "$RIF" oifname != "$RIF" accept
		meta nfproto ipv6 iifname "$RIF" drop
		ct state established,related accept
		iifname "$RIF" meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @fwd_port accept
		iifname "$RIF" ip saddr . ip daddr @fwd_all accept
		iifname "$RIF" ip saddr @internet ip daddr != @not_internet accept
		iifname "$RIF" drop
		oifname "$RIF" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		iifname "$RIF" oifname != "$RIF" masquerade
	}
}
EOF
}

fwd() { ns router sysctl -n net.ipv4.ip_forward; }
router_state() { ns router sh -c "sysctl -n net.ipv4.ip_forward; ip rule; nft list tables"; }

run_backend() {
	local b=$1 t0 before
	t0=$(date +%s)
	topo_up
	wg_up "$b"
	# The client's first handshake may beat the router's config: wait for
	# the retry (REKEY_TIMEOUT 5 s).
	check "$b: túnel client→router (100.64.0.2 vía wg)" ok ns client ping -c1 -w12 100.64.0.2
	before=$(router_state)

	# ---- SP5 (1): H19 ----
	nft_m4_input
	ns router sysctl -qw net.ipv4.ip_forward=1
	ns lan ip route add 100.64.0.0/10 via 10.20.0.1 # no SNAT here: the LAN must route back
	check "$b SP5.1: sin chain forward, lan:5432 alcanzable (H19)" ok reach client 10.20.0.5:5432
	check "$b SP5.1: sin chain forward, lan:22 alcanzable (H19)" ok reach client 10.20.0.5:22
	ns lan ip route del 100.64.0.0/10 via 10.20.0.1
	ns router sysctl -qw net.ipv4.ip_forward=0
	ns router nft delete table inet "$TABLE"

	# ---- SP5 (2)+(3): forward default-deny, then ip_forward ----
	nft_m5 "100.64.0.1 . 10.20.0.5/32 . 5432, 100.64.0.1 . 10.20.0.5/32 . 7000 timeout 3s" ""
	check "$b SP5.3: tabla cargada con ip_forward aún a 0" ok test "$(fwd)" = 0
	ns router sysctl -qw net.ipv4.ip_forward=1
	check "$b SP5.2: lan:5432 alcanzable" ok reach client 10.20.0.5:5432
	check "$b SP5.2: lan ve la IP del router (SNAT)" ok seen 10.20.0.1 client 10.20.0.5:5432
	check "$b SP5.2: lan:22 bloqueado" fail reach client 10.20.0.5:22
	check "$b SP5.2: lan:7000 abierto mientras dura el elemento" ok reach client 10.20.0.5:7000
	sleep 3.5
	check "$b SP5.2: lan:7000 cerrado al caducar el elemento (timeout nft)" fail reach client 10.20.0.5:7000
	ns lan ip route add 100.64.0.0/10 via 10.20.0.1
	check "$b SP5.2: la LAN no abre conexiones hacia el mesh" fail reach lan 100.64.0.1:8080
	ns lan ip route del 100.64.0.0/10 via 10.20.0.1
	check "$b SP5.2: router sigue alcanzable por la malla (input)" ok ns client ping -c1 -W2 100.64.0.2
	# down: ip_forward restored first, then the table
	ns router sysctl -qw net.ipv4.ip_forward=0
	check "$b SP5.3: ip_forward restaurado con la tabla aún puesta" ok ns router nft list table inet "$TABLE"
	ns router nft delete table inet "$TABLE"
	check "$b SP5.3: router sin restos (ip_forward, ip rule, nft)" ok eq "$(router_state)" "$before"

	# ---- SP6: exit node ----
	local cbefore
	cbefore=$(ns client sh -c "ip rule; ip route show table all | grep -v ' proto kernel' | sort; sysctl -n net.ipv4.conf.all.src_valid_mark")
	check "$b SP6: sin exit, Internet sale con la IP del cliente" ok seen 192.0.2.1 client 203.0.113.10:80
	nft_m5 "" "100.64.0.1"
	ns router sysctl -qw net.ipv4.ip_forward=1
	# client: wg-quick's recipe
	ns client wg set "$IF" fwmark "$MARK" peer "$(cat "$work/router.pub")" allowed-ips 100.64.0.2/32,10.20.0.0/24,0.0.0.0/0
	ns client ip route add 0.0.0.0/0 dev "$IF" table "$RT"
	ns client ip rule add not fwmark "$MARK" table "$RT" priority 5209
	ns client ip rule add table main suppress_prefixlength 0 priority 5208
	ns client sysctl -qw net.ipv4.conf.all.src_valid_mark=1
	check "$b SP6: Internet sale con la IP del exit" ok seen 198.51.100.2 client 203.0.113.10:80
	check "$b SP6: ip route get 203.0.113.10 → $IF" ok sh -c "ip netns exec spr-client ip route get 203.0.113.10 | grep -q 'dev $IF'"
	check "$b SP6: ip route get 203.0.113.10 mark $MARK → underlay" ok sh -c "ip netns exec spr-client ip route get 203.0.113.10 mark $MARK | grep -q 'dev v-client-isp'"
	check "$b SP6: socket con SO_MARK se salta el túnel" ok seen 192.0.2.1 client 203.0.113.10:80 "$MARK"
	check "$b SP6: endpoint WireGuard por el underlay (sin bucle)" ok sh -c "ip netns exec spr-client ip route get 198.51.100.2 mark $MARK | grep -q 'dev v-client-isp'"
	local hs1 hs2
	hs1=$(ns client wg show "$IF" latest-handshakes | awk '{print $2}')
	sleep 1
	check "$b SP6: túnel sigue vivo con 0/0 (ping 100.64.0.2)" ok ns client ping -c2 -W2 100.64.0.2
	hs2=$(ns client wg show "$IF" latest-handshakes | awk '{print $2}')
	check "$b SP6: handshake hecho ($hs1 → $hs2)" ok test "${hs2:-0}" -gt 0
	check "$b SP6: DNS en Internet (sin marca) va por el exit" ok seen 198.51.100.2 client 203.0.113.53:53
	check "$b SP6: DNS de la red conectada sigue por el underlay" ok sh -c "ip netns exec spr-client ip route get 192.0.2.254 | grep -q 'dev v-client-isp'"
	check "$b SP6: el exit no da su LAN (10.20.0.5:5432)" fail reach client 10.20.0.5:5432
	# client down: reverse order
	ns client ip rule del table main suppress_prefixlength 0 priority 5208
	ns client ip rule del not fwmark "$MARK" table "$RT" priority 5209
	ns client ip route del 0.0.0.0/0 dev "$IF" table "$RT"
	ns client sysctl -qw net.ipv4.conf.all.src_valid_mark=0
	ns client wg set "$IF" fwmark 0 peer "$(cat "$work/router.pub")" allowed-ips 100.64.0.2/32,10.20.0.0/24
	check "$b SP6: cliente sin restos (ip rule, tablas, src_valid_mark)" ok eq "$(ns client sh -c "ip rule; ip route show table all | grep -v ' proto kernel' | sort; sysctl -n net.ipv4.conf.all.src_valid_mark")" "$cbefore"
	check "$b SP6: tras quitar el exit, Internet vuelve a la IP del cliente" ok seen 192.0.2.1 client 203.0.113.10:80
	ns router sysctl -qw net.ipv4.ip_forward=0
	ns router nft delete table inet "$TABLE"
	check "$b SP6: router sin restos" ok eq "$(router_state)" "$before"

	wg_down
	netns_down
	results+=("----  $b: $(($(date +%s) - t0)) s")
}

for b in $BACKENDS; do
	if [ "$b" = kernel ] && ! ip link add spr-probe type wireguard 2>/dev/null; then
		results+=("SKIP  kernel: no wireguard module")
		continue
	fi
	ip link del spr-probe 2>/dev/null || true
	run_backend "$b"
done

printf '%s\n' "${results[@]}"
if [ "$fails" != 0 ]; then echo "spike-routes: $fails FAIL"; exit 1; fi
echo "spike-routes: OK"

#!/usr/bin/env bash
# M6 F0 spike SP4: LAN → mesh on a Linux router.
# Plain netns + WireGuard, no relnet code: it checks the nft recipe stream F
# (filter.LANIngress) will render.
#
#   scripts/dev-linux.sh lan-spike                  (privileged container)
#   BACKENDS=kernel scripts/spike-lan-ingress.sh    (Linux root)
#
# Topology (one netns each):
#
#   lan (10.20.0.7, 10.20.0.8) ─ 10.20.0.0/24 ─ router ─ 198.51.100.0/24 ─ isp ─ 192.0.2.0/24 ─ db
#                                                                             └─ 192.0.3.0/24 ─ other
#   router relnet1 100.64.0.2 ══ WireGuard ══ db relnet2 100.64.0.3, other relnet3 100.64.0.4
#
# The LAN does not know 100.64/10 routes: lan's default route is the router
# (as in an office where the router is the gateway or the LAN has a static
# route to 100.64/10 through it). db and other have only the router's /32
# in AllowedIPs: they see the router's mesh IP (SNAT, Q6).
#
# Checks: (1) H8: with the LAN → mesh SNAT in postrouting, the packet on the
# router's relnet interface already has src = router (tcpdump): the userspace
# engine, which sits on that TUN, cannot tell LAN traffic from the router's
# own, so the decision has to be in nft forward, before the masquerade,
# for both backends. (2) forward: a rule (lan_port set: lan src . mesh dst .
# port, ct state new) lets 10.20.0.7 open db:514 (tcp and udp); db:22, other
# node, and 10.20.0.8 are dropped; replies work. (3) revoking (delete the set
# element + conntrack -D -s <lan src>) cuts an open TCP flow; without the
# conntrack delete the flow survives (established accept). (4) element
# timeout closes new connections. (5) nothing left behind.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "spike-lan-ingress: needs root" >&2; exit 2; }
for c in nft wg conntrack tcpdump; do
	command -v "$c" >/dev/null || { echo "spike-lan-ingress: needs $c" >&2; exit 2; }
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BACKENDS=${BACKENDS:-kernel userspace}
# One interface name per node: wireguard-go's UAPI socket
# (/var/run/wireguard/<if>.sock) is shared by every netns.
declare -A IFN=([router]=relnet1 [db]=relnet2 [other]=relnet3)
declare -A MIP=([router]=100.64.0.2 [db]=100.64.0.3 [other]=100.64.0.4)
RIF=relnet1
TABLE=relnet_fwd_relnet1
umask 077
work=$(mktemp -d)
fails=0
results=()

ns() { local n=$1; shift; ip netns exec "spl-$n" "$@"; }
NSS="router db other lan isp"
netns_down() {
	for n in $NSS; do
		ip netns pids "spl-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "spl-$n" 2>/dev/null || true
	done
}
trap 'netns_down; rm -rf "$work"' EXIT

check() { # check <name> <ok|fail> <cmd...>
	local name=$1 want=$2 got
	shift 2
	if "$@" >"$work/out" 2>&1; then got=ok; else got=fail; fi
	if [ "$got" = "$want" ]; then
		results+=("PASS  $name")
	else
		results+=("FAIL  $name (want $want, got $got: $(tr '\n' ' ' <"$work/out" | cut -c1-160))")
		fails=$((fails + 1))
	fi
}
eq() { [ "$1" = "$2" ] || { printf 'differs:\n%s\n---\n%s\n' "$1" "$2"; return 1; }; }

cat >"$work/spk.go" <<'GO'
// spk server ADDR...           TCP and UDP: answer each line/datagram with the peer's IP.
// spk dial tcp|udp SRC ADDR    send one line from SRC (""=any), print the answer.
// spk hold SRC ADDR SECS       TCP: ask, wait SECS, ask again on the same flow;
//                              prints "first=<ip> second=<ip|ERR ...>".
package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"
)

func serveTCP(a string) {
	ln, err := net.Listen("tcp", a)
	if err != nil {
		panic(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			r := bufio.NewReader(c)
			for {
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				fmt.Fprintln(c, host)
			}
		}()
	}
}

func serveUDP(a string) {
	pc, err := net.ListenPacket("udp", a)
	if err != nil {
		panic(err)
	}
	buf := make([]byte, 2048)
	for {
		_, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		host, _, _ := net.SplitHostPort(from.String())
		pc.WriteTo([]byte(host+"\n"), from)
	}
}

func dialer(src, network string) *net.Dialer {
	d := &net.Dialer{Timeout: 2 * time.Second}
	if src != "" {
		if network == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(src)}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
		}
	}
	return d
}

func ask(c net.Conn, r *bufio.Reader) (string, error) {
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintln(c, "?"); err != nil {
		return "", err
	}
	l, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return l[:len(l)-1], nil
}

func main() {
	switch os.Args[1] {
	case "server":
		for _, a := range os.Args[2:] {
			go serveTCP(a)
			go serveUDP(a)
		}
		select {}
	case "dial":
		c, err := dialer(os.Args[3], os.Args[2]).Dial(os.Args[2], os.Args[4])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		got, err := ask(c, bufio.NewReader(c))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(got)
	case "hold":
		c, err := dialer(os.Args[2], "tcp").Dial("tcp", os.Args[3])
		if err != nil {
			fmt.Println("first=ERR", err)
			os.Exit(1)
		}
		r := bufio.NewReader(c)
		a, err := ask(c, r)
		if err != nil {
			fmt.Println("first=ERR", err)
			os.Exit(1)
		}
		secs, _ := strconv.ParseFloat(os.Args[4], 64)
		time.Sleep(time.Duration(secs * float64(time.Second)))
		b, err := ask(c, r)
		if err != nil {
			b = "ERR " + err.Error()
		}
		fmt.Printf("first=%s second=%s\n", a, b)
	}
}
GO
(cd "$work" && CGO_ENABLED=0 go build -o spk spk.go)
if [[ " $BACKENDS " == *" userspace "* ]]; then
	(cd "$ROOT" && CGO_ENABLED=0 go build -o "$work/wireguard-go" golang.zx2c4.com/wireguard)
fi

topo_up() {
	for n in $NSS; do
		ip netns add "spl-$n"
		ns "$n" ip link set lo up
	done
	link() { # link <ns-a> <addr-a> <ns-b> <addr-b>
		ip link add "v-$1-$3" netns "spl-$1" type veth peer name "v-$3-$1" netns "spl-$3"
		ns "$1" ip addr add "$2" dev "v-$1-$3"
		ns "$3" ip addr add "$4" dev "v-$3-$1"
		ns "$1" ip link set "v-$1-$3" up
		ns "$3" ip link set "v-$3-$1" up
	}
	link router 198.51.100.2/24 isp 198.51.100.254/24
	link db 192.0.2.1/24 isp 192.0.2.254/24
	link other 192.0.3.1/24 isp 192.0.3.254/24
	link lan 10.20.0.7/24 router 10.20.0.1/24
	ns lan ip addr add 10.20.0.8/24 dev v-lan-router
	ns isp sysctl -qw net.ipv4.ip_forward=1
	ns router sysctl -qw net.ipv4.ip_forward=0
	ns router ip route add default via 198.51.100.254
	ns db ip route add default via 192.0.2.254
	ns other ip route add default via 192.0.3.254
	ns lan ip route add default via 10.20.0.1
}

wg_up() { # wg_up <backend>
	local n
	for n in router db other; do
		if [ "$1" = kernel ]; then
			ns "$n" ip link add "${IFN[$n]}" type wireguard
		else
			ns "$n" env WG_PROCESS_FOREGROUND=1 "$work/wireguard-go" -f "${IFN[$n]}" >"$work/wg-$n.log" 2>&1 &
			for _ in $(seq 50); do ns "$n" ip link show "${IFN[$n]}" >/dev/null 2>&1 && break; sleep 0.1; done
		fi
		wg genkey >"$work/$n.key"
		wg pubkey <"$work/$n.key" >"$work/$n.pub"
		ns "$n" ip addr add "${MIP[$n]}/32" dev "${IFN[$n]}"
	done
	ns router wg set "$RIF" listen-port 51820 private-key "$work/router.key" \
		peer "$(cat "$work/db.pub")" endpoint 192.0.2.1:51820 allowed-ips 100.64.0.3/32 persistent-keepalive 1 \
		peer "$(cat "$work/other.pub")" endpoint 192.0.3.1:51820 allowed-ips 100.64.0.4/32 persistent-keepalive 1
	# db accepts the router's LAN as a route (M5 -accept-routes): the
	# "db cannot open towards the LAN" check then reaches the router's
	# forward chain instead of failing for lack of a route.
	ns db wg set relnet2 listen-port 51820 private-key "$work/db.key" \
		peer "$(cat "$work/router.pub")" endpoint 198.51.100.2:51820 allowed-ips 100.64.0.2/32,10.20.0.0/24
	ns other wg set relnet3 listen-port 51820 private-key "$work/other.key" \
		peer "$(cat "$work/router.pub")" endpoint 198.51.100.2:51820 allowed-ips 100.64.0.2/32
	for n in router db other; do ns "$n" ip link set "${IFN[$n]}" mtu 1280 up; done
	ns router ip route add 100.64.0.3/32 dev "$RIF"
	ns router ip route add 100.64.0.4/32 dev "$RIF"
	ns db ip route add 100.64.0.2/32 dev relnet2
	ns db ip route add 10.20.0.0/24 dev relnet2
	ns db "$work/spk" server 100.64.0.3:514 100.64.0.3:22 &
	ns other "$work/spk" server 100.64.0.4:514 &
	ns lan "$work/spk" server 10.20.0.7:514 &
	sleep 0.3
	ns other ip route add 100.64.0.2/32 dev relnet3
}

# The M5 router table (filter/nft.go + fwd) plus what SP4 adds: the
# lan_port set and its rule in chain forward, and the LAN → mesh
# masquerade (to the router's mesh IP) in postrouting. The lan rule sits
# with the other forward rules, after "ct state established,related
# accept" (replies) and before the final "oifname drop".
nft_up() { # nft_up <lan_port elements>
	local lp=""
	[ -z "$1" ] || lp="elements = { $1 }"
	ns router nft -f - <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
	set fwd_port {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval,timeout
	}
	set lan_port {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval,timeout
		$lp
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "$RIF" accept
		ct direction reply accept
		ip daddr != 100.64.0.2 drop
		ip saddr 100.64.0.3 meta l4proto icmp accept
		drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname != "$RIF" oifname != "$RIF" accept
		meta nfproto ipv6 iifname "$RIF" drop
		meta nfproto ipv6 oifname "$RIF" drop
		ct state established,related accept
		iifname "$RIF" meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @fwd_port accept
		iifname != "$RIF" oifname "$RIF" ct state new meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @lan_port accept
		iifname "$RIF" drop
		oifname "$RIF" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		iifname "$RIF" oifname != "$RIF" masquerade
		iifname != "$RIF" oifname "$RIF" ip saddr != 100.64.0.2 masquerade
	}
}
EOF
}

router_state() { ns router sh -c "sysctl -n net.ipv4.ip_forward; ip rule; nft list tables"; }
reach() { # reach <tcp|udp> <src> <addr>: answer must be the router's mesh IP
	local got
	got=$(ns lan "$work/spk" dial "$1" "$2" "$3") || return 1
	[ "$got" = 100.64.0.2 ] || { echo "saw $got, want 100.64.0.2 (SNAT)"; return 1; }
}

run_backend() {
	local b=$1 t0 before
	t0=$(date +%s)
	topo_up
	wg_up "$b"
	check "$b: túnel router→db" ok ns router ping -c1 -w12 100.64.0.3
	check "$b: túnel router→other" ok ns router ping -c1 -w12 100.64.0.4
	before=$(router_state)

	# M5 baseline: router table without lan rules, forwarding on.
	nft_up ""
	ns router sysctl -qw net.ipv4.ip_forward=1
	check "$b M5: sin regla LAN, lan→db:514 bloqueado (H7)" fail reach tcp 10.20.0.7 100.64.0.3:514

	# (1) H8: SNAT already applied on the relnet interface.
	nft_up "10.20.0.7 . 100.64.0.3 . 514"
	ns router timeout 5 tcpdump -lni "$RIF" -c1 -nn 'tcp dst port 514' >"$work/tcpdump" 2>/dev/null &
	local tp=$!
	sleep 1
	check "$b SP4: lan(10.20.0.7)→db:514/tcp pasa y db ve la IP del router" ok reach tcp 10.20.0.7 100.64.0.3:514
	wait "$tp" || true
	check "$b SP4 H8: en $RIF el paquete ya lleva src=100.64.0.2 ($(head -1 "$work/tcpdump" | cut -c1-90))" ok \
		grep -q '100.64.0.2\.[0-9]* > 100.64.0.3.514' "$work/tcpdump"

	# (2) the rule, both protocols, and the negatives.
	nft_up "10.20.0.7 . 100.64.0.3 . 514"
	check "$b SP4: lan→db:514/udp pasa (respuesta vuelve)" ok reach udp 10.20.0.7 100.64.0.3:514
	check "$b SP4: lan→db:22 bloqueado" fail reach tcp 10.20.0.7 100.64.0.3:22
	check "$b SP4: lan→other:514 (otro nodo) bloqueado" fail reach tcp 10.20.0.7 100.64.0.4:514
	check "$b SP4: otra IP de la LAN (10.20.0.8)→db:514 bloqueado" fail reach tcp 10.20.0.8 100.64.0.3:514
	check "$b SP4: otra IP de la LAN →db:514/udp bloqueado" fail reach udp 10.20.0.8 100.64.0.3:514
	check "$b SP4: db no abre hacia la LAN (10.20.0.7) sin regla" fail ns db "$work/spk" dial tcp "" 10.20.0.7:514
	check "$b SP4: la malla sigue llegando al router (input)" ok ns db ping -c1 -W2 100.64.0.2

	# (3) revoke cuts an open flow only with conntrack -D.
	ns lan "$work/spk" hold 10.20.0.7 100.64.0.3:514 2 >"$work/hold1" &
	local hp=$!
	sleep 0.7
	ns router nft delete element inet "$TABLE" lan_port '{ 10.20.0.7 . 100.64.0.3 . 514 }'
	wait "$hp" || true
	check "$b SP4: sin conntrack -D, el flujo abierto sobrevive al borrar la regla ($(cat "$work/hold1"))" ok \
		grep -q 'second=100.64.0.2' "$work/hold1"
	check "$b SP4: tras borrar la regla, conexión nueva bloqueada" fail reach tcp 10.20.0.7 100.64.0.3:514
	ns router nft add element inet "$TABLE" lan_port '{ 10.20.0.7 . 100.64.0.3 . 514 }'
	ns lan "$work/spk" hold 10.20.0.7 100.64.0.3:514 2 >"$work/hold2" &
	hp=$!
	sleep 0.7
	ns router nft delete element inet "$TABLE" lan_port '{ 10.20.0.7 . 100.64.0.3 . 514 }'
	ns router conntrack -D -s 10.20.0.7 >/dev/null 2>&1 || true
	wait "$hp" || true
	check "$b SP4: revocar + conntrack -D -s 10.20.0.7 corta el flujo abierto ($(cat "$work/hold2"))" ok \
		grep -q 'second=ERR' "$work/hold2"

	# (4) element timeout.
	ns router nft add element inet "$TABLE" lan_port '{ 10.20.0.7 . 100.64.0.3 . 7000 timeout 3s }'
	check "$b SP4: lan→db:7000 abierto mientras dura el elemento" ok sh -c \
		"ip netns exec spl-lan '$work/spk' dial tcp 10.20.0.7 100.64.0.3:7000 2>&1 | grep -q refused"
	sleep 3.5
	check "$b SP4: lan→db:7000 cerrado al caducar (timeout nft: ya no llega ni el RST)" ok sh -c \
		"ip netns exec spl-lan '$work/spk' dial tcp 10.20.0.7 100.64.0.3:7000 2>&1 | grep -q timeout"

	# (5) down: forwarding first, then the table.
	ns router sysctl -qw net.ipv4.ip_forward=0
	ns router nft delete table inet "$TABLE"
	ns router conntrack -F >/dev/null 2>&1 || true
	check "$b SP4: router sin restos (ip_forward, ip rule, nft, conntrack)" ok eq "$(router_state)" "$before"

	netns_down
	results+=("----  $b: $(($(date +%s) - t0)) s")
}

for b in $BACKENDS; do
	if [ "$b" = kernel ] && ! ip link add spl-probe type wireguard 2>/dev/null; then
		results+=("SKIP  kernel: no wireguard module")
		continue
	fi
	ip link del spl-probe 2>/dev/null || true
	run_backend "$b"
done

printf '%s\n' "${results[@]}"
if [ "$fails" != 0 ]; then echo "spike-lan-ingress: $fails FAIL"; exit 1; fi
echo "spike-lan-ingress: OK"

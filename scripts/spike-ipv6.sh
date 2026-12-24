#!/usr/bin/env bash
# M6 F0 spikes SP7 (IPv6 in the dataplane) and SP8, netns half (Happy
# Eyeballs with a broken IPv6 path). Plain netns +
# WireGuard, no relnet code: it checks the recipe streams V (netcfg, /128)
# and F (nft inet with ip6, fwd with forwarding/accept_ra/NAT66) will render.
#
#   scripts/dev-linux.sh ipv6-spike                 (privileged container)
#   BACKENDS="kernel:kernel" scripts/spike-ipv6.sh  (Linux root; needs radvd, tcpdump)
#   RA_WAIT=600 ...                                 the full 10 min for accept_ra=2
#
# Topology (one netns each; documentation prefixes stand for the Internet):
#
#   client ─ 192.0.2.0/24 ─ isp ─ 198.51.100.0/24 ─ exit ─ 2001:db8:1::/64 ─ isp6 ═ 2001:db8:4::/64 (MTU 1280) ═ mid ─ 2001:db8:2::/64 ─ inet6 (::10)
#   client relnet0 100.64.0.1 + fd8a:1b2c:3d4e:7::6440:1/128 ══ WireGuard (IPv4 underlay) ══ exit relnet1 100.64.0.2 + fd8a:1b2c:3d4e:7::6440:2/128
#
# BACKENDS is a list of client:exit pairs (kernel or userspace each), so the
# mixed pair checks kernel ↔ userspace interop.
#
# SP7: (1) dual stack over WireGuard: ping6 and TCP over the ULA /128s.
# (2) nft inet: one table filters both families (ip6 rules next to ip).
# (3) exit: ::/0 in the exit peer's AllowedIPs + policy routing (wg-quick
# recipe, ip -6 rule), forwarding=1, NAT66 masquerade: Internet v6 leaves
# with the exit's global address (curl -6). (4) PMTU: a 1400-byte packet
# meets a 1280 MTU link beyond the exit; the ICMPv6 Packet Too Big comes back
# through NAT66 (conntrack related) and the tunnel, the client caches mtu
# 1280 and a TCP upload completes. (5) accept_ra: with forwarding=1, an
# uplink with accept_ra=1 stops taking RAs and loses its default route when
# it expires (H19); with accept_ra=2 it keeps it (radvd with short lifetimes:
# 9 s router lifetime, RA_WAIT seconds ≈ many lifetimes).
# SP8: db.mesh with A and AAAA, IPv6 to the service dropped: curl and a Go
# client still connect (over IPv4) in < 1 s; which family each prefers when
# both work (RFC 6724: ULA precedence 3 < IPv4 35; glibc's default table).
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "spike-ipv6: needs root" >&2; exit 2; }
for c in nft wg radvd curl; do
	command -v "$c" >/dev/null || { echo "spike-ipv6: needs $c" >&2; exit 2; }
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BACKENDS=${BACKENDS:-kernel:kernel userspace:userspace kernel:userspace}
RA_WAIT=${RA_WAIT:-60}
IF=relnet0
RIF=relnet1
ULA=fd8a:1b2c:3d4e:7
C6=$ULA::6440:1
E6=$ULA::6440:2
TABLE=relnet_relnet1
MARK=0xca6c
RT=51820
umask 077
work=$(mktemp -d)
fails=0
results=()

ns() { local n=$1; shift; ip netns exec "spv-$n" "$@"; }
NSS="client isp exit isp6 mid inet6"
netns_down() {
	for n in $NSS; do
		ip netns pids "spv-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "spv-$n" 2>/dev/null || true
	done
	rm -rf /etc/netns/spv-client
}
trap 'netns_down; rm -rf "$work"' EXIT

check() { # check <name> <ok|fail> <cmd...>
	local name=$1 want=$2 got
	shift 2
	if "$@" >"$work/out" 2>&1; then got=ok; else got=fail; fi
	if [ "$got" = "$want" ]; then
		results+=("PASS  $name")
	else
		results+=("FAIL  $name (want $want, got $got: $(tr '\n' ' ' <"$work/out" | cut -c1-200))")
		fails=$((fails + 1))
	fi
}
note() { results+=("NOTE  $*"); }

cat >"$work/spk.go" <<'GO'
// spk server ADDR...      TCP: write the peer's IP and close.
// spk http ADDR           HTTP: answer the peer's IP.
// spk sink ADDR           TCP: read until EOF, answer the byte count.
// spk dial ADDR           print what the server says.
// spk upload ADDR N       send N bytes, print the count the sink saw.
// spk he HOST:PORT        net.Dial("tcp"): print "<seconds> <remote ip>".
package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

func listen(a string, h func(net.Conn)) {
	ln, err := net.Listen("tcp", a)
	if err != nil {
		panic(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go h(c)
	}
}

func peer(c net.Conn) string { h, _, _ := net.SplitHostPort(c.RemoteAddr().String()); return h }

func main() {
	switch os.Args[1] {
	case "server":
		for _, a := range os.Args[2:] {
			go listen(a, func(c net.Conn) { fmt.Fprintln(c, peer(c)); c.Close() })
		}
		select {}
	case "http":
		panic(http.ListenAndServe(os.Args[2], http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h, _, _ := net.SplitHostPort(r.RemoteAddr)
			fmt.Fprintln(w, h)
		})))
	case "sink":
		listen(os.Args[2], func(c net.Conn) {
			n, _ := io.Copy(io.Discard, c)
			fmt.Fprintln(c, n)
			c.Close()
		})
	case "dial":
		c, err := net.DialTimeout("tcp", os.Args[2], 2*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		l, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(l[:len(l)-1])
	case "upload":
		n, _ := strconv.Atoi(os.Args[3])
		c, err := net.DialTimeout("tcp", os.Args[2], 2*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		c.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := c.Write(make([]byte, n)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		c.(*net.TCPConn).CloseWrite()
		l, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(l[:len(l)-1])
	case "he":
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", os.Args[2], 5*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("%.3f %s", time.Since(t0).Seconds(), peer(c))
		c.Close()
	}
}
GO
(cd "$work" && CGO_ENABLED=0 go build -o spk spk.go)
if [[ " $BACKENDS " == *userspace* ]]; then
	(cd "$ROOT" && CGO_ENABLED=0 go build -o "$work/wireguard-go" golang.zx2c4.com/wireguard)
fi

topo_up() {
	local n
	for n in $NSS; do
		ip netns add "spv-$n"
		ns "$n" ip link set lo up
		ns "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
	done
	link() { # link <ns-a> <addr-a> <ns-b> <addr-b> [mtu]
		ip link add "v-$1-$3" netns "spv-$1" type veth peer name "v-$3-$1" netns "spv-$3"
		ns "$1" ip addr add "$2" dev "v-$1-$3" nodad 2>/dev/null || ns "$1" ip addr add "$2" dev "v-$1-$3"
		ns "$3" ip addr add "$4" dev "v-$3-$1" nodad 2>/dev/null || ns "$3" ip addr add "$4" dev "v-$3-$1"
		if [ -n "${5:-}" ]; then
			ns "$1" ip link set "v-$1-$3" mtu "$5"
			ns "$3" ip link set "v-$3-$1" mtu "$5"
		fi
		ns "$1" ip link set "v-$1-$3" up
		ns "$3" ip link set "v-$3-$1" up
	}
	link client 192.0.2.1/24 isp 192.0.2.254/24
	link exit 198.51.100.2/24 isp 198.51.100.254/24
	link exit 2001:db8:1::2/64 isp6 2001:db8:1::254/64
	link isp6 2001:db8:4::1/64 mid 2001:db8:4::2/64 1280
	link mid 2001:db8:2::1/64 inet6 2001:db8:2::10/64
	ns isp sysctl -qw net.ipv4.ip_forward=1
	for n in isp6 mid; do ns "$n" sysctl -qw net.ipv6.conf.all.forwarding=1; done
	ns exit sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
	ns client ip route add default via 192.0.2.254
	ns exit ip route add default via 198.51.100.254
	ns exit ip -6 route add default via 2001:db8:1::254
	ns isp6 ip -6 route add 2001:db8:2::/64 via 2001:db8:4::2
	ns mid ip -6 route add default via 2001:db8:4::1
	ns inet6 ip -6 route add default via 2001:db8:2::1
	ns inet6 "$work/spk" server '[2001:db8:2::10]:80' &
	ns inet6 "$work/spk" http '[2001:db8:2::10]:8081' &
	ns inet6 "$work/spk" sink '[2001:db8:2::10]:9000' &
	sleep 2 # link-local addresses (DAD) before routes via them are used
}

wg_up() { # wg_up <client backend> <exit backend>
	local n b
	for n in client exit; do
		if [ "$n" = client ]; then b=$1; i=$IF; else b=$2; i=$RIF; fi
		if [ "$b" = kernel ]; then
			ns "$n" ip link add "$i" type wireguard
		else
			ns "$n" env WG_PROCESS_FOREGROUND=1 "$work/wireguard-go" -f "$i" >"$work/wg-$n.log" 2>&1 &
			for _ in $(seq 50); do ns "$n" ip link show "$i" >/dev/null 2>&1 && break; sleep 0.1; done
		fi
		wg genkey >"$work/$n.key"
		wg pubkey <"$work/$n.key" >"$work/$n.pub"
	done
	ns client ip addr add 100.64.0.1/32 dev "$IF"
	ns client ip addr add "$C6/128" dev "$IF" nodad
	ns exit ip addr add 100.64.0.2/32 dev "$RIF"
	ns exit ip addr add "$E6/128" dev "$RIF" nodad
	ns client wg set "$IF" listen-port 51820 private-key "$work/client.key" \
		peer "$(cat "$work/exit.pub")" endpoint 198.51.100.2:51820 \
		allowed-ips "100.64.0.2/32,$E6/128" persistent-keepalive 1
	ns exit wg set "$RIF" listen-port 51820 private-key "$work/exit.key" \
		peer "$(cat "$work/client.pub")" allowed-ips "100.64.0.1/32,$C6/128"
	ns client ip link set "$IF" mtu 1420 up
	ns exit ip link set "$RIF" mtu 1420 up
	ns client ip route add 100.64.0.2/32 dev "$IF"
	ns client ip -6 route add "$E6/128" dev "$IF"
	ns exit ip route add 100.64.0.1/32 dev "$RIF"
	ns exit ip -6 route add "$C6/128" dev "$RIF"
	ns exit "$work/spk" server 100.64.0.2:8080 "[$E6]:8080" 100.64.0.2:22 "[$E6]:22" &
	ns exit "$work/spk" http :8081 &
	sleep 0.3
}

# The exit's table: input for both families (the M4 rules, now with ip6
# rules next to the ip ones), forward with ip6 (no more "nfproto ipv6
# drop"), the internet sets per family and one masquerade for both (NAT66).
nft_up() { # nft_up <block v6 to :8081 (1/0)>
	local he=""
	[ "$1" = 1 ] && he="ip6 saddr $C6 tcp dport 8081 drop"
	ns exit nft -f - <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
	set internet6 {
		type ipv6_addr
		elements = { $C6 }
	}
	set not_internet6 {
		type ipv6_addr
		flags interval
		elements = { ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, 2001:db8::/32 , fc00::/7, fe80::/10, ff00::/8 }
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "$RIF" accept
		ct direction reply accept
		meta l4proto { icmp, ipv6-icmp } accept
		$he
		ip saddr 100.64.0.1 tcp dport { 8080, 8081 } accept
		ip6 saddr $C6 tcp dport { 8080, 8081 } accept
		drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname != "$RIF" oifname != "$RIF" accept
		ct state established,related accept
		iifname "$RIF" ip6 saddr @internet6 ip6 daddr != @not_internet6 accept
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
# The documentation prefix stands for the Internet here: drop it from
# not_internet6 for the spike (the real set keeps it).
nft_internet_doc() { ns exit nft delete element inet "$TABLE" not_internet6 '{ 2001:db8::/32 }'; }

exit_on() { # client side, wg-quick recipe for v6 (relnet's exit table)
	ns exit sysctl -qw net.ipv6.conf.all.forwarding=1
	ns client wg set "$IF" fwmark "$MARK" peer "$(cat "$work/exit.pub")" allowed-ips "100.64.0.2/32,$E6/128,::/0"
	ns client ip -6 route add ::/0 dev "$IF" table "$RT"
	ns client ip -6 rule add not fwmark "$MARK" table "$RT" priority 5209
	ns client ip -6 rule add table main suppress_prefixlength 0 priority 5208
}
exit_off() {
	ns client ip -6 rule del table main suppress_prefixlength 0 priority 5208
	ns client ip -6 rule del not fwmark "$MARK" table "$RT" priority 5209
	ns client ip -6 route del ::/0 dev "$IF" table "$RT"
	ns client wg set "$IF" fwmark 0 peer "$(cat "$work/exit.pub")" allowed-ips "100.64.0.2/32,$E6/128"
	ns exit sysctl -qw net.ipv6.conf.all.forwarding=0
}
seen() { # seen <want> <ns> <addr>
	local got
	got=$(ns "$2" "$work/spk" dial "$3") || return 1
	[ "$got" = "$1" ] || { echo "saw $got, want $1"; return 1; }
}

run_pair() {
	local cb=${1%%:*} eb=${1##*:} p=$1 t0
	t0=$(date +%s)
	topo_up
	wg_up "$cb" "$eb"
	nft_up 0
	check "$p: túnel IPv4 (ping 100.64.0.2)" ok ns client ping -c1 -w12 100.64.0.2
	# (1) dual stack over WireGuard
	check "$p SP7: ping6 $E6 por el túnel" ok ns client ping -6 -c2 -W2 "$E6"
	check "$p SP7: TCP v6 al exit; ve la ULA del cliente" ok seen "$C6" client "[$E6]:8080"
	check "$p SP7: TCP v4 al exit sigue igual" ok seen 100.64.0.1 client 100.64.0.2:8080
	# (2) nft inet ip6
	check "$p SP7: nft inet: [$E6]:22 bloqueado (ip6)" fail ns client "$work/spk" dial "[$E6]:22"
	check "$p SP7: nft inet: 100.64.0.2:22 bloqueado (ip)" fail ns client "$work/spk" dial 100.64.0.2:22
	ns client ip -6 route add 2001:db8:2::/64 dev "$IF" # AllowedIPs lacks it: wg drops, no leak
	check "$p SP7: sin ::/0 en AllowedIPs, Internet v6 no sale por el exit" fail seen 2001:db8:1::2 client '[2001:db8:2::10]:80'
	ns client ip -6 route del 2001:db8:2::/64 dev "$IF"
	# (3) exit with NAT66
	nft_internet_doc
	local cbefore
	cbefore=$(ns client sh -c "ip -6 rule; ip -6 route show table all | grep -v ' proto kernel' | sort")
	exit_on
	check "$p SP7: Internet v6 sale por el exit con su IP global (NAT66, no la ULA)" ok seen 2001:db8:1::2 client '[2001:db8:2::10]:80'
	check "$p SP7: curl -6 por el exit = IP del exit (NAT66)" ok sh -c \
		"ip netns exec spv-client curl -6 -s -m3 http://[2001:db8:2::10]:8081/ | grep -qx 2001:db8:1::2"
	check "$p SP7: endpoint WireGuard sigue por el underlay (mark)" ok sh -c \
		"ip netns exec spv-client ip route get 198.51.100.2 mark $MARK | grep -q v-client-isp"
	check "$p SP7: ULA del exit sigue directa (suppress_prefixlength)" ok seen "$C6" client "[$E6]:8080"
	# (4) PMTU through NAT66: 1400-byte packet, 1280 link between isp6 and mid
	ns client ip -6 route flush cache >/dev/null 2>&1 || true
	ns client ping -6 -c1 -W2 -s 1352 -M "do" 2001:db8:2::10 >"$work/ptb1" 2>&1 || true
	ns client ping -6 -c2 -W2 -s 1352 -M "do" 2001:db8:2::10 >"$work/ptb2" 2>&1 || true
	note "$p SP7 PMTU ping1: $(grep -Eo 'Packet too big|mtu=[0-9]+|[0-9]+ received' "$work/ptb1" | tr '\n' ' ')"
	check "$p SP7: el cliente cachea mtu 1280 hacia 2001:db8:2::10 (PTB volvió por NAT66 y el túnel)" ok sh -c \
		"ip netns exec spv-client ip -6 route get 2001:db8:2::10 | grep -q 'mtu 1280'"
	check "$p SP7: ping de 1400 B con -M do ya no pasa (1280) → tras el PTB se usa mtu 1280" ok sh -c \
		"grep -qE 'mtu=1280|too big|Message too long' '$work/ptb1' '$work/ptb2'"
	ns client ip -6 route flush cache >/dev/null 2>&1 || true
	ns client ip -6 route flush table "$RT" cache >/dev/null 2>&1 || true
	check "$p SP7: subida TCP de 1 MB por el exit con MTU 1280 en medio" ok sh -c \
		"[ \"\$(ip netns exec spv-client '$work/spk' upload '[2001:db8:2::10]:9000' 1048576)\" = 1048576 ]"
	exit_off
	check "$p SP7: tras quitar el exit, cliente sin restos (ip -6 rule, tablas)" ok \
		[ "$(ns client sh -c "ip -6 rule; ip -6 route show table all | grep -v ' proto kernel' | sort")" = "$cbefore" ]

	# SP8: Happy Eyeballs (only once per pair; cheap)
	mkdir -p /etc/netns/spv-client
	printf '127.0.0.1 localhost\n::1 localhost\n100.64.0.2 db.mesh\n%s db.mesh\n' "$E6" >/etc/netns/spv-client/hosts
	local r
	r=$(ns client curl -s -m5 -o /dev/null -w '%{time_connect} %{remote_ip}' http://db.mesh:8081/ || true)
	note "$p SP8: ambas familias abiertas: curl conecta en/por: $r"
	r=$(ns client "$work/spk" he db.mesh:8081 || true)
	note "$p SP8: ambas familias abiertas: Go conecta en/por: $r"
	nft_up 1 # IPv6 to :8081 silently dropped
	r=$(ns client curl -s -m5 -o /dev/null -w '%{time_connect} %{remote_ip}' http://db.mesh:8081/ || true)
	check "$p SP8: IPv6 bloqueado: curl conecta por IPv4 en < 1 s ($r)" ok awk -v r="$r" \
		'BEGIN { split(r, a, " "); exit !(a[2] == "100.64.0.2" && a[1] < 1) }'
	r=$(ns client "$work/spk" he db.mesh:8081 || true)
	check "$p SP8: IPv6 bloqueado: Go conecta por IPv4 en < 1 s ($r)" ok awk -v r="$r" \
		'BEGIN { split(r, a, " "); exit !(a[2] == "100.64.0.2" && a[1] < 1) }'
	netns_down
	results+=("----  $p: $(($(date +%s) - t0)) s")
}

# (5) accept_ra with forwarding (backend independent): exit learns its
# default route by RA from isp6, then turns forwarding on.
ra_case() { # ra_case <accept_ra>
	local a=$1 t0
	for n in exit isp6; do
		ip netns add "spv-$n"
		ns "$n" ip link set lo up
		ns "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
	done
	ip link add v-exit-isp6 netns spv-exit type veth peer name v-isp6-exit netns spv-isp6
	ns exit sysctl -qw net.ipv6.conf.all.forwarding=0 net.ipv6.conf.v-exit-isp6.accept_ra=1 net.ipv6.conf.v-exit-isp6.autoconf=1
	ns isp6 sysctl -qw net.ipv6.conf.all.forwarding=1
	ns isp6 ip addr add 2001:db8:1::254/64 dev v-isp6-exit nodad
	ns exit ip link set v-exit-isp6 up
	ns isp6 ip link set v-isp6-exit up
	cat >"$work/radvd.conf" <<EOF
interface v-isp6-exit {
	AdvSendAdvert on;
	MinRtrAdvInterval 3;
	MaxRtrAdvInterval 4;
	AdvDefaultLifetime 9;
	prefix 2001:db8:1::/64 { AdvValidLifetime 20; AdvPreferredLifetime 15; };
};
EOF
	ns isp6 radvd -n -C "$work/radvd.conf" -p "$work/radvd.pid" -m stderr >"$work/radvd.log" 2>&1 &
	for _ in $(seq 40); do ns exit ip -6 route show default | grep -q proto && break; sleep 0.5; done
	check "RA: el exit aprende la ruta por defecto v6 por RA" ok sh -c "ip netns exec spv-exit ip -6 route show default | grep -q 'proto ra'"
	ns exit sysctl -qw "net.ipv6.conf.v-exit-isp6.accept_ra=$a"
	ns exit sysctl -qw net.ipv6.conf.all.forwarding=1
	t0=$(date +%s)
	local w=$RA_WAIT
	[ "$a" = 1 ] && w=25
	sleep "$w"
	local got
	got=$(ns exit ip -6 route show default; ns exit ip -6 addr show dev v-exit-isp6 scope global)
	if [ "$a" = 1 ]; then
		check "RA H19: accept_ra=1 + forwarding=1 → ruta por defecto perdida tras ${w}s (lifetime 9 s)" fail \
			sh -c "ip netns exec spv-exit ip -6 route show default | grep -q 'proto ra'"
	else
		check "RA: accept_ra=2 + forwarding=1 → ruta por defecto y dirección SLAAC siguen tras $(($(date +%s) - t0))s" ok \
			sh -c "ip netns exec spv-exit ip -6 route show default | grep -q 'proto ra' && ip netns exec spv-exit ip -6 addr show dev v-exit-isp6 scope global | grep -q 2001:db8:1:"
	fi
	note "RA accept_ra=$a: $(echo "$got" | tr '\n' ' ' | tr -s ' ' | cut -c1-200)"
	for n in exit isp6; do
		ip netns pids "spv-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "spv-$n" 2>/dev/null || true
	done
}

for p in $BACKENDS; do
	if [[ "$p" == *kernel* ]] && ! ip link add spv-probe type wireguard 2>/dev/null; then
		results+=("SKIP  $p: no wireguard module")
		continue
	fi
	ip link del spv-probe 2>/dev/null || true
	run_pair "$p"
done
ra_case 1
ra_case 2

printf '%s\n' "${results[@]}"
if [ "$fails" != 0 ]; then echo "spike-ipv6: $fails FAIL"; exit 1; fi
echo "spike-ipv6: OK"

#!/usr/bin/env bash
# M7 F0 spikes SP1 (site-to-site), SP2 (real source IP) and SP3 (MTU/MSS)
#. Plain netns + WireGuard + nft, no relnet code: it
# checks the recipes stream F (fwd, filter.Site, LAN → mesh with @lan_keep,
# return routes) will render.
#
#   scripts/dev-linux.sh site-spike                 (SP1 + SP3, privileged container)
#   scripts/dev-linux.sh realip-spike               (SP2)
#   BACKENDS=kernel scripts/spike-site.sh site mss  (Linux root)
#
# Topology (one netns each):
#
#   lana (a1 10.1.0.7, printer 10.1.0.8) ─ 10.1.0.0/24 ─ r1 ─┐
#   lanb (b1 10.2.0.5)                   ─ 10.2.0.0/24 ─ r2 ─┤
#                                         laptop, logs, evil ─┼─ isp ─ inet (203.0.113.1, "Internet")
#   mesh: r1 100.64.0.1, r2 .2, laptop .9, logs .20, evil .66 (WireGuard over the isp)
#
# The LANs' default gateway is their router (MTU 1500); the tunnel is 1280.
# Each router gets the table F would render: forward chain (anti-transit,
# established, @fwd_port mesh → LAN with prefix sources, @lan_port LAN →
# mesh with prefix destinations: concatenated interval sets), the LAN →
# mesh masquerade with the @lan_keep exception, the fwd NAT table split by
# @routes (exit always masquerades) and the MSS clamp chain.
#
# Modes (arguments, default "site mss realip"):
#   site    SP1: a1 → b1:443 with masquerade (b1 sees r2) and with real IP on
#           both routers (b1 sees 10.1.0.7); :22, b1 → a1, LAN B → LAN A
#           injected at r1, mesh → mesh through r1 and a spoofed 10.1.0.7
#           from another peer are dropped; revoking + conntrack -D cuts an
#           open flow.
#   realip  SP2: mesh → LAN without masquerade while the exit keeps it (and
#           the M5 single masquerade off breaks the exit); LAN → mesh keeps
#           10.1.0.8 only towards a node with the return route; without it
#           (old agent) the router masquerades as M6; keep_src without the
#           return route fails closed; 0 spoofed 10.1/24 packets accepted
#           from a peer that is not r1.
#   mss     SP3: iperf3 200 MB a1 → b1 (and back) with ICMP frag-needed
#           dropped in both LANs: without clamp it stalls; with
#           "tcp option maxseg size set rt mtu" it goes through at ≥ 90 % of
#           the unclamped throughput with PMTUD working.
# Netstack (gVisor) destinations are not covered here: stream E1/F.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "spike-site: needs root" >&2; exit 2; }
for c in nft wg conntrack tcpdump iperf3 jq; do
	command -v "$c" >/dev/null || { echo "spike-site: needs $c" >&2; exit 2; }
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BACKENDS=${BACKENDS:-kernel userspace}
MODES=${*:-site mss realip}
# One interface name per node: wireguard-go's UAPI socket
# (/var/run/wireguard/<if>.sock) is shared by every netns.
declare -A IFN=([r1]=relnet1 [r2]=relnet2 [laptop]=relnet3 [logs]=relnet4 [evil]=relnet5)
declare -A MIP=([r1]=100.64.0.1 [r2]=100.64.0.2 [laptop]=100.64.0.9 [logs]=100.64.0.20 [evil]=100.64.0.66)
declare -A WAN=([r1]=198.51.100 [r2]=198.51.101 [laptop]=192.0.2 [logs]=192.0.3 [evil]=192.0.4)
MESH="r1 r2 laptop logs evil"
NSS="$MESH lana lanb isp inet"
umask 077
work=$(mktemp -d)
fails=0
results=()

ns() { local n=$1; shift; ip netns exec "sps-$n" "$@"; }
netns_down() {
	for n in $NSS; do
		ip netns pids "sps-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "sps-$n" 2>/dev/null || true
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
note() { results+=("INFO  $*"); }

# spk: the M6 SP4 helper (answers with the peer's IP).
# shellcheck disable=SC2016 # sed pattern, not an expansion
sed -n '/^cat >"\$work\/spk.go" <<.GO.$/,/^GO$/p' "$ROOT/scripts/spike-lan-ingress.sh" | sed '1d;$d' >"$work/spk.go"
(cd "$work" && CGO_ENABLED=0 go build -o spk spk.go)
if [[ " $BACKENDS " == *" userspace "* ]]; then
	(cd "$ROOT" && CGO_ENABLED=0 go build -o "$work/wireguard-go" golang.zx2c4.com/wireguard)
fi

# sees <ns> <tcp|udp> <src> <addr> <want>: the server must see <want>.
sees() {
	local got
	got=$(ns "$1" "$work/spk" dial "$2" "$3" "$4") || return 1
	[ "$got" = "$5" ] || { echo "saw $got, want $5"; return 1; }
}
dial() { ns "$1" "$work/spk" dial "$2" "$3" "$4"; }

topo_up() {
	local n
	for n in $NSS; do
		ip netns add "sps-$n"
		ns "$n" ip link set lo up
	done
	link() { # link <ns-a> <addr-a> <ns-b> <addr-b>
		ip link add "v-$1-$3" netns "sps-$1" type veth peer name "v-$3-$1" netns "sps-$3"
		ns "$1" ip addr add "$2" dev "v-$1-$3"
		ns "$3" ip addr add "$4" dev "v-$3-$1"
		ns "$1" ip link set "v-$1-$3" up
		ns "$3" ip link set "v-$3-$1" up
	}
	for n in $MESH; do
		link "$n" "${WAN[$n]}.1/24" isp "${WAN[$n]}.254/24"
		ns "$n" ip route add default via "${WAN[$n]}.254"
	done
	link inet 203.0.113.1/24 isp 203.0.113.254/24
	ns inet ip route add default via 203.0.113.254
	link lana 10.1.0.7/24 r1 10.1.0.1/24
	ns lana ip addr add 10.1.0.8/24 dev v-lana-r1
	link lanb 10.2.0.5/24 r2 10.2.0.1/24
	ns lana ip route add default via 10.1.0.1
	ns lanb ip route add default via 10.2.0.1
	ns isp sysctl -qw net.ipv4.ip_forward=1
	for n in r1 r2; do ns "$n" sysctl -qw net.ipv4.ip_forward=1; done
}

# peer <node> <peer> <allowed-ips>: (re)set one peer and its routes on <node>.
peer() {
	local n=$1 p=$2 a=$3 pfx
	ns "$n" wg set "${IFN[$n]}" peer "$(cat "$work/$p.pub")" endpoint "${WAN[$p]}.1:51820" \
		allowed-ips "$a" persistent-keepalive 1
	for pfx in ${a//,/ }; do ns "$n" ip route replace "$pfx" dev "${IFN[$n]}"; done
}
unroute() { ns "$1" ip route del "$2" dev "${IFN[$1]}" 2>/dev/null || true; }

wg_up() { # wg_up <backend>
	local n
	for n in $MESH; do
		if [ "$1" = kernel ]; then
			ns "$n" ip link add "${IFN[$n]}" type wireguard
		else
			ns "$n" env WG_PROCESS_FOREGROUND=1 "$work/wireguard-go" -f "${IFN[$n]}" >"$work/wg-$n.log" 2>&1 &
			for _ in $(seq 50); do ns "$n" ip link show "${IFN[$n]}" >/dev/null 2>&1 && break; sleep 0.1; done
		fi
		wg genkey >"$work/$n.key"
		wg pubkey <"$work/$n.key" >"$work/$n.pub"
		ns "$n" wg set "${IFN[$n]}" listen-port 51820 private-key "$work/$n.key"
		ns "$n" ip addr add "${MIP[$n]}/32" dev "${IFN[$n]}"
		ns "$n" ip link set "${IFN[$n]}" mtu 1280 up
	done
	# Base map: everybody sees the routers; r1 sees logs/laptop; evil sees
	# r2 (with r2's LAN: -accept-routes) and logs.
	peer r1 r2 100.64.0.2/32,10.2.0.0/24 # site_routes: 10.2/24 without -accept-routes (Q11)
	peer r1 laptop 100.64.0.9/32
	peer r1 logs 100.64.0.20/32
	peer r2 r1 100.64.0.1/32
	peer r2 laptop 100.64.0.9/32
	peer r2 evil 100.64.0.66/32
	peer laptop r1 100.64.0.1/32
	peer laptop r2 100.64.0.2/32,10.2.0.0/24,203.0.113.0/24 # accept-routes + "exit" (Internet = 203.0.113/24)
	peer logs r1 100.64.0.1/32
	peer logs evil 100.64.0.66/32
	peer evil r2 100.64.0.2/32,10.2.0.0/24
	peer evil logs 100.64.0.20/32
	ns lanb "$work/spk" server 10.2.0.5:443 10.2.0.5:22 &
	ns lana "$work/spk" server 10.1.0.7:443 10.1.0.7:22 &
	ns logs "$work/spk" server 100.64.0.20:514 100.64.0.20:22 &
	ns laptop "$work/spk" server 100.64.0.9:514 &
	ns inet "$work/spk" server 203.0.113.1:80 &
	sleep 0.3
}

# router_nft <router> <uplink> <snat_routes true|false> <routes> <fwd_port> <lan_port> <lan_keep> <lan_src> <exit_src> <clamp 0|1>
# Elements are comma-separated nft elements ("" = empty set).
router_nft() {
	local n=$1 up=$2 snat=$3 routes=$4 fp=$5 lp=$6 lk=$7 ls=$8 ex=$9 clamp=${10}
	local rif=${IFN[$n]} self=${MIP[$n]}
	el() { [ -z "$1" ] || echo "elements = { $1 }"; }
	local snatrule="" clamprules=""
	[ "$snat" = true ] && snatrule="iifname \"$rif\" oifname != \"$rif\" ip daddr @routes masquerade"
	if [ "$clamp" = 1 ]; then
		clamprules="oifname \"$rif\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
		iifname \"$rif\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu"
	fi
	ns "$n" nft -f - <<EOF
table inet relnet_$rif
delete table inet relnet_$rif
table ip relnet_nat_$rif
delete table ip relnet_nat_$rif
table inet relnet_$rif {
	set fwd_port {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval
		$(el "$fp")
	}
	set lan_port {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval,timeout
		$(el "$lp")
	}
	set lan_keep {
		type ipv4_addr . ipv4_addr
		flags interval
		$(el "$lk")
	}
	set lan_src {
		type ipv4_addr
		flags interval
		$(el "$ls")
	}
	set exit_src {
		type ipv4_addr
		flags interval
		$(el "$ex")
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "$rif" accept
		ct direction reply accept
		ip daddr != $self drop
		meta l4proto icmp accept
		drop
	}
	chain mss {
		type filter hook forward priority mangle; policy accept;
		$clamprules
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "$rif" oifname "$rif" drop
		iifname != "$rif" oifname != "$rif" accept
		ct state established,related accept
		iifname "$rif" meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @fwd_port accept
		iifname "$rif" oifname "$up" ip saddr @exit_src accept
		iifname != "$rif" oifname "$rif" ct state new meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @lan_port accept
		iifname "$rif" drop
		oifname "$rif" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "$rif" ip saddr . ip daddr @lan_keep accept
		oifname "$rif" ip saddr @lan_src masquerade
	}
}
table ip relnet_nat_$rif {
	set routes {
		type ipv4_addr
		flags interval
		$(el "$routes")
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		iifname "$rif" oifname != "$rif" ip daddr != @routes masquerade
		$snatrule
	}
}
EOF
}

# Old M5 fwd NAT (one masquerade for routes and exit), -snat=false: none.
m5_nat_off() { ns "$1" nft delete table ip "relnet_nat_${IFN[$1]}"; }

# node_in <node> <rules...>: a plain node's input filter from its tunnel
# (filter.Rule.In with SrcPrefix): one "ip saddr X th dport P" per rule.
node_in() {
	local n=$1 rif=${IFN[$1]} r body=""
	shift
	for r in "$@"; do body+="		iifname \"$rif\" meta l4proto { tcp, udp } $r accept"$'\n'; done
	ns "$n" nft -f - <<EOF
table inet relnet_$rif
delete table inet relnet_$rif
table inet relnet_$rif {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "$rif" accept
		ct state established,related accept
		meta l4proto icmp accept
$body		iifname "$rif" counter drop
	}
}
EOF
}

# outcount <ns> <if> <filter> <secs> <cmd...>: packets matching <filter>
# leaving (-Q out) or seen (-Q in) on <if> while <cmd> runs.
pcount() {
	local n=$1 i=$2 q=$3 f=$4
	shift 4
	ns "$n" timeout 6 tcpdump -Q "$q" -lni "$i" -nn "$f" >"$work/pcap" 2>/dev/null &
	local tp=$!
	sleep 1
	"$@" >/dev/null 2>&1 || true
	sleep 1
	kill "$tp" 2>/dev/null || true
	wait "$tp" 2>/dev/null || true
	grep -c . "$work/pcap" || true
}
zero() { [ "$1" = 0 ] || { echo "$1 packets"; return 1; }; }

hold_cut() { # hold_cut <revoke cmd>: open a1 → b1:443, revoke, ask again
	ns lana "$work/spk" hold 10.1.0.7 10.2.0.5:443 2 >"$work/hold" &
	local hp=$!
	sleep 0.7
	"$@"
	wait "$hp" || true
	cat "$work/hold"
}

# ---------------------------------------------------------------- SP1
site_common() { # site_common <b> <label> <want b1 sees>
	local b=$1 l=$2 want=$3 c
	check "$b SP1 $l: a1→b1:443/tcp pasa, b1 ve $want" ok sees lana tcp 10.1.0.7 10.2.0.5:443 "$want"
	check "$b SP1 $l: a1→b1:443/udp pasa" ok sees lana udp 10.1.0.7 10.2.0.5:443 "$want"
	check "$b SP1 $l: printer(10.1.0.8)→b1:443 pasa (prefijo . prefijo . puerto)" ok \
		sees lana tcp 10.1.0.8 10.2.0.5:443 "${want/10.1.0.7/10.1.0.8}"
	check "$b SP1 $l: a1→b1:22 bloqueado" fail dial lana tcp 10.1.0.7 10.2.0.5:22
	check "$b SP1 $l: b1→a1:443 bloqueado (un sentido)" fail dial lanb tcp 10.2.0.5 10.1.0.7:443
	# LAN B → LAN A injected straight at r1: r2 itself sends from 10.2.0.1,
	# which r1's AllowedIPs for r2 accept (site_routes); r1's forward drops.
	peer r2 r1 100.64.0.1/32,10.1.0.0/24
	check "$b SP1 $l: r1 no reenvía 10.2/24 → a1:22 aunque WireGuard lo acepte" fail dial r2 tcp 10.2.0.1 10.1.0.7:22
	check "$b SP1 $l: r1 no reenvía 10.2/24 → a1:443 (no hay regla B→A)" fail dial r2 tcp 10.2.0.1 10.1.0.7:443
	[ "$l" = "ip-real" ] || { peer r2 r1 100.64.0.1/32; unroute r2 10.1.0.0/24; }
	# mesh → mesh through r1: laptop routes logs via r1.
	peer laptop r1 100.64.0.1/32,100.64.0.20/32
	c=$(pcount r1 "${IFN[r1]}" out "dst host 100.64.0.20 and src host 100.64.0.9" dial laptop udp "" 100.64.0.20:514)
	check "$b SP1 $l: r1 no reenvía malla→malla (laptop→logs vía r1: $c paquetes salen)" ok zero "$c"
	peer laptop r1 100.64.0.1/32
	unroute laptop 100.64.0.20/32
	# Revocation: element gone without conntrack -D keeps the open flow;
	# with conntrack -D on r1 it is cut. Then the same on r2 only.
	local lp="10.1.0.0/24 . 10.2.0.0/24 . 443"
	c=$(hold_cut ns r1 nft delete element inet relnet_relnet1 lan_port "{ $lp }")
	check "$b SP1 $l: revocar en r1 sin conntrack -D: el flujo sobrevive ($c)" ok grep -q 'second=[0-9]' <<<"$c"
	check "$b SP1 $l: revocado en r1: conexión nueva bloqueada" fail dial lana tcp 10.1.0.7 10.2.0.5:443
	ns r1 nft add element inet relnet_relnet1 lan_port "{ $lp }"
	c=$(hold_cut sh -c "ip netns exec sps-r1 nft delete element inet relnet_relnet1 lan_port '{ $lp }' && ip netns exec sps-r1 conntrack -D -s 10.1.0.0/24 >/dev/null 2>&1")
	check "$b SP1 $l: revocar en r1 + conntrack -D -s 10.1.0.0/24 corta el flujo abierto ($c)" ok grep -q 'second=ERR' <<<"$c"
	ns r1 nft add element inet relnet_relnet1 lan_port "{ $lp }"
	local fsrc=100.64.0.1
	[ "$l" = "ip-real" ] && fsrc=10.1.0.0/24
	c=$(hold_cut sh -c "ip netns exec sps-r2 nft delete element inet relnet_relnet2 fwd_port '{ $fsrc . 10.2.0.0/24 . 443 }' && ip netns exec sps-r2 conntrack -D -d 10.2.0.0/24 >/dev/null 2>&1")
	check "$b SP1 $l: revocar solo en r2 + conntrack -D -d 10.2.0.0/24 corta el flujo abierto ($c)" ok grep -q 'second=ERR' <<<"$c"
	ns r2 nft add element inet relnet_relnet2 fwd_port "{ $fsrc . 10.2.0.0/24 . 443 }"
}

sp1() {
	local b=$1 c
	# Masquerade on both (default, Q6): r1 LAN → mesh (M6 chain with a
	# prefix daddr), r2 mesh → LAN (M5 chain, source = r1's mesh IP).
	router_nft r1 v-r1-isp true 10.1.0.0/24 "" "10.1.0.0/24 . 10.2.0.0/24 . 443" "" 10.1.0.0/24 "" 0
	router_nft r2 v-r2-isp true 10.2.0.0/24 "100.64.0.1 . 10.2.0.0/24 . 443" "" "" "" "" 0
	site_common "$b" disfraz 10.2.0.1
	# Real IP on both (snat_routes=false, lan_src): @lan_keep on r1,
	# return_routes 10.1/24 on r2 (AllowedIPs + route), r2's @fwd_port with
	# a prefix source.
	router_nft r1 v-r1-isp false 10.1.0.0/24 "" "10.1.0.0/24 . 10.2.0.0/24 . 443" "10.1.0.0/24 . 10.2.0.0/24" 10.1.0.0/24 "" 0
	router_nft r2 v-r2-isp false 10.2.0.0/24 "10.1.0.0/24 . 10.2.0.0/24 . 443" "" "" "" "" 0
	peer r2 r1 100.64.0.1/32,10.1.0.0/24
	site_common "$b" ip-real 10.1.0.7
	check "$b SP1 ip-real: b1→a1:443 bloqueado aunque r2 tiene ruta de vuelta a 10.1/24 (r2 sin @lan_port)" fail \
		dial lanb tcp 10.2.0.5 10.1.0.7:443
	# Another peer (evil) spoofing a1 towards b1: r2's WireGuard drops it.
	ns evil ip addr add 10.1.0.7/32 dev lo
	c=$(pcount r2 "${IFN[r2]}" in "src net 10.1.0.0/24" dial evil tcp 10.1.0.7 10.2.0.5:443)
	check "$b SP1 ip-real: evil con origen 10.1.0.7 → b1: 0 paquetes entran en r2 ($c)" ok zero "$c"
	ns evil ip addr del 10.1.0.7/32 dev lo
	peer r2 r1 100.64.0.1/32
	unroute r2 10.1.0.0/24
}

# ---------------------------------------------------------------- SP2
sp2() {
	local b=$1 c
	# r2: router + exit. Laptop → b1:443 and laptop → Internet.
	ns r2 conntrack -F >/dev/null 2>&1 || true
	router_nft r2 v-r2-isp true 10.2.0.0/24 "100.64.0.9 . 10.2.0.0/24 . 443" "" "" "" 100.64.0.9 0
	check "$b SP2 snat_routes=true: laptop→b1 visto como r2 (10.2.0.1)" ok sees laptop tcp "" 10.2.0.5:443 10.2.0.1
	check "$b SP2 snat_routes=true: exit → inet visto como r2 (198.51.101.1)" ok sees laptop tcp "" 203.0.113.1:80 198.51.101.1
	router_nft r2 v-r2-isp false 10.2.0.0/24 "100.64.0.9 . 10.2.0.0/24 . 443" "" "" "" 100.64.0.9 0
	check "$b SP2 snat_routes=false: laptop→b1 visto como 100.64.0.9" ok sees laptop tcp "" 10.2.0.5:443 100.64.0.9
	check "$b SP2 snat_routes=false: laptop→b1/udp visto como 100.64.0.9" ok sees laptop udp "" 10.2.0.5:443 100.64.0.9
	check "$b SP2 snat_routes=false: el exit sigue NATeando (inet ve 198.51.101.1)" ok sees laptop tcp "" 203.0.113.1:80 198.51.101.1
	check "$b SP2 snat_routes=false: laptop→b1:22 bloqueado" fail dial laptop tcp "" 10.2.0.5:22
	ns r2 conntrack -F >/dev/null 2>&1 || true
	m5_nat_off r2
	check "$b SP2 control H6: sin masquerade (M5 -snat=false) el exit no da Internet" fail dial laptop tcp "" 203.0.113.1:80
	check "$b SP2 control H6: sin masquerade la LAN sigue viendo 100.64.0.9" ok sees laptop tcp "" 10.2.0.5:443 100.64.0.9

	# LAN → mesh with the real IP on r1: printer → logs:514 (logs has lan_src
	# and the return route), printer → laptop:514 (old agent: SNAT as M6).
	router_nft r1 v-r1-isp false 10.1.0.0/24 "" \
		"10.1.0.8 . 100.64.0.20 . 514, 10.1.0.8 . 100.64.0.20 . 22, 10.1.0.8 . 100.64.0.9 . 514" \
		"10.1.0.8 . 100.64.0.20" 10.1.0.8 "" 0
	peer logs r1 100.64.0.1/32,10.1.0.0/24 # return_routes
	node_in logs "ip saddr 10.1.0.8 th dport 514" "ip saddr 100.64.0.1 th dport 514"
	check "$b SP2 LAN→malla ip real: printer→logs:514/udp, logs ve 10.1.0.8" ok sees lana udp 10.1.0.8 100.64.0.20:514 10.1.0.8
	check "$b SP2 LAN→malla ip real: printer→logs:514/tcp, logs ve 10.1.0.8" ok sees lana tcp 10.1.0.8 100.64.0.20:514 10.1.0.8
	check "$b SP2 LAN→malla ip real: printer→logs:22 lo corta el filtro de logs (In con SrcPrefix)" fail \
		dial lana tcp 10.1.0.8 100.64.0.20:22
	check "$b SP2 LAN→malla: printer→laptop:514 (sin lan_src, sin ruta de vuelta) con SNAT, laptop ve 100.64.0.1" ok \
		sees lana udp 10.1.0.8 100.64.0.9:514 100.64.0.1
	check "$b SP2 LAN→malla: a1 (sin regla) → logs:514 bloqueado" fail dial lana tcp 10.1.0.7 100.64.0.20:514
	# keep_src towards a node without the return route: fails closed.
	ns r1 nft add element inet relnet_relnet1 lan_keep '{ 10.1.0.8 . 100.64.0.9 }'
	ns r1 conntrack -F >/dev/null 2>&1 || true
	c=$(pcount laptop "${IFN[laptop]}" in "src host 10.1.0.8" dial lana udp 10.1.0.8 100.64.0.9:514)
	check "$b SP2 keep_src sin ruta de vuelta en el destino: no llega nada (falla cerrado, $c paquetes)" ok zero "$c"
	ns r1 nft delete element inet relnet_relnet1 lan_keep '{ 10.1.0.8 . 100.64.0.9 }'
	# A peer that is not r1 spoofing the printer towards logs.
	ns evil ip addr add 10.1.0.8/32 dev lo
	c=$(pcount logs "${IFN[logs]}" in "src net 10.1.0.0/24" dial evil udp 10.1.0.8 100.64.0.20:514)
	check "$b SP2 evil con origen 10.1.0.8 → logs: 0 paquetes aceptados ($c)" ok zero "$c"
	ns evil ip addr del 10.1.0.8/32 dev lo
	c=$(ns logs nft list chain inet relnet_relnet4 input | grep -o 'packets [0-9]*' | tail -1)
	note "$b SP2 logs: contador del drop final de su input = $c (los rechazos de :22)"
	peer logs r1 100.64.0.1/32
	unroute logs 10.1.0.0/24
	ns logs nft delete table inet relnet_relnet4
}

# ---------------------------------------------------------------- SP3
# iperf <args...>: prints "<MB/s>" or "STALL" (200 MB, 40 s budget;
# "Terminated" on stderr is timeout killing the stalled client).
iperf() {
	local out
	ns lanb pkill -x iperf3 2>/dev/null || true
	ns lanb iperf3 -s -1 -B 10.2.0.5 -D
	sleep 0.3
	if out=$(ns lana timeout 40 iperf3 -c 10.2.0.5 -B 10.1.0.7 -n 200M -J --connect-timeout 3000 "$@" 2>/dev/null); then
		jq -r '.end.sum_received.bits_per_second / 8e6 | floor' <<<"$out"
	else
		echo STALL
	fi
}
best() { # best <args...>: best of 3 runs (the laptop is shared: noisy)
	local i r m=STALL
	for i in 1 2 3; do
		r=$(iperf "$@")
		[ "$r" = STALL ] && continue
		[ "$m" = STALL ] || [ "$r" -gt "$m" ] && m=$r
	done
	echo "$m"
}
mss_set() { # mss_set <clamp 0|1>
	router_nft r1 v-r1-isp true 10.1.0.0/24 "" "10.1.0.0/24 . 10.2.0.0/24 . 5201" "" 10.1.0.0/24 "" "$1"
	router_nft r2 v-r2-isp true 10.2.0.0/24 "100.64.0.1 . 10.2.0.0/24 . 5201" "" "" "" "" "$1"
	local n
	for n in lana lanb r1 r2; do ns "$n" ip route flush cache; ns "$n" conntrack -F >/dev/null 2>&1 || true; done
}
icmp_filter() { # icmp_filter <on|off>: frag-needed dropped in both LANs
	local n
	for n in lana lanb; do
		ns "$n" nft delete table inet lanfw 2>/dev/null || true
		[ "$1" = on ] || continue
		ns "$n" nft add table inet lanfw
		ns "$n" nft add chain inet lanfw in '{ type filter hook input priority filter; policy accept; }'
		ns "$n" nft add rule inet lanfw in icmp type destination-unreachable icmp code frag-needed counter drop
	done
}
sp3() {
	local b=$1 stall stallr base baser clamp clampr
	mss_set 0
	icmp_filter on
	stall=$(iperf)
	stallr=$(iperf -R)
	mss_set 0
	icmp_filter off
	base=$(best)
	baser=$(best -R)
	mss_set 1
	icmp_filter on
	clamp=$(best)
	clampr=$(best -R)
	note "$b SP3 a1→b1 200 MB: sin clamp + ICMP filtrado=$stall, sin clamp + PMTUD=$base MB/s (mejor de 3), clamp + ICMP filtrado=$clamp MB/s"
	note "$b SP3 b1→a1 (-R):    sin clamp + ICMP filtrado=$stallr, sin clamp + PMTUD=$baser MB/s, clamp + ICMP filtrado=$clampr MB/s"
	check "$b SP3: sin clamp y con frag-needed filtrado se atasca" ok test "$stall" = STALL
	check "$b SP3: con clamp, 200 MB a1→b1 sin atasco" ok test "$clamp" != STALL
	check "$b SP3: con clamp, 200 MB b1→a1 sin atasco" ok test "$clampr" != STALL
	ge90() { [ "$1" != STALL ] && [ "$2" != STALL ] && [ $(($1 * 100)) -ge $(($2 * 90)) ]; }
	check "$b SP3: clamp ≥ 90 % del caudal sin clamp con PMTUD (a1→b1 $clamp/$base)" ok ge90 "$clamp" "$base"
	check "$b SP3: clamp ≥ 90 % del caudal sin clamp con PMTUD (b1→a1 $clampr/$baser)" ok ge90 "$clampr" "$baser"
	icmp_filter off
}

run_backend() {
	local b=$1 t0 m
	t0=$(date +%s)
	topo_up
	wg_up "$b"
	check "$b: túnel r1→r2" ok ns r1 ping -c1 -w12 100.64.0.2
	check "$b: túnel laptop→r2" ok ns laptop ping -c1 -w12 100.64.0.2
	check "$b: túnel logs→r1" ok ns logs ping -c1 -w12 100.64.0.1
	check "$b: túnel evil→r2" ok ns evil ping -c1 -w12 100.64.0.2
	for m in $MODES; do
		case $m in
		site) sp1 "$b" ;;
		realip) sp2 "$b" ;;
		mss) sp3 "$b" ;;
		*) echo "spike-site: unknown mode $m" >&2; exit 2 ;;
		esac
	done
	netns_down
	results+=("----  $b: $(($(date +%s) - t0)) s")
}

note "kernel $(uname -r); $(nft --version); wireguard-go $(cd "$ROOT" && go list -m -f '{{.Version}}' golang.zx2c4.com/wireguard)"
for b in $BACKENDS; do
	if [ "$b" = kernel ] && ! ip link add sps-probe type wireguard 2>/dev/null; then
		results+=("SKIP  kernel: no wireguard module")
		continue
	fi
	ip link del sps-probe 2>/dev/null || true
	run_backend "$b"
done

printf '%s\n' "${results[@]}"
if [ "$fails" != 0 ]; then echo "spike-site: $fails FAIL"; exit 1; fi
echo "spike-site: OK"

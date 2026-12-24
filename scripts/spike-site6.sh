#!/usr/bin/env bash
# M8 F0 spike SP6: site-to-site, real source IP and
# LAN → mesh with IPv6, on routers whose LANs are ULA only (no global IPv6
# route, H30). Plain netns + WireGuard + nft, no relnet code: it checks the
# recipes stream F will render (sets *6 in the router's inet table, NAT66
# split like M7's IPv4 masquerade, MSS clamp 1220) before the contracts
# freeze. Based on scripts/spike-site.sh (M7 SP1-SP3, IPv4) and
# scripts/spike-ipv6.sh (M6 SP7).
#
#   scripts/dev-linux.sh site6-spike                   (privileged container)
#   BACKENDS=kernel scripts/spike-site6.sh site exit   (Linux root)
#
# Topology (one netns each; the mesh is IPv6 only, over an IPv4 underlay):
#
#   lana (a1 fd10:a::7, printer fd10:a::8) ─ fd10:a::/64 ─ r1 ─┐
#   lanb (b1 fd10:b::5)                    ─ fd10:b::/64 ─ r2 ─┤
#   lanc (c1 fd10:c::9)                    ─ fd10:c::/64 ─ ex ─┼─ isp ─ inet6 (2001:db8:f::1, "Internet")
#                                          laptop, logs, evil ─┘
#   mesh fd8a:1b2c:3d4e:7::6440:<n>/128 (r1 1, r2 2, ex 3, laptop 9, logs 20, evil 66)
#
# r1 and r2 have no IPv6 default route at all (ULA-only offices, H30): the
# kernel forwards between the LAN and the tunnel with forwarding=1 and
# nothing else. ex is a router (LAN C) and the IPv6 exit, with a global
# uplink 2001:db8:e::1/64: it is where NAT66 matters. LAN MTU 1500, tunnel
# 1280.
#
# Each router gets the inet table F would render, IPv6 half: forward chain
# (anti-transit, established, @fwd6_port mesh → LAN, @site6_port LAN → LAN
# with a LAN source, @exit6_src, @lan6_port LAN → mesh), LAN → mesh
# masquerade with the @lan6_keep exception, the NAT66 table split by
# @routes6 (the exit always masquerades, H29) and the MSS clamp chain. A
# plain node's input takes LAN sources from @allow_lan6_port.
#
# Modes (arguments, default "site lan exit"):
#   site  a1 → b1:443 with masquerade (b1 sees r2) and with real IP on both
#         routers (b1 sees fd10:a::7); :22, b1 → a1, LAN B → LAN A injected
#         at r1, mesh → mesh through r1 are dropped; revoking + conntrack -D
#         on IPv6 cuts an open flow; the SYN reaches b1 with MSS 1220 (1440
#         without the clamp). Then the userspace backend's site table:
#         M7's "meta nfproto ipv6 accept" lets :22 through (H23), the site6
#         sets without it do not.
#   lan   LAN → mesh with the real IPv6 source: printer → logs:514, logs
#         sees fd10:a::8 (lan6_keep, return route, allow_lan6_port); :22
#         blocked by logs' filter; keep without the return route fails
#         closed; a spoofed fd10:a::8 from another peer: 0 packets.
#   exit  NAT66 split on ex: snat_routes=false → c1 sees laptop's mesh
#         address while the Internet still sees ex's global address; with
#         M6's unconditional NAT66 c1 sees ex (H29); snat_routes=true → c1
#         sees ex's LAN address.
# BACKENDS: kernel (WireGuard module) and userspace (wireguard-go); the
# filter is nft in both. The userspace backend's Go engine (filter/engine*)
# is not exercised here: it drops every IPv6 LAN packet today (H24).
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "spike-site6: needs root" >&2; exit 2; }
for c in nft wg conntrack tcpdump; do
	command -v "$c" >/dev/null || { echo "spike-site6: needs $c" >&2; exit 2; }
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BACKENDS=${BACKENDS:-kernel userspace}
MODES=${*:-site lan exit}
declare -A IFN=([r1]=relnet1 [r2]=relnet2 [ex]=relnet3 [laptop]=relnet4 [logs]=relnet5 [evil]=relnet6)
M6=fd8a:1b2c:3d4e:7
MESH48=fd8a:1b2c:3d4e::/48
declare -A MIP=([r1]=$M6::6440:1 [r2]=$M6::6440:2 [ex]=$M6::6440:3 [laptop]=$M6::6440:9 [logs]=$M6::6440:20 [evil]=$M6::6440:66)
declare -A WAN=([r1]=198.51.100 [r2]=198.51.101 [ex]=198.51.102 [laptop]=192.0.2 [logs]=192.0.3 [evil]=192.0.4)
MESH="r1 r2 ex laptop logs evil"
NSS="$MESH lana lanb lanc isp inet6"
umask 077
work=$(mktemp -d)
fails=0
results=()

ns() { local n=$1; shift; ip netns exec "sp6-$n" "$@"; }
netns_down() {
	for n in $NSS; do
		ip netns pids "sp6-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "sp6-$n" 2>/dev/null || true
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

# spk: the M6 SP4 helper (answers with the peer's IP; IPv6 as [addr]:port).
# shellcheck disable=SC2016 # sed pattern, not an expansion
sed -n '/^cat >"\$work\/spk.go" <<.GO.$/,/^GO$/p' "$ROOT/scripts/spike-lan-ingress.sh" | sed '1d;$d' >"$work/spk.go"
(cd "$work" && CGO_ENABLED=0 go build -o spk spk.go)
if [[ " $BACKENDS " == *" userspace "* ]]; then
	(cd "$ROOT" && CGO_ENABLED=0 go build -o "$work/wireguard-go" golang.zx2c4.com/wireguard)
fi

sees() { # sees <ns> <tcp|udp> <src> <addr> <want>: the server must see <want>.
	local got
	got=$(ns "$1" "$work/spk" dial "$2" "$3" "$4") || return 1
	[ "$got" = "$5" ] || { echo "saw $got, want $5"; return 1; }
}
dial() { ns "$1" "$work/spk" dial "$2" "$3" "$4"; }

topo_up() {
	local n
	for n in $NSS; do
		ip netns add "sp6-$n"
		ns "$n" ip link set lo up
		ns "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
		ns "$n" sysctl -qw net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0
	done
	link() { # link <ns-a> <addr-a> <ns-b> <addr-b>
		ip link add "v-$1-$3" netns "sp6-$1" type veth peer name "v-$3-$1" netns "sp6-$3"
		ns "$1" ip addr add "$2" dev "v-$1-$3" nodad 2>/dev/null || ns "$1" ip addr add "$2" dev "v-$1-$3"
		ns "$3" ip addr add "$4" dev "v-$3-$1" nodad 2>/dev/null || ns "$3" ip addr add "$4" dev "v-$3-$1"
		ns "$1" ip link set "v-$1-$3" up
		ns "$3" ip link set "v-$3-$1" up
	}
	for n in $MESH; do
		link "$n" "${WAN[$n]}.1/24" isp "${WAN[$n]}.254/24"
		ns "$n" ip route add default via "${WAN[$n]}.254"
	done
	ns isp sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	# Only ex has global IPv6 (the "Internet" 2001:db8:f::/64 behind isp).
	ns ex ip -6 addr add 2001:db8:e::1/64 dev v-ex-isp nodad
	ns isp ip -6 addr add 2001:db8:e::fe/64 dev v-isp-ex nodad
	ns ex ip -6 route add default via 2001:db8:e::fe
	link inet6 2001:db8:f::1/64 isp 2001:db8:f::fe/64
	ns inet6 ip -6 route add default via 2001:db8:f::fe
	link lana fd10:a::7/64 r1 fd10:a::1/64
	ns lana ip -6 addr add fd10:a::8/64 dev v-lana-r1 nodad
	link lanb fd10:b::5/64 r2 fd10:b::1/64
	link lanc fd10:c::9/64 ex fd10:c::1/64
	ns lana ip -6 route add default via fd10:a::1
	ns lanb ip -6 route add default via fd10:b::1
	ns lanc ip -6 route add default via fd10:c::1
	# M8 F1 (Q11): IPv6 forwarding without a global IPv6 route.
	for n in r1 r2 ex; do ns "$n" sysctl -qw net.ipv6.conf.all.forwarding=1; done
}

# peer <node> <peer> <allowed-ips>: (re)set one peer and its routes on <node>.
peer() {
	local n=$1 p=$2 a=$3 pfx
	ns "$n" wg set "${IFN[$n]}" peer "$(cat "$work/$p.pub")" endpoint "${WAN[$p]}.1:51820" \
		allowed-ips "$a" persistent-keepalive 1
	for pfx in ${a//,/ }; do ns "$n" ip -6 route replace "$pfx" dev "${IFN[$n]}"; done
}
unroute() { ns "$1" ip -6 route del "$2" dev "${IFN[$1]}" 2>/dev/null || true; }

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
		ns "$n" ip -6 addr add "${MIP[$n]}/128" dev "${IFN[$n]}" nodad
		ns "$n" ip link set "${IFN[$n]}" mtu 1280 up
	done
	peer r1 r2 "${MIP[r2]}/128,fd10:b::/64" # site_routes: fd10:b::/64 without -accept-routes
	peer r1 laptop "${MIP[laptop]}/128"
	peer r1 logs "${MIP[logs]}/128"
	peer r2 r1 "${MIP[r1]}/128"
	peer r2 laptop "${MIP[laptop]}/128"
	peer r2 evil "${MIP[evil]}/128"
	peer ex laptop "${MIP[laptop]}/128"
	peer laptop r1 "${MIP[r1]}/128"
	peer laptop r2 "${MIP[r2]}/128,fd10:b::/64"
	peer laptop ex "${MIP[ex]}/128,fd10:c::/64,2001:db8:f::/64" # accept-routes + IPv6 exit (Internet = 2001:db8:f::/64)
	peer logs r1 "${MIP[r1]}/128"
	peer logs evil "${MIP[evil]}/128"
	peer evil r2 "${MIP[r2]}/128,fd10:b::/64"
	peer evil logs "${MIP[logs]}/128"
	ns lanb "$work/spk" server "[fd10:b::5]:443" "[fd10:b::5]:22" &
	ns lana "$work/spk" server "[fd10:a::7]:443" "[fd10:a::7]:22" &
	ns lanc "$work/spk" server "[fd10:c::9]:443" &
	ns logs "$work/spk" server "[${MIP[logs]}]:514" "[${MIP[logs]}]:22" &
	ns laptop "$work/spk" server "[${MIP[laptop]}]:514" &
	ns inet6 "$work/spk" server "[2001:db8:f::1]:80" &
	sleep 0.3
}

# router_nft6 <router> <uplink> <snat_routes true|false|m6> <routes6>
#   <fwd6_port> <site6_port> <lan6_port> <lan6_keep> <lan6_src> <exit6_src> <clamp 0|1>
# Elements are comma-separated nft elements ("" = empty set). snat "m6" is
# M6's NAT66: one masquerade of everything the router forwards (H29).
router_nft6() {
	local n=$1 up=$2 snat=$3 routes=$4 fp=$5 sp=$6 lp=$7 lk=$8 ls=$9 ex=${10} clamp=${11}
	local rif=${IFN[$n]} self=${MIP[$n]}
	el() { [ -z "$1" ] || echo "elements = { $1 }"; }
	local nat clamprules=""
	case $snat in
	true) nat="iifname \"$rif\" oifname != \"$rif\" ip6 daddr != @routes6 masquerade
		iifname \"$rif\" oifname != \"$rif\" ip6 daddr @routes6 masquerade" ;;
	false) nat="iifname \"$rif\" oifname != \"$rif\" ip6 daddr != @routes6 masquerade" ;;
	m6) nat="iifname \"$rif\" oifname != \"$rif\" masquerade" ;;
	esac
	if [ "$clamp" = 1 ]; then
		clamprules="oifname \"$rif\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
		iifname \"$rif\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu"
	fi
	ns "$n" nft -f - <<EOF
table inet relnet_$rif
delete table inet relnet_$rif
table ip6 relnet_nat6_$rif
delete table ip6 relnet_nat6_$rif
table inet relnet_$rif {
	set fwd6_port {
		type ipv6_addr . ipv6_addr . inet_service
		flags interval
		$(el "$fp")
	}
	set site6_port {
		type ipv6_addr . ipv6_addr . inet_service
		flags interval,timeout
		$(el "$sp")
	}
	set lan6_port {
		type ipv6_addr . ipv6_addr . inet_service
		flags interval,timeout
		$(el "$lp")
	}
	set lan6_keep {
		type ipv6_addr . ipv6_addr
		flags interval
		$(el "$lk")
	}
	set lan6_src {
		type ipv6_addr
		flags interval
		$(el "$ls")
	}
	set exit6_src {
		type ipv6_addr
		flags interval
		$(el "$ex")
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "$rif" accept
		ct direction reply accept
		meta l4proto ipv6-icmp ct state related accept
		ip6 daddr != $self drop
		meta l4proto ipv6-icmp accept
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
		iifname != "$rif" oifname "$rif" ct state new meta l4proto { tcp, udp } ip6 saddr . ip6 daddr . th dport @lan6_port accept
		oifname "$rif" drop
		ip6 daddr $MESH48 drop
		meta l4proto { tcp, udp } ip6 saddr . ip6 daddr . th dport @site6_port accept
		meta l4proto { tcp, udp } ip6 saddr . ip6 daddr . th dport @fwd6_port accept
		iifname "$rif" oifname "$up" ip6 saddr @exit6_src accept
		drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "$rif" ip6 saddr . ip6 daddr @lan6_keep accept
		oifname "$rif" ip6 saddr @lan6_src masquerade
	}
}
table ip6 relnet_nat6_$rif {
	set routes6 {
		type ipv6_addr
		flags interval
		$(el "$routes")
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		$nat
	}
}
EOF
}

# node_in6 <node> <allow_lan6_port elements> <allow6_port elements>: a plain
# node's input from its tunnel (filter.Rule.In; LAN sources with SrcPrefix).
node_in6() {
	local n=$1 rif=${IFN[$1]}
	el() { [ -z "$1" ] || echo "elements = { $1 }"; }
	ns "$n" nft -f - <<EOF
table inet relnet_$rif
delete table inet relnet_$rif
table inet relnet_$rif {
	set allow6_port {
		type ipv6_addr . inet_service
		$(el "$3")
	}
	set allow_lan6_port {
		type ipv6_addr . inet_service
		flags interval
		$(el "$2")
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "$rif" accept
		ct state established,related accept
		meta l4proto ipv6-icmp accept
		meta l4proto { tcp, udp } ip6 saddr . th dport @allow6_port accept
		meta l4proto { tcp, udp } ip6 saddr . th dport @allow_lan6_port accept
		iifname "$rif" counter drop
	}
}
EOF
}

# userspace_site6 <router> <m7|m8> <site6_port>: the userspace backend's
# own site table (filter/site.go siteTableScript): M7's has "meta nfproto
# ipv6 accept" (IPv6 left to the engine, H23); M8's site6 sets do the job.
userspace_site6() {
	local n=$1 rif=${IFN[$1]} v6accept="" el=""
	[ "$2" = m7 ] && v6accept="meta nfproto ipv6 accept"
	[ -z "$3" ] || el="elements = { $3 }"
	ns "$n" nft -f - <<EOF
table inet relnet_$rif
delete table inet relnet_$rif
table inet relnet_site_$rif
delete table inet relnet_site_$rif
table inet relnet_site_$rif {
	set site6_port {
		type ipv6_addr . ipv6_addr . inet_service
		flags interval,timeout
		$el
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname != "$rif" accept
		oifname "$rif" drop
		$v6accept
		ip6 saddr $MESH48 accept
		ct direction reply accept
		meta l4proto { tcp, udp } ip6 saddr . ip6 daddr . th dport @site6_port accept
		drop
	}
}
EOF
}

pcount() { # pcount <ns> <if> <in|out> <filter> <cmd...>: packets seen while <cmd> runs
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

synmss() { # synmss <ns> <if> <filter> <cmd...>: MSS of the first TCP packet matching <filter>
	local n=$1 i=$2 f=$3
	shift 3
	ns "$n" timeout 6 tcpdump -lni "$i" -nn -c 1 -v "ip6 and tcp and ($f)" >"$work/syn" 2>/dev/null &
	local tp=$!
	sleep 1
	"$@" >/dev/null 2>&1 || true
	sleep 1
	kill "$tp" 2>/dev/null || true
	wait "$tp" 2>/dev/null || true
	grep -o 'mss [0-9]*' "$work/syn" | head -1 | cut -d' ' -f2
}

hold_cut() { # hold_cut <revoke cmd...>: open a1 → b1:443, revoke, ask again
	ns lana "$work/spk" hold fd10:a::7 "[fd10:b::5]:443" 2 >"$work/hold" &
	local hp=$!
	sleep 0.7
	"$@"
	wait "$hp" || true
	cat "$work/hold"
}

# ---------------------------------------------------------------- site
site_common() { # site_common <b> <label> <want b1 sees>
	local b=$1 l=$2 want=$3 c m
	check "$b site6 $l: a1→b1:443/tcp pasa, b1 ve $want" ok sees lana tcp fd10:a::7 "[fd10:b::5]:443" "$want"
	check "$b site6 $l: a1→b1:443/udp pasa" ok sees lana udp fd10:a::7 "[fd10:b::5]:443" "$want"
	check "$b site6 $l: printer(fd10:a::8)→b1:443 pasa (prefijo . prefijo . puerto)" ok \
		sees lana tcp fd10:a::8 "[fd10:b::5]:443" "${want/fd10:a::7/fd10:a::8}"
	check "$b site6 $l: a1→b1:22 bloqueado" fail dial lana tcp fd10:a::7 "[fd10:b::5]:22"
	check "$b site6 $l: b1→a1:443 bloqueado (un sentido)" fail dial lanb tcp fd10:b::5 "[fd10:a::7]:443"
	# LAN B → LAN A injected at r1 (r2 sends from fd10:b::1, which r1's
	# AllowedIPs for r2 accept): r1's forward drops it.
	peer r2 r1 "${MIP[r1]}/128,fd10:a::/64"
	check "$b site6 $l: r1 no reenvía fd10:b::/64 → a1:22 aunque WireGuard lo acepte" fail dial r2 tcp fd10:b::1 "[fd10:a::7]:22"
	check "$b site6 $l: r1 no reenvía fd10:b::/64 → a1:443 (no hay regla B→A)" fail dial r2 tcp fd10:b::1 "[fd10:a::7]:443"
	[ "$l" = "ip-real" ] || { peer r2 r1 "${MIP[r1]}/128"; unroute r2 fd10:a::/64; }
	peer laptop r1 "${MIP[r1]}/128,${MIP[logs]}/128"
	c=$(pcount r1 "${IFN[r1]}" out "dst host ${MIP[logs]} and src host ${MIP[laptop]}" dial laptop udp "" "[${MIP[logs]}]:514")
	check "$b site6 $l: r1 no reenvía malla→malla (laptop→logs vía r1: $c paquetes salen)" ok zero "$c"
	peer laptop r1 "${MIP[r1]}/128"
	unroute laptop "${MIP[logs]}/128"
	# MSS: a1's SYN leaves with 1440 (LAN 1500); r1 clamps it to the
	# tunnel's 1280 - 60 = 1220 and b1 sees that. b1's SYN-ACK (1440) is
	# clamped by r2 on the way back.
	m=$(synmss lanb v-lanb-r2 "dst port 443" dial lana tcp fd10:a::7 "[fd10:b::5]:443")
	check "$b site6 $l: el SYN llega a b1 con MSS 1220 (visto $m)" ok test "$m" = 1220
	m=$(synmss lana v-lana-r1 "src port 443" dial lana tcp fd10:a::7 "[fd10:b::5]:443")
	check "$b site6 $l: el SYN-ACK llega a a1 con MSS 1220 (visto $m)" ok test "$m" = 1220
	# Revocation: the element alone leaves the open flow; with conntrack -D
	# (IPv6, CIDR) on r1 it is cut.
	local lp="fd10:a::/64 . fd10:b::/64 . 443"
	c=$(hold_cut ns r1 nft delete element inet relnet_relnet1 lan6_port "{ $lp }")
	check "$b site6 $l: revocar en r1 sin conntrack -D: el flujo sobrevive ($c)" ok grep -q 'second=[0-9a-f]' <<<"$c"
	check "$b site6 $l: revocado en r1: conexión nueva bloqueada" fail dial lana tcp fd10:a::7 "[fd10:b::5]:443"
	ns r1 nft add element inet relnet_relnet1 lan6_port "{ $lp }"
	c=$(hold_cut sh -c "ip netns exec sp6-r1 nft delete element inet relnet_relnet1 lan6_port '{ $lp }' && ip netns exec sp6-r1 conntrack -D -f ipv6 -s fd10:a::/64 >/dev/null 2>&1")
	check "$b site6 $l: revocar en r1 + conntrack -D -f ipv6 -s fd10:a::/64 corta el flujo abierto ($c)" ok grep -q 'second=ERR' <<<"$c"
	ns r1 nft add element inet relnet_relnet1 lan6_port "{ $lp }"
}

sp_site() {
	local b=$1 c m
	# Masquerade on both (default): r1 LAN → mesh (lan6_port + lan6_src),
	# r2 mesh → LAN (fwd6_port, source = r1's mesh address). No clamp first.
	router_nft6 r1 v-r1-isp true fd10:a::/64 "" "" "fd10:a::/64 . fd10:b::/64 . 443" "" fd10:a::/64 "" 0
	router_nft6 r2 v-r2-isp true fd10:b::/64 "${MIP[r1]} . fd10:b::/64 . 443" "" "" "" "" "" 0
	check "$b site6: r1 sin ruta IPv6 por defecto (oficina solo ULA)" ok sh -c "! ip netns exec sp6-r1 ip -6 route show default | grep -q ."
	check "$b site6: r2 sin ruta IPv6 por defecto (oficina solo ULA)" ok sh -c "! ip netns exec sp6-r2 ip -6 route show default | grep -q ."
	m=$(synmss lanb v-lanb-r2 "dst port 443" dial lana tcp fd10:a::7 "[fd10:b::5]:443")
	note "$b site6: sin clamp el SYN llega a b1 con MSS $m (LAN 1500)"
	check "$b site6: sin clamp el SYN llega con MSS 1440 (el clamp es necesario)" ok test "$m" = 1440
	router_nft6 r1 v-r1-isp true fd10:a::/64 "" "" "fd10:a::/64 . fd10:b::/64 . 443" "" fd10:a::/64 "" 1
	router_nft6 r2 v-r2-isp true fd10:b::/64 "${MIP[r1]} . fd10:b::/64 . 443" "" "" "" "" "" 1
	site_common "$b" disfraz fd10:b::1
	# Real IP on both (snat_routes=false, lan_src6): @lan6_keep on r1,
	# return route fd10:a::/64 on r2 (AllowedIPs + route), @site6_port on r2.
	router_nft6 r1 v-r1-isp false fd10:a::/64 "" "" "fd10:a::/64 . fd10:b::/64 . 443" "fd10:a::/64 . fd10:b::/64" fd10:a::/64 "" 1
	router_nft6 r2 v-r2-isp false fd10:b::/64 "" "fd10:a::/64 . fd10:b::/64 . 443" "" "" "" "" 1
	peer r2 r1 "${MIP[r1]}/128,fd10:a::/64"
	site_common "$b" ip-real fd10:a::7
	check "$b site6 ip-real: b1→a1:443 bloqueado aunque r2 tiene ruta de vuelta a fd10:a::/64" fail \
		dial lanb tcp fd10:b::5 "[fd10:a::7]:443"
	check "$b site6 ip-real: r2 sola corta :22 desde fd10:a::/64 (r1 se salta: origen fd10:a::1 desde r1)" fail \
		dial r1 tcp fd10:a::1 "[fd10:b::5]:22"
	ns evil ip -6 addr add fd10:a::7/128 dev lo nodad
	c=$(pcount r2 "${IFN[r2]}" in "src net fd10:a::/64" dial evil tcp fd10:a::7 "[fd10:b::5]:443")
	check "$b site6 ip-real: evil con origen fd10:a::7 → b1: 0 paquetes entran en r2 ($c)" ok zero "$c"
	ns evil ip -6 addr del fd10:a::7/128 dev lo
	# Revocation on r2 only (its site6_port) + conntrack -D -d.
	c=$(hold_cut sh -c "ip netns exec sp6-r2 nft delete element inet relnet_relnet2 site6_port '{ fd10:a::/64 . fd10:b::/64 . 443 }' && ip netns exec sp6-r2 conntrack -D -f ipv6 -d fd10:b::/64 >/dev/null 2>&1")
	check "$b site6 ip-real: revocar solo en r2 + conntrack -D -d fd10:b::/64 corta el flujo abierto ($c)" ok grep -q 'second=ERR' <<<"$c"
	# Userspace backend's site table on r2 (the engine handles mesh
	# sources; LAN sources are the table's alone). r1 is bypassed (r1
	# itself sends from fd10:a::1) so only r2's table decides.
	ns r2 conntrack -F >/dev/null 2>&1 || true
	userspace_site6 r2 m7 "fd10:a::/64 . fd10:b::/64 . 443"
	check "$b site6 tabla userspace M7 (meta nfproto ipv6 accept): fd10:a::1→b1:22 PASA por r2 (H23: hay que quitar el accept)" ok \
		dial r1 tcp fd10:a::1 "[fd10:b::5]:22"
	ns r2 conntrack -F >/dev/null 2>&1 || true
	userspace_site6 r2 m8 "fd10:a::/64 . fd10:b::/64 . 443"
	check "$b site6 tabla userspace M8 (site6, sin accept v6): a1→b1:443 pasa, b1 ve fd10:a::7" ok \
		sees lana tcp fd10:a::7 "[fd10:b::5]:443" fd10:a::7
	check "$b site6 tabla userspace M8: fd10:a::1→b1:22 bloqueado por r2" fail dial r1 tcp fd10:a::1 "[fd10:b::5]:22"
	ns r2 nft delete table inet relnet_site_relnet2
	peer r2 r1 "${MIP[r1]}/128"
	unroute r2 fd10:a::/64
}

# ---------------------------------------------------------------- lan
sp_lan() {
	local b=$1 c
	# LAN → mesh with the real IPv6 source: printer → logs:514 (logs has
	# lan_src6 and the return route), printer → laptop:514 (no lan_src6:
	# masquerade as M6).
	router_nft6 r1 v-r1-isp false fd10:a::/64 "" "" \
		"fd10:a::8 . ${MIP[logs]} . 514, fd10:a::8 . ${MIP[logs]} . 22, fd10:a::8 . ${MIP[laptop]} . 514" \
		"fd10:a::8 . ${MIP[logs]}" fd10:a::8 "" 1
	peer logs r1 "${MIP[r1]}/128,fd10:a::/64" # return_routes
	node_in6 logs "fd10:a::8 . 514" "${MIP[r1]} . 514"
	check "$b lan6 ip real: printer→logs:514/udp, logs ve fd10:a::8" ok sees lana udp fd10:a::8 "[${MIP[logs]}]:514" fd10:a::8
	check "$b lan6 ip real: printer→logs:514/tcp, logs ve fd10:a::8" ok sees lana tcp fd10:a::8 "[${MIP[logs]}]:514" fd10:a::8
	check "$b lan6 ip real: printer→logs:22 lo corta el filtro de logs (allow_lan6_port)" fail \
		dial lana tcp fd10:a::8 "[${MIP[logs]}]:22"
	check "$b lan6: printer→laptop:514 (sin lan_src6, sin ruta de vuelta) con disfraz, laptop ve r1" ok \
		sees lana udp fd10:a::8 "[${MIP[laptop]}]:514" "${MIP[r1]}"
	check "$b lan6: a1 (sin regla) → logs:514 bloqueado" fail dial lana tcp fd10:a::7 "[${MIP[logs]}]:514"
	ns r1 nft add element inet relnet_relnet1 lan6_keep "{ fd10:a::8 . ${MIP[laptop]} }"
	ns r1 conntrack -F -f ipv6 >/dev/null 2>&1 || true
	c=$(pcount laptop "${IFN[laptop]}" in "src host fd10:a::8" dial lana udp fd10:a::8 "[${MIP[laptop]}]:514")
	check "$b lan6 keep sin ruta de vuelta en el destino: no llega nada (falla cerrado, $c paquetes)" ok zero "$c"
	ns r1 nft delete element inet relnet_relnet1 lan6_keep "{ fd10:a::8 . ${MIP[laptop]} }"
	ns evil ip -6 addr add fd10:a::8/128 dev lo nodad
	c=$(pcount logs "${IFN[logs]}" in "src net fd10:a::/64" dial evil udp fd10:a::8 "[${MIP[logs]}]:514")
	check "$b lan6 evil con origen fd10:a::8 → logs: 0 paquetes aceptados ($c)" ok zero "$c"
	ns evil ip -6 addr del fd10:a::8/128 dev lo
	peer logs r1 "${MIP[r1]}/128"
	unroute logs fd10:a::/64
	ns logs nft delete table inet relnet_relnet5
}

# ---------------------------------------------------------------- exit
sp_exit() {
	local b=$1
	local fp="${MIP[laptop]} . fd10:c::/64 . 443"
	ns ex conntrack -F >/dev/null 2>&1 || true
	router_nft6 ex v-ex-isp true fd10:c::/64 "$fp" "" "" "" "" "${MIP[laptop]}" 1
	check "$b exit6 snat_routes=true: laptop→c1 visto como ex (fd10:c::1)" ok sees laptop tcp "" "[fd10:c::9]:443" fd10:c::1
	check "$b exit6 snat_routes=true: laptop→Internet6 visto como ex (2001:db8:e::1)" ok sees laptop tcp "" "[2001:db8:f::1]:80" 2001:db8:e::1
	ns ex conntrack -F >/dev/null 2>&1 || true
	router_nft6 ex v-ex-isp false fd10:c::/64 "$fp" "" "" "" "" "${MIP[laptop]}" 1
	check "$b exit6 snat_routes=false: laptop→c1 visto con su IP de malla" ok sees laptop tcp "" "[fd10:c::9]:443" "${MIP[laptop]}"
	check "$b exit6 snat_routes=false: laptop→c1/udp visto con su IP de malla" ok sees laptop udp "" "[fd10:c::9]:443" "${MIP[laptop]}"
	check "$b exit6 snat_routes=false: el exit IPv6 sigue disfrazando (Internet6 ve 2001:db8:e::1)" ok \
		sees laptop tcp "" "[2001:db8:f::1]:80" 2001:db8:e::1
	ns ex conntrack -F >/dev/null 2>&1 || true
	router_nft6 ex v-ex-isp m6 fd10:c::/64 "$fp" "" "" "" "" "${MIP[laptop]}" 1
	check "$b exit6 control H29: con el NAT66 de M6 (siempre) c1 ve ex aunque snat_routes=false" ok \
		sees laptop tcp "" "[fd10:c::9]:443" fd10:c::1
	ns ex nft delete table ip6 relnet_nat6_relnet3
	ns ex conntrack -F >/dev/null 2>&1 || true
	check "$b exit6 control: sin NAT66 el exit IPv6 no da Internet (ULA)" fail dial laptop tcp "" "[2001:db8:f::1]:80"
}

run_backend() {
	local b=$1 t0 m
	t0=$(date +%s)
	topo_up
	wg_up "$b"
	check "$b: túnel r1→r2 (IPv6)" ok ns r1 ping -6 -c1 -w12 "${MIP[r2]}"
	check "$b: túnel laptop→ex" ok ns laptop ping -6 -c1 -w12 "${MIP[ex]}"
	check "$b: túnel logs→r1" ok ns logs ping -6 -c1 -w12 "${MIP[r1]}"
	check "$b: túnel evil→r2" ok ns evil ping -6 -c1 -w12 "${MIP[r2]}"
	for m in $MODES; do
		case $m in
		site) sp_site "$b" ;;
		lan) sp_lan "$b" ;;
		exit) sp_exit "$b" ;;
		*) echo "spike-site6: unknown mode $m" >&2; exit 2 ;;
		esac
	done
	netns_down
	results+=("----  $b: $(($(date +%s) - t0)) s")
}

note "kernel $(uname -r); $(nft --version); wireguard-go $(cd "$ROOT" && go list -m -f '{{.Version}}' golang.zx2c4.com/wireguard)"
for b in $BACKENDS; do
	if [ "$b" = kernel ] && ! ip link add sp6-probe type wireguard 2>/dev/null; then
		results+=("SKIP  kernel: no wireguard module")
		continue
	fi
	ip link del sp6-probe 2>/dev/null || true
	run_backend "$b"
done

printf '%s\n' "${results[@]}"
if [ "$fails" != 0 ]; then echo "spike-site6: $fails FAIL"; exit 1; fi
echo "spike-site6: OK"

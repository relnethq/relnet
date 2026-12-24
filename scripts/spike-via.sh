#!/usr/bin/env bash
# M8 stream T, root: 4via6 on real netns and its DNS
# names (SP8.md). Plain netns + WireGuard + nft and the production
# translator (via.Open through scripts/viaspike), no relnet agent.
#
#   scripts/dev-linux.sh via-spike           (privileged container, both backends)
#   BACKENDS=kernel scripts/spike-via.sh     (Linux root)
#
# Topology (one netns each, prefix spv-):
#
#   lana (192.168.1.10, "A") ─ 192.168.1.0/24 ─ r1 (site 7) ─┐
#   lanb (192.168.1.10, "B") ─ 192.168.1.0/24 ─ r2 (site 8) ─┼─ isp
#                                              laptop ───────┘
#   mesh: r1 100.64.0.1, r2 .2, laptop .9 (+ the network /64 fd7a:115c:a1e0:1::/64,
#   M6 addressing <64>::<IPv4>); via /64 fd7a:115c:a1e0:ffff::/64 (ula48 + ffff).
#
# Each router: via.Open (TUN relnet-via, its site's /96, rule and table 90
# for the LAN's answers, rp_filter) and, by hand here, what filter and
# fwd.SetVia do (stream F): IPv6 forwarding, the ct mark, the via accept
# BEFORE relnet's "ip6 daddr <ula48> drop" (H25), relnet-via → LAN only
# from mesh IPv4s, masquerade to the LAN (Q12).
#
# Checks: H25 and M6's NAT66 as rendered today break via (the fix works);
# ping/TCP/UDP to 192.168.1.10 of each site reach A or B, never the other;
# UDP to a closed port → ICMP translated back (ECONNREFUSED); 3000-byte
# UDP both ways (fragments); MSS 1220 in the SYN-ACK; PMTU 1280; r1 never
# translates site 8 (injected packets dropped, 0 packets on LAN A); LAN B
# cannot reach the mesh; curl 100 MB, throughput and added latency against
# the same LAN B as a plain IPv4 subnet route (M5); DNS: curl (glibc) and
# Go (Happy Eyeballs) by name 192-168-1-10-via-8.mesh.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "spike-via: needs root" >&2; exit 2; }
for c in nft wg tcpdump curl ping; do
	command -v "$c" >/dev/null || { echo "spike-via: needs $c" >&2; exit 2; }
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BACKENDS=${BACKENDS:-kernel userspace}
ULA48=fd7a:115c:a1e0
MESH64=$ULA48:1::/64
VIA64=$ULA48:ffff::/64
declare -A IFN=([r1]=relnet1 [r2]=relnet2 [laptop]=relnet3)
declare -A MIP=([r1]=100.64.0.1 [r2]=100.64.0.2 [laptop]=100.64.0.9)
declare -A MIP6=([r1]=$ULA48:1::6440:1 [r2]=$ULA48:1::6440:2 [laptop]=$ULA48:1::6440:9)
declare -A WAN=([r1]=198.51.100 [r2]=198.51.101 [laptop]=192.0.2)
declare -A SITE=([r1]=7 [r2]=8)
declare -A LAN=([r1]=lana [r2]=lanb)
SITE96_7=$ULA48:ffff:0:7::/96
SITE96_8=$ULA48:ffff:0:8::/96
HOST7=$ULA48:ffff:0:7:c0a8:10a # 192.168.1.10 at site 7
HOST8=$ULA48:ffff:0:8:c0a8:10a # 192.168.1.10 at site 8
MESH="r1 r2 laptop"
NSS="$MESH lana lanb isp"
umask 077
work=$(mktemp -d)
fails=0
results=()
declare -A tunpid

ns() { local n=$1; shift; ip netns exec "spv-$n" "$@"; }
netns_down() {
	for n in $NSS; do
		ip netns pids "spv-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "spv-$n" 2>/dev/null || true
	done
	rm -rf /etc/netns/spv-laptop
}
trap 'printf "%s\n" "${results[@]}"; netns_down; rm -rf "$work"' EXIT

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
note() { results+=("INFO  $*"); }
gate() { # gate <name> <condition-cmd...>: PASS/FAIL on a numeric criterion
	local name=$1
	shift
	if "$@"; then results+=("PASS  $name"); else
		results+=("FAIL  $name")
		fails=$((fails + 1))
	fi
}

(cd "$ROOT" && CGO_ENABLED=0 go build -o "$work/viaspike" ./scripts/viaspike)
if [[ " $BACKENDS " == *" userspace "* ]]; then
	(cd "$ROOT" && CGO_ENABLED=0 go build -o "$work/wireguard-go" golang.zx2c4.com/wireguard)
fi
V=$work/viaspike

topo_up() {
	local n
	for n in $NSS; do
		ip netns add "spv-$n"
		ns "$n" ip link set lo up
	done
	link() { # link <ns-a> <addr-a> <ns-b> <addr-b>
		ip link add "v-$1-$3" netns "spv-$1" type veth peer name "v-$3-$1" netns "spv-$3"
		ns "$1" ip addr add "$2" dev "v-$1-$3"
		ns "$3" ip addr add "$4" dev "v-$3-$1"
		ns "$1" ip link set "v-$1-$3" up
		ns "$3" ip link set "v-$3-$1" up
	}
	for n in $MESH; do
		link "$n" "${WAN[$n]}.1/24" isp "${WAN[$n]}.254/24"
		ns "$n" ip route add default via "${WAN[$n]}.254"
	done
	ns isp sysctl -qw net.ipv4.ip_forward=1
	# The two offices: the same /24, the same host address, the same gateway.
	link lana 192.168.1.10/24 r1 192.168.1.1/24
	link lanb 192.168.1.10/24 r2 192.168.1.1/24
	ns lana ip route add default via 192.168.1.1
	ns lanb ip route add default via 192.168.1.1
	ns lana "$V" serve -id A >"$work/serve-a.log" 2>&1 &
	ns lanb "$V" serve -id B >"$work/serve-b.log" 2>&1 &
	ns laptop "$V" serve -id L -http :8081 -udp :9001 >"$work/serve-l.log" 2>&1 &
	# Synthetic DNS on the laptop (glibc reads /etc/netns/<ns>/resolv.conf).
	mkdir -p /etc/netns/spv-laptop
	echo "nameserver 127.0.0.1" >/etc/netns/spv-laptop/resolv.conf
	ns laptop "$V" dns -listen 127.0.0.1:53 -via64 "$VIA64" -suffix mesh -sites 7,8 >"$work/dns.log" 2>&1 &
}

# peer <node> <peer> <allowed-ips>: (re)set one peer and its routes on <node>.
peer() {
	local n=$1 p=$2 a=$3 pfx
	ns "$n" wg set "${IFN[$n]}" peer "$(cat "$work/$p.pub")" endpoint "${WAN[$p]}.1:51820" \
		allowed-ips "$a" persistent-keepalive 1
	for pfx in ${a//,/ }; do ns "$n" ip route replace "$pfx" dev "${IFN[$n]}"; done
}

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
		ns "$n" ip -6 addr add "${MIP6[$n]}/128" dev "${IFN[$n]}" nodad
		ns "$n" ip link set "${IFN[$n]}" mtu 1280 up
	done
	# Peer.via_routes: each router's site /96 only towards that router.
	peer laptop r1 "${MIP[r1]}/32,${MIP6[r1]}/128,$SITE96_7"
	peer laptop r2 "${MIP[r2]}/32,${MIP6[r2]}/128,$SITE96_8"
	peer r1 laptop "${MIP[laptop]}/32,${MIP6[laptop]}/128"
	peer r2 laptop "${MIP[laptop]}/32,${MIP6[laptop]}/128"
}

via_up() { # via_up <router>
	local r=$1
	# ip_forward and IPv6 forwarding are fwd's (SetVia turns the latter on:
	# drop it from here once stream F is merged and the agent runs this).
	ns "$r" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=1
	via_start "$r"
}

via_start() { # via_start <router>: the translator, ready
	local r=$1
	# not through ns: $! must be the translator (ip netns exec execs it)
	ip netns exec "spv-$r" "$V" tun -via64 "$VIA64" -mesh64 "$MESH64" -site "${SITE[$r]}" \
		-stats "$work/stats-$r.json" >"$work/tun-$r.log" 2>&1 &
	tunpid[$r]=$!
	for _ in $(seq 50); do
		ns "$r" ip -6 route show dev relnet-via 2>/dev/null | grep -q /96 && return
		sleep 0.1
	done
	echo "spike-via: $r: $(cat "$work/tun-$r.log")" >&2
	return 1
}

# left <router>: what a translator that ended must not leave behind.
left() {
	ns "$1" ip link show relnet-via 2>/dev/null || true
	ns "$1" ip rule show | grep -i 'lookup 90' || true
	ns "$1" ip route show table 90 2>/dev/null || true
	ns "$1" ip -6 route show | grep relnet-via || true
	[ "$(ns "$1" sysctl -n net.ipv4.conf.all.rp_filter)" = 1 ] || echo "rp_filter not restored"
}

# router_nft <router> <mode>: good | h25 (relnet's ula48 drop before the
# via accept, as M7 renders it) | nat66 (good + M6's NAT66 rule as is) |
# nat66fix (good + NAT66 that leaves relnet-via alone). baseline=1 also
# lets mesh → LAN IPv4 through (the M5 subnet route, for the comparison).
router_nft() {
	local r=$1 mode=$2 rif=${IFN[$1]} lanif="v-$1-${LAN[$1]}" site96="$ULA48:ffff:0:${SITE[$1]}::/96"
	local early="" nat6=""
	[ "$mode" = h25 ] && early="ip6 daddr $ULA48::/48 drop"
	[ "$mode" = nat66 ] && nat6="table ip6 spv_nat6 { chain vpost { type nat hook postrouting priority srcnat; policy accept; iifname \"$rif\" oifname != \"$rif\" masquerade; }; }"
	[ "$mode" = nat66fix ] && nat6="table ip6 spv_nat6 { chain vpost { type nat hook postrouting priority srcnat; policy accept; iifname \"$rif\" oifname != { \"$rif\", \"relnet-via\" } masquerade; }; }"
	ns "$r" nft -f - <<EOF
table inet spv
delete table inet spv
table ip6 spv_nat6
delete table ip6 spv_nat6
table inet spv {
	chain vpre {
		type filter hook prerouting priority mangle; policy accept;
		meta nfproto ipv4 iifname "relnet-via" ct mark set 0x5a
		meta nfproto ipv4 ct mark 0x5a meta mark set ct mark
	}
	chain vfwd {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		$early
		iifname "$rif" oifname "relnet-via" ip6 daddr $site96 accept
		ip6 daddr $ULA48::/48 drop
		iifname "relnet-via" oifname "$lanif" ip saddr 100.64.0.0/10 accept
		${BASELINE:+iifname "$rif" oifname "$lanif" ip daddr 192.168.1.0/24 accept}
	}
	chain vpost {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "$lanif" masquerade
	}
}
$nat6
EOF
}

stat_of() { # stat_of <router> <counter>
	local v
	v=$(sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p" "$work/stats-$1.json" 2>/dev/null)
	echo "${v:-0}"
}

# pkts <ns> <if> <filter> <cmd...>: packets matching <filter> on <if> while cmd runs.
pkts() {
	local n=$1 i=$2 f=$3
	shift 3
	ns "$n" tcpdump -i "$i" -nn -U -w "$work/cap.pcap" "$f" >/dev/null 2>&1 &
	local pid=$!
	sleep 0.5
	"$@" >/dev/null 2>&1 || true
	sleep 0.3
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	tcpdump -nn -r "$work/cap.pcap" 2>/dev/null | wc -l
}

body_is() { # body_is <want> <cmd...>
	local want=$1 got
	shift
	got=$("$@") || return 1
	[ "$got" = "$want" ] || { echo "got $got, want $want"; return 1; }
}

rtts() { # rtts <ns> <addr>: RTTs (ms) of 100 pings
	ns "$1" ping -c 100 -i 0.005 -W 1 "$2" 2>/dev/null | sed -n 's/.*time=\([0-9.]*\) ms/\1/p'
}
median() { sort -n "$1" | awk '{a[NR]=$1} END {if (NR==0) print "nan"; else print a[int((NR+1)/2)]}'; }

mbps() { # mbps <url>: best of 3, curl 100 MB, Mbit/s (fails if not all bytes)
	local best=0 out size speed
	for _ in 1 2 3; do
		out=$(ns laptop curl -sS -g -m 60 -o /dev/null -w '%{size_download} %{speed_download}' "$1") || return 1
		size=${out% *}
		speed=${out#* }
		[ "$size" = 104857600 ] || { echo "got $size bytes"; return 1; }
		best=$(awk -v a="$best" -v b="$speed" 'BEGIN {print (b*8/1e6 > a) ? b*8/1e6 : a}')
	done
	echo "$best"
}

run_backend() {
	local b=$1 n
	topo_up
	wg_up "$b"
	via_up r1
	via_up r2
	ns laptop ping -c 1 -W 2 "${MIP[r1]}" >/dev/null 2>&1 || true
	ns laptop ping -c 1 -W 2 "${MIP[r2]}" >/dev/null 2>&1 || true

	# H25 and H29 as rendered today.
	router_nft r2 h25
	check "[$b] H25: ula48 drop before the via accept blocks via" fail ns laptop ping -6 -c 2 -W 1 "$HOST8"
	router_nft r2 nat66
	check "[$b] H29: M6 NAT66 (iif mesh, oif != mesh) breaks via" fail ns laptop ping -6 -c 2 -W 1 "$HOST8"
	router_nft r2 nat66fix
	check "[$b] NAT66 that skips relnet-via: via works" ok ns laptop ping -6 -c 2 -W 1 "$HOST8"
	for n in r1 r2; do router_nft "$n" good; done

	# Reachability per site, never crossed.
	check "[$b] ping site 7 (192.168.1.10 of A)" ok ns laptop ping -6 -c 3 -W 1 "$HOST7"
	check "[$b] ping site 8 (192.168.1.10 of B)" ok ns laptop ping -6 -c 3 -W 1 "$HOST8"
	check "[$b] TCP site 7 answers A" ok body_is A ns laptop curl -sS -g -m 3 "http://[$HOST7]:8080/"
	check "[$b] TCP site 8 answers B" ok body_is B ns laptop curl -sS -g -m 3 "http://[$HOST8]:8080/"
	check "[$b] UDP site 7 answers A" ok body_is "A 4" ns laptop "$V" udp -addr "[$HOST7]:9000"
	check "[$b] UDP site 8 answers B" ok body_is "B 4" ns laptop "$V" udp -addr "[$HOST8]:9000"
	check "[$b] UDP 3000 B both ways (fragments 6→4 and 4→6)" ok body_is "B 3000" ns laptop "$V" udp -addr "[$HOST8]:9000" -size 3000
	local rc=0
	ns laptop "$V" udp -addr "[$HOST8]:9999" >"$work/out" 2>&1 || rc=$?
	check "[$b] UDP closed port → ICMPv4 port unreachable → ICMPv6 (ECONNREFUSED)" ok test "$rc" = 3
	check "[$b] PMTU: 1280-byte ping fits" ok ns laptop ping -6 -M "do" -s 1232 -c 2 -W 1 "$HOST8"
	check "[$b] PMTU: 1281-byte ping refused locally" fail ns laptop ping -6 -M "do" -s 1233 -c 1 -W 1 "$HOST8"
	if ns laptop ping -6 -c 2 -W 1 -s 2000 "$HOST8" >/dev/null 2>&1; then
		note "[$b] fragmented ICMPv6 echo (2000 B): answered"
	else
		note "[$b] fragmented ICMPv6 echo (2000 B): dropped (icmp_fragment r2=$(stat_of r2 icmp_fragment); limitation, see SP7.md)"
	fi
	ns laptop tcpdump -l -i "${IFN[laptop]}" -nn -v -c 1 "ip6 and tcp src port 8080" >"$work/synack.txt" 2>&1 &
	local tpid=$!
	sleep 0.5
	ns laptop curl -sS -g -m 3 -o /dev/null "http://[$HOST8]:8080/" || true
	sleep 0.3
	kill "$tpid" 2>/dev/null || true
	wait "$tpid" 2>/dev/null || true
	check "[$b] SYN-ACK from the LAN (MSS 1460) arrives with MSS 1220" ok grep -q "mss 1220" "$work/synack.txt"
	grep -q "mss 1220" "$work/synack.txt" || note "[$b] synack capture: $(tr '\n' ' ' <"$work/synack.txt" | cut -c1-400)"

	# Site A never receives site B's traffic.
	local ok1 got
	ok1=$(stat_of r1 ok)
	ns laptop curl -sS -g -m 3 -o /dev/null "http://[$HOST8]:8080/" || true
	ns laptop "$V" udp -addr "[$HOST8]:9000" >/dev/null || true
	sleep 0.5
	check "[$b] r1 translated nothing for site 8" ok test "$(stat_of r1 ok)" = "$ok1"
	ns r1 ip -6 route add "$SITE96_8" dev relnet-via
	got=$(pkts lana v-lana-r1 "icmp or udp port 9000" ns r1 ping -6 -c 3 -W 1 -I "${MIP6[r1]}" "$HOST8")
	check "[$b] site-8 packets injected at r1: 0 on LAN A" ok test "$got" = 0
	check "[$b] ... and dropped by r1's translator as not_our_site" ok test "$(stat_of r1 not_our_site)" -ge 3
	ns r1 ip -6 route del "$SITE96_8" dev relnet-via
	local bad
	bad=$(stat_of r2 bad_dest)
	ns laptop ping -6 -c 2 -W 1 "$ULA48:ffff:0:8:6440:1" >/dev/null 2>&1 || true
	sleep 0.5
	check "[$b] a mesh IPv4 through the site (r1 masqueraded as r2) → bad_dest" ok test "$(stat_of r2 bad_dest)" -ge $((bad + 2))
	check "[$b] LAN B → mesh (100.64.0.9) blocked" fail ns lanb curl -sS -m 2 "http://${MIP[laptop]}:8081/"

	# DNS (SP8): glibc (curl) and Go, by name.
	local t
	t=$(ns laptop curl -sS -m 5 -o "$work/dnsbody" -w '%{time_total}' "http://192-168-1-10-via-8.mesh:8080/" 2>&1) || t=fail
	check "[$b] SP8 curl http://192-168-1-10-via-8.mesh:8080 → B" ok grep -qx B "$work/dnsbody"
	gate "[$b] SP8 curl by name < 1 s ($t s)" awk -v t="$t" 'BEGIN {exit !(t+0 > 0 && t+0 < 1)}'
	t=$(ns laptop env GODEBUG=netdns=go "$V" get "http://192-168-1-10-via-7.mesh:8080/" 2>&1) || t="fail fail"
	check "[$b] SP8 Go get …-via-7.mesh → A" ok test "${t% *}" = A
	gate "[$b] SP8 Go Happy Eyeballs < 1 s (${t#* } s)" awk -v t="${t#* }" 'BEGIN {exit !(t+0 > 0 && t+0 < 1)}'
	check "[$b] SP8 unknown site → fails at once" fail ns laptop curl -sS -m 2 "http://192-168-1-10-via-9.mesh:8080/"

	# Throughput and latency: via vs the same LAN B as an IPv4 subnet route.
	local via_mbps base_mbps via_p50 base_p50
	via_mbps=$(mbps "http://[$HOST8]:8080/bytes?n=104857600") || via_mbps=0
	BASELINE=1 router_nft r2 good
	peer laptop r2 "${MIP[r2]}/32,${MIP6[r2]}/128,$SITE96_8,192.168.1.0/24"
	base_mbps=$(mbps "http://192.168.1.10:8080/bytes?n=104857600") || base_mbps=0
	# Interleaved (10 rounds of 100 each): the load of the host drifts.
	: >"$work/rtt-via"
	: >"$work/rtt-base"
	for _ in $(seq 10); do
		rtts laptop "$HOST8" >>"$work/rtt-via"
		rtts laptop 192.168.1.10 >>"$work/rtt-base"
	done
	via_p50=$(median "$work/rtt-via")
	base_p50=$(median "$work/rtt-base")
	ns laptop ip route del 192.168.1.0/24 dev "${IFN[laptop]}"
	peer laptop r2 "${MIP[r2]}/32,${MIP6[r2]}/128,$SITE96_8"
	router_nft r2 good
	note "[$b] curl 100 MB: via ${via_mbps} Mbit/s, IPv4 subnet route ${base_mbps} Mbit/s (best of 3)"
	note "[$b] ping p50: via ${via_p50} ms, IPv4 subnet route ${base_p50} ms (1000 pings each, interleaved)"
	gate "[$b] SP7 via ≥ 500 Mbit/s" awk -v a="$via_mbps" 'BEGIN {exit !(a >= 500)}'
	gate "[$b] SP7 added p50 < 0.2 ms" awk -v a="$via_p50" -v b="$base_p50" 'BEGIN {exit !(a+0 > 0 && b+0 > 0 && a - b < 0.2)}'
	# The end: nothing left behind, also after a crash and a second run.
	kill -9 "${tunpid[r1]}" || true
	wait "${tunpid[r1]}" 2>/dev/null || true
	check "[$b] kill -9 leaves one rule" ok test "$(ns r1 ip rule show | grep -ci 'lookup 90')" = 1
	via_start r1
	check "[$b] ... and the next run still has one" ok test "$(ns r1 ip rule show | grep -ci 'lookup 90')" = 1
	check "[$b] ... and site 7 answers again" ok body_is A ns laptop curl -sS -g -m 3 "http://[$HOST7]:8080/"
	for n in r1 r2; do
		kill "${tunpid[$n]}" || true
		wait "${tunpid[$n]}" 2>/dev/null || true
		check "[$b] $n: closed, nothing left" ok test -z "$(left "$n")"
		[ -z "$(left "$n")" ] || note "[$b] $n left: $(left "$n" | tr '\n' ' ')"
	done
	note "[$b] r1 counters $(cat "$work/stats-r1.json")"
	note "[$b] r2 counters $(cat "$work/stats-r2.json")"
	netns_down
}

for b in $BACKENDS; do
	run_backend "$b"
done
if [ "$fails" != 0 ]; then echo "spike-via: $fails FAIL"; exit 1; fi
echo "spike-via: OK"

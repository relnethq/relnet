#!/usr/bin/env bash
# M3 F0 spike SP2: does this Linux (Docker Desktop's
# VM via scripts/dev-linux.sh) give us the two NAT behaviours the NAT lab
# needs, with plain iptables in network namespaces?
#
#   MASQUERADE                 → endpoint-independent mapping (port kept)
#   MASQUERADE --random-fully  → destination-dependent mapping (symmetric)
#
# and does UDP hole punching behave as expected: cone↔cone OK, cone↔sym KO.
# pr↔pr is also run in both start orders to see the conntrack collision
# (the peer's packet arrives first → unreplied entry → SNAT picks another
# port). Run as root: scripts/dev-linux.sh scripts/spike-nat.sh
#
# Topology (198.51.100.0/24 = "internet", bridge in sp-srv):
#   sp-srv 198.51.100.1 ── sp-rta .10 ─ 10.1.0.0/24 ─ sp-a 10.1.0.2
#                       └─ sp-rtb .20 ─ 10.2.0.0/24 ─ sp-b 10.2.0.2
# Routers drop inbound UDP to themselves (like home routers: no ICMP back).
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "spike-nat: needs root (use scripts/dev-linux.sh)" >&2; exit 2; }
for t in conntrack nc iptables ip; do
	command -v "$t" >/dev/null && continue
	apt-get install -y -qq --no-install-recommends conntrack >/dev/null
done

NS=(sp-srv sp-rta sp-rtb sp-a sp-b)
cleanup() { for n in "${NS[@]}"; do ip netns del "$n" 2>/dev/null || true; done; }
trap cleanup EXIT
cleanup

x() { local n=$1; shift; ip netns exec "$n" "$@"; }

for n in "${NS[@]}"; do ip netns add "$n"; x "$n" ip link set lo up; done
x sp-srv ip link add br0 type bridge
x sp-srv ip addr add 198.51.100.1/24 dev br0
x sp-srv ip link set br0 up

router() { # router NAME WANIP LANNET HOST
	local r=$1 wan=$2 lan=$3 h=$4
	ip link add "w-$r" netns "$r" type veth peer name "b-$r" netns sp-srv
	x sp-srv ip link set "b-$r" master br0 up
	x "$r" ip link set "w-$r" name wan
	x "$r" ip addr add "$wan/24" dev wan
	x "$r" ip link set wan up
	ip link add "l-$r" netns "$r" type veth peer name "h-$r" netns "$h"
	x "$r" ip link set "l-$r" name lan
	x "$r" ip addr add "$lan.1/24" dev lan
	x "$r" ip link set lan up
	x "$h" ip link set "h-$r" name eth0
	x "$h" ip addr add "$lan.2/24" dev eth0
	x "$h" ip link set eth0 up
	x "$h" ip route add default via "$lan.1"
	x "$r" sysctl -qw net.ipv4.ip_forward=1
	x "$r" iptables -A INPUT -i wan -p udp -j DROP
}
router sp-rta 198.51.100.10 10.1.0 sp-a
router sp-rtb 198.51.100.20 10.2.0 sp-b

nat() { # nat ROUTER pr|sym
	x "$1" iptables -t nat -F POSTROUTING
	x "$1" conntrack -F >/dev/null 2>&1 || true
	if [ "$2" = sym ]; then
		x "$1" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE --random-fully
	else
		x "$1" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE
	fi
}

fails=0
check() { # check DESC GOT WANT
	if [ "$2" = "$3" ]; then echo "  ok    $1: $2"; else echo "  FAIL  $1: got $2, want $3"; fails=$((fails + 1)); fi
}

# mapped HOST ROUTER DPORT: external port the router gave HOST:4000 → srv:DPORT.
mapped() {
	printf x | x "$1" nc -u -w1 -p 4000 198.51.100.1 "$3" >/dev/null 2>&1 || true
	x "$2" conntrack -L -p udp --orig-port-src 4000 --orig-port-dst "$3" 2>/dev/null |
		grep -o 'dport=[0-9]*' | tail -1 | cut -d= -f2
}

echo "== mapping (same local port 4000 to srv:3478 and srv:3479)"
for mode in pr sym; do
	nat sp-rta "$mode"
	p1=$(mapped sp-a sp-rta 3478)
	p2=$(mapped sp-a sp-rta 3479)
	echo "  $mode: 10.1.0.2:4000 -> 198.51.100.10:$p1 (to :3478), 198.51.100.10:$p2 (to :3479)"
	if [ "$mode" = pr ]; then
		check "MASQUERADE keeps the mapping" "$([ "$p1" = "$p2" ] && echo same || echo different)" same
	else
		check "MASQUERADE --random-fully maps per destination" "$([ -n "$p1" ] && [ "$p1" != "$p2" ] && echo different || echo same)" different
	fi
done

# side NS LPORT DST DPORT TAG OUT: send 15 datagrams over 3 s, print what came back.
side() {
	(for i in $(seq 15); do echo "$5$i"; sleep 0.2; done) |
		x "$1" timeout 4 nc -u -p "$2" "$3" "$4" >"$6" 2>/dev/null || true
}

# punch ORDER: both ends talk to each other's router at the ports MASQUERADE
# keeps (a:5000, b:6000). ORDER: sim | peer-first (b's packets reach rt-a
# before a sends) | local-first (a sends first).
punch() {
	local order=$1 ta tb
	ta=$(mktemp) tb=$(mktemp)
	case $order in
	peer-first) printf b0 | x sp-b nc -u -w1 -p 6000 198.51.100.10 5000 >/dev/null 2>&1 || true ;;
	local-first) printf a0 | x sp-a nc -u -w1 -p 5000 198.51.100.20 6000 >/dev/null 2>&1 || true ;;
	esac
	side sp-a 5000 198.51.100.20 6000 a "$ta" &
	side sp-b 6000 198.51.100.10 5000 b "$tb" &
	wait
	local ra rb
	ra=$(grep -c '^b' "$ta" || true) rb=$(grep -c '^a' "$tb" || true)
	rm -f "$ta" "$tb"
	if [ "$ra" -gt 0 ] && [ "$rb" -gt 0 ]; then echo "OK(a<-b $ra, b<-a $rb)"; else echo "KO(a<-b $ra, b<-a $rb)"; fi
}

echo "== hole punching"
nat sp-rta pr
nat sp-rtb pr
r=$(punch sim)
check "pr<->pr simultaneous" "${r%%(*}" OK
echo "        $r"
nat sp-rta pr
nat sp-rtb sym
r=$(punch sim)
check "pr<->sym simultaneous" "${r%%(*}" KO
echo "        $r"

echo "== pr<->pr start order (conntrack collision; recorded, not asserted)"
for order in local-first peer-first; do
	nat sp-rta pr
	nat sp-rtb pr
	r=$(punch "$order")
	echo "  $order: $r"
	x sp-rta conntrack -L -p udp 2>/dev/null | grep -E 'sport=(5000|6000)' | sed 's/^/        rt-a: /' || true
done

# Same, with rt-a accepting inbound UDP (no DROP rule: the early packet is
# delivered to rt-a's INPUT, answered with ICMP port unreachable, and its
# conntrack entry is confirmed, so it can collide with a's later SNAT).
echo "== pr<->pr peer-first, rt-a without the inbound UDP DROP rule"
x sp-rta iptables -D INPUT -i wan -p udp -j DROP
nat sp-rta pr
nat sp-rtb pr
r=$(punch peer-first)
echo "  peer-first/accepting router: $r"
x sp-rta conntrack -L -p udp 2>/dev/null | grep -E 'sport=(5000|6000)' | sed 's/^/        rt-a: /' || true
x sp-rta iptables -A INPUT -i wan -p udp -j DROP

echo
if [ "$fails" -gt 0 ]; then
	echo "SP2: $fails check(s) failed"
	exit 1
fi
echo "SP2: OK"

#!/usr/bin/env bash
# M6 F0 spike SP7, macOS half — manual
# (sudo on a real Mac). IPv6 inside the mesh on macOS: what stream V's
# netcfg will do on darwin, by hand on a utun:
#   1. `ifconfig <utun> inet6 <ula> prefixlen 128` (the node's /128);
#   2. `route -n add -inet6 <ula/64> -interface <utun>` (the network's /64);
#   3. ping6 a peer through the tunnel, also with 1400-byte payloads over a
#      1280 MTU on the peer (PMTU / fragmentation: informative);
#   4. removing both leaves `netstat -rn -f inet6` and the utun's addresses
#      as they were (diff);
#   5. (stream V3, exit node with IPv6, Q27) ::/1 + 8000::/1 through the
#      utun, as netcfg's SetExit does on darwin: global IPv6 now goes into
#      the utun (with a peer that has ::/0 it would leave through the exit;
#      here no peer has it, so it is dropped: no leak either way).
# Stream V's netcfg uses exactly these argv: `ifconfig <utun> inet6 <a>
# prefixlen 128 alias` / `... -alias` and one `route -n add -inet6
# <peer>/128 -interface <utun>` per peer (the script adds the /64 to keep
# the wg-quick peer simple; step 2b checks the /128 form too).
#
#   sudo scripts/spike-ipv6-macos.sh [utun]
#
# Without <utun> the script makes one with wg-quick (brew install
# wireguard-tools) peered with a Linux client (scripts/dev-linux.sh shell),
# IPv4-only (Table = off): the IPv6 config is then added by hand, which is
# the point. With <utun> (e.g. a running `relnet up`), it only adds/removes
# the address and route and pings PEER6 if set (no peer there has IPv6 yet,
# so expect only steps 1, 2 and 4).
# The ULA used is fd7a:5eed:99::/64 — never inside fd52:4c4e:6574::/48
# (pathbind's virtual endpoints).
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "spike-ipv6-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "spike-ipv6-macos: run with sudo" >&2; exit 2; }

NET6=fd7a:5eed:99::/64
SELF6=fd7a:5eed:99::1
PEER6=${PEER6:-fd7a:5eed:99::2}
PORT=${WG_PORT:-51898}
UTUN=${1:-}
work=$(mktemp -d)
wg_up=0
addr_added=0
route_added=0
host_added=0
exit_added=0
row() { printf '%-58s %s\n' "$1" "$2"; }
state() { # state FILE
	{
		netstat -rn -f inet6 | awk '{print $1, $2, $4}' | grep -v -E '^(Routing|Internet6|Destination)'
		[ -n "$UTUN" ] && ifconfig "$UTUN" 2>/dev/null | grep inet6 | grep -v fe80
	} >"$1" || true
}
cleanup() {
	set +e
	if [ "$exit_added" = 1 ]; then
		route -q -n delete -inet6 8000::/1 -interface "$UTUN" >/dev/null 2>&1
		route -q -n delete -inet6 ::/1 -interface "$UTUN" >/dev/null 2>&1
	fi
	[ "$host_added" = 1 ] && route -q -n delete -inet6 "$PEER6/128" -interface "$UTUN" >/dev/null 2>&1
	[ "$route_added" = 1 ] && route -q -n delete -inet6 "$NET6" -interface "$UTUN" >/dev/null 2>&1
	[ "$addr_added" = 1 ] && ifconfig "$UTUN" inet6 "$SELF6" prefixlen 128 -alias 2>/dev/null
	state "$work/after"
	[ "$wg_up" = 1 ] && wg-quick down "$work/relnetv6.conf" >/dev/null 2>&1
	echo
	echo "== netstat -rn -f inet6 and $UTUN inet6 addresses, before/after"
	diff "$work/before" "$work/after" && echo "(identical)"
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ -z "$UTUN" ]; then
	for c in wg wg-quick; do command -v "$c" >/dev/null || { echo "needs $c (brew install wireguard-tools)" >&2; exit 2; }; done
	umask 077
	wg genkey >"$work/mac.key"
	wg genkey >"$work/cli.key"
	{
		echo "[Interface]"
		echo "PrivateKey = $(cat "$work/mac.key")"
		echo "Address = 100.64.98.1/32"
		echo "ListenPort = $PORT"
		echo "Table = off"
		echo "[Peer]"
		echo "PublicKey = $(wg pubkey <"$work/cli.key")"
		echo "AllowedIPs = 100.64.98.2/32, $PEER6/128"
	} >"$work/relnetv6.conf"
	wg-quick up "$work/relnetv6.conf" >/dev/null 2>&1
	wg_up=1
	UTUN=$(wg show interfaces | tr ' ' '\n' | while read -r i; do
		[ "$(wg show "$i" listen-port)" = "$PORT" ] && echo "$i"
	done | head -1)
	cat <<EOF
== Linux peer (another terminal: scripts/dev-linux.sh shell):
   MAC=\$(getent ahostsv4 host.docker.internal | awk 'NR==1 {print \$1}')
   ip link add wg0 type wireguard
   echo '$(cat "$work/cli.key")' > /tmp/k && wg set wg0 private-key /tmp/k \\
     peer '$(wg pubkey <"$work/mac.key")' endpoint "\$MAC:$PORT" allowed-ips 100.64.98.1/32,$SELF6/128 persistent-keepalive 5
   ip addr add 100.64.98.2/32 dev wg0 && ip -6 addr add $PEER6/128 dev wg0
   ip link set wg0 up mtu 1280
   ip route add 100.64.98.1/32 dev wg0 && ip -6 route add $NET6 dev wg0
   ping -c2 100.64.98.1
Press Enter when the peer is up.
EOF
	read -r _
fi
ifconfig "$UTUN" >/dev/null || { echo "no interface $UTUN" >&2; exit 2; }
state "$work/before"
row "utun / mtu" "$UTUN / $(ifconfig "$UTUN" | awk '/mtu/ {print $NF; exit}')"

ifconfig "$UTUN" inet6 "$SELF6" prefixlen 128 alias
addr_added=1
row "ifconfig inet6 $SELF6/128" "$(ifconfig "$UTUN" | grep -c "$SELF6") address(es)"
route -q -n add -inet6 "$NET6" -interface "$UTUN" >/dev/null
route_added=1
row "route get -inet6 $PEER6" "$(route -n get -inet6 "$PEER6" | awk '/interface:/ {print $2}') (want $UTUN)"
row "route get -inet6 $PEER6 source" "$(route -n get -inet6 "$PEER6" | awk '/if address:/ {print $3}') (want $SELF6)"
row "ping6 $PEER6" "$(ping6 -c 3 -i 0.3 "$PEER6" 2>&1 | awk -F', ' '/packets/ {print $2}')"
row "ping6 -s 1400 $PEER6 (PMTU, informative)" "$(ping6 -c 3 -i 0.3 -s 1400 "$PEER6" 2>&1 | awk -F', ' '/packets/ {print $2}')"
row "ping6 -D -s 1400 (no fragmentation; want failure/PTB)" "$(ping6 -c 2 -D -s 1400 "$PEER6" 2>&1 | awk -F', ' '/packets/ {print $2}')"
row "TCP to [$PEER6]:22 (if the peer runs sshd/nc -l)" "$(nc -6 -z -w 3 "$PEER6" 22 2>&1 && echo open || echo closed/none)"

# 2b. The /128 per peer (netcfg's form) on top of the /64: accepted, wins.
if route -q -n add -inet6 "$PEER6/128" -interface "$UTUN" >/dev/null 2>&1; then
	host_added=1
	row "route add -inet6 $PEER6/128 -interface" "ok ($(route -n get -inet6 "$PEER6" | awk '/interface:/ {print $2}'))"
else
	row "route add -inet6 $PEER6/128 -interface" "FAILED"
fi

# 5. Exit node with IPv6 (V3): ::/1 + 8000::/1 through the utun.
G6=2001:4860:4860::8888
row "route get -inet6 $G6 before" "$(route -n get -inet6 "$G6" 2>/dev/null | awk '/interface:/ {print $2}')"
if route -q -n add -inet6 ::/1 -interface "$UTUN" >/dev/null 2>&1 && route -q -n add -inet6 8000::/1 -interface "$UTUN" >/dev/null 2>&1; then
	exit_added=1
	row "::/1 + 8000::/1 -interface $UTUN" "ok"
	row "route get -inet6 $G6 with exit" "$(route -n get -inet6 "$G6" | awk '/interface:/ {print $2}') (want $UTUN)"
	row "route get -inet6 $G6 source" "$(route -n get -inet6 "$G6" | awk '/if address:/ {print $3}') (want $SELF6)"
	row "ping6 $G6 (no peer has ::/0: want 0 received)" "$(ping6 -c 2 -i 0.3 "$G6" 2>&1 | awk -F', ' '/packets/ {print $2}')"
else
	row "::/1 + 8000::/1 -interface $UTUN" "FAILED (netcfg falls back to a reject route: IPv6 exit refused)"
fi

cat <<'EOF'

Checklist SP7 macOS:
 [ ] ifconfig utunN inet6 <ula> prefixlen 128 accepted; route -inet6 /64 via the utun
 [ ] route get picks the utun and the ULA as source
 [ ] ping6 through the tunnel (wg-quick mode)
 [ ] 1400-byte ping6 with MTU 1280 on the peer: note result (fragmented / PTB)
 [ ] route add -inet6 <peer>/128 -interface utunN accepted (netcfg's per-peer form)
 [ ] exit v6: ::/1 + 8000::/1 via the utun accepted; global IPv6 picks the utun and the ULA as source
 [ ] netstat -rn -f inet6 and the utun's addresses identical after cleanup
EOF

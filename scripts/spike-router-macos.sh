#!/usr/bin/env bash
# M6 F0 spike SP3: a Mac as subnet router and exit
# node — the OS half. Manual, on a real Mac with sudo.
#
#   sudo scripts/spike-router-macos.sh <uplink> <lan-host:port>
#   e.g. sudo scripts/spike-router-macos.sh en0 192.168.1.1:80
#
# What it validates (and what it does not). relnet's router does not run on
# macOS yet (routerStart fails outside Linux; that is stream X), so the mesh
# side is a plain WireGuard tunnel made with wg-quick (brew install
# wireguard-tools; it brings wireguard-go and a utun), peered with a Linux
# client: a container of scripts/dev-linux.sh shell (Docker Desktop) or any
# Linux box (CLIENT_ENDPOINT=<ip:port> for a VPS: then the Mac dials it).
# The packets arrive on the utun from 100.64.99.2 exactly as relnet's would,
# so this checks the macOS pieces stream X will drive:
#   1. /etc/pf.conf has nat-anchor/anchor "com.apple/*" and Internet Sharing
#      is off (else: abort, PROTOCOL-M6 "Router en macOS", Q18);
#   2. sysctl net.inet.ip.forwarding saved, set to 1, restored;
#   3. `pfctl -E` returns a token; `pfctl -X <token>` releases it, so pf's
#      enabled state is what it was before (pfctl -si "Status");
#   4. the NAT rule in anchor com.apple/relnet:
#        nat on <uplink> inet from 100.64.0.0/10 to any -> (<uplink>)
#      makes client → <lan-host:port> and client → Internet work;
#   5. throughput client → LAN (criterion ≥ 200 Mbit/s; wireguard-go here,
#      relnet's userspace engine will add its filter cost on top);
#   6. after cleanup: the anchor is empty, forwarding and pf status as before.
# NOT validated here: ":22 blocked" — on macOS that filter is relnet's
# userspace engine (stream X2), not pf. The script only shows that a pf
# filter rule in the same anchor also sees forwarded traffic (informative).
# `curl ifconfig.me` from a Docker Desktop container shows the Mac's public
# IP with or without the tunnel (Docker Desktop egresses through the Mac):
# the proof that the exit path is used is the pf state count for 100.64.99.2
# and the utun byte counters, printed below. From a VPS client the public IP
# itself is the proof.
set -euo pipefail

[ "$(uname)" = Darwin ] || { echo "spike-router-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "spike-router-macos: run with sudo" >&2; exit 2; }
UPLINK=${1:?usage: sudo $0 <uplink> <lan-host:port>}
LAN=${2:?usage: sudo $0 <uplink> <lan-host:port>}
LANHOST=${LAN%:*}
LANPORT=${LAN##*:}
ifconfig "$UPLINK" >/dev/null || { echo "no interface $UPLINK" >&2; exit 2; }
for c in wg wg-quick; do
	command -v "$c" >/dev/null || { echo "spike-router-macos: needs $c (brew install wireguard-tools; sudo keeps PATH? use sudo env PATH=\$PATH ...)" >&2; exit 2; }
done

ANCHOR=com.apple/relnet
PORT=${WG_PORT:-51899}
work=$(mktemp -d)
token=
fwd_before=
wg_up=0
row() { printf '%-60s %s\n' "$1" "$2"; }
pfstatus() { pfctl -si 2>/dev/null | awk '/^Status:/ {print $2}'; }
snapshot() { # snapshot FILE
	{
		echo "forwarding=$(sysctl -n net.inet.ip.forwarding)"
		echo "pf=$(pfstatus)"
		echo "-- nat in $ANCHOR"
		pfctl -a "$ANCHOR" -sn 2>/dev/null
		echo "-- rules in $ANCHOR"
		pfctl -a "$ANCHOR" -sr 2>/dev/null
		echo "-- routes"
		netstat -rn -f inet | awk '{print $1, $2, $4}' | grep -v -E '^(Routing|Internet|Destination)'
	} >"$1"
}
cleanup() {
	set +e
	[ "$wg_up" = 1 ] && wg-quick down "$work/relnetspk.conf" >/dev/null 2>&1
	pfctl -a "$ANCHOR" -F all >/dev/null 2>&1
	[ -n "$token" ] && pfctl -X "$token" >/dev/null 2>&1
	[ -n "$fwd_before" ] && sysctl -w net.inet.ip.forwarding="$fwd_before" >/dev/null
	snapshot "$work/after"
	echo
	echo "== state diff before/after (route lines macOS rewrote itself, e.g. ARP, can be ignored)"
	diff "$work/before" "$work/after" && echo "(identical)"
	rm -rf "$work"
}

# 1. Preconditions.
if ! grep -q '^nat-anchor "com.apple/\*"' /etc/pf.conf || ! grep -q '^anchor "com.apple/\*"' /etc/pf.conf; then
	echo "ABORT: /etc/pf.conf does not include nat-anchor/anchor \"com.apple/*\" (managed pf?)" >&2
	exit 1
fi
sharing=
pgrep -x InternetSharing >/dev/null 2>&1 && sharing="InternetSharing running"
if [ -n "$(pfctl -a com.apple/internet-sharing -sn 2>/dev/null)" ]; then sharing="$sharing; com.apple/internet-sharing has NAT rules"; fi
if defaults read /Library/Preferences/SystemConfiguration/com.apple.nat NAT 2>/dev/null | grep -q 'Enabled = 1'; then
	sharing="$sharing; com.apple.nat Enabled = 1"
fi
if [ -n "$sharing" ]; then
	echo "ABORT: Internet Sharing is on ($sharing): relnet must refuse to start here" >&2
	exit 1
fi
row "pf.conf anchors com.apple/*" "ok"
row "Internet Sharing" "off"

snapshot "$work/before"
trap cleanup EXIT
trap 'exit 130' INT TERM
fwd_before=$(sysctl -n net.inet.ip.forwarding)
pf_before=$(pfstatus)
row "before: net.inet.ip.forwarding / pf" "$fwd_before / $pf_before"

# 2-3. Forwarding and pf.
sysctl -w net.inet.ip.forwarding=1 >/dev/null
token=$(pfctl -E 2>&1 | awk '/[Tt]oken/ {print $NF}')
row "pfctl -E token" "${token:-NONE (criterion fails)}"
row "pf status now" "$(pfstatus)"

# The mesh side: wg-quick on 100.64.99.1, peer 100.64.99.2.
umask 077
wg genkey >"$work/mac.key"
wg pubkey <"$work/mac.key" >"$work/mac.pub"
wg genkey >"$work/cli.key"
wg pubkey <"$work/cli.key" >"$work/cli.pub"
{
	echo "[Interface]"
	echo "PrivateKey = $(cat "$work/mac.key")"
	echo "Address = 100.64.99.1/32"
	echo "ListenPort = $PORT"
	echo "Table = off"
	echo "[Peer]"
	echo "PublicKey = $(cat "$work/cli.pub")"
	echo "AllowedIPs = 100.64.99.2/32"
	if [ -n "${CLIENT_ENDPOINT:-}" ]; then
		echo "Endpoint = $CLIENT_ENDPOINT"
		echo "PersistentKeepalive = 15"
	fi
} >"$work/relnetspk.conf"
wg-quick up "$work/relnetspk.conf" >/dev/null 2>&1
wg_up=1
UTUN=$(wg show interfaces | tr ' ' '\n' | while read -r i; do
	[ "$(wg show "$i" listen-port)" = "$PORT" ] && echo "$i"
done | head -1)
route -q -n add -host 100.64.99.2 -interface "$UTUN" >/dev/null 2>&1 || true
row "tunnel interface" "$UTUN (100.64.99.1, port $PORT)"

# 4. NAT (and an informative filter rule) in the anchor.
cat >"$work/anchor.conf" <<EOF
nat on $UPLINK inet from 100.64.0.0/10 to any -> ($UPLINK)
block drop quick on $UTUN inet proto tcp from 100.64.0.0/10 to $LANHOST port 22
EOF
pfctl -a "$ANCHOR" -f "$work/anchor.conf"
row "anchor $ANCHOR nat" "$(pfctl -a "$ANCHOR" -sn 2>/dev/null | tr '\n' ' ')"
row "anchor $ANCHOR rules" "$(pfctl -a "$ANCHOR" -sr 2>/dev/null | tr '\n' ' ')"

MACIP=$(ipconfig getifaddr "$UPLINK" || true)
PUB=$(curl -s -m 5 https://ifconfig.me || echo "?")
MACPUB=$(cat "$work/mac.pub")
CLIKEY=$(cat "$work/cli.key")
cat <<EOF

== Now set up the Linux client (another terminal). Docker Desktop:
   scripts/dev-linux.sh shell
   # inside the container:
   MAC=\$(getent ahostsv4 host.docker.internal | awk 'NR==1 {print \$1}')
   ip link add wg0 type wireguard
   echo '$CLIKEY' > /tmp/k && wg set wg0 private-key /tmp/k listen-port 51900 \\
     peer '$MACPUB' endpoint "\$MAC:$PORT" allowed-ips 0.0.0.0/0 persistent-keepalive 5
   ip addr add 100.64.99.2/32 dev wg0 && ip link set wg0 up mtu 1380
   ip route add 100.64.99.1/32 dev wg0
   ip route add $LANHOST/32 dev wg0                       # subnet router
   ping -c3 100.64.99.1 && nc -zw3 $LANHOST $LANPORT && echo LAN-OK
   nc -zw3 $LANHOST 22 && echo "22 OPEN (pf rule did not apply)" || echo "22 blocked (pf anchor filter sees forwarded traffic)"
   # throughput (LAN host running 'iperf3 -s', or a big file over HTTP):
   iperf3 -c $LANHOST -t 10 || curl -o /dev/null -w '%{speed_download} B/s\n' http://$LAN/<bigfile>
   # exit node: everything else via the Mac, but keep the tunnel's own path
   ip route add "\$MAC/32" via \$(ip route show default | awk '{print \$3}')
   ip route add 0.0.0.0/1 dev wg0 && ip route add 128.0.0.0/1 dev wg0
   curl -s -m 5 https://ifconfig.me; echo   # Mac's public IP is $PUB
   ip route del 0.0.0.0/1 dev wg0; ip route del 128.0.0.0/1 dev wg0; ip link del wg0
 From a VPS instead: rerun with CLIENT_ENDPOINT=<vps-ip>:51900 and the same
 commands (endpoint = the Mac's public IP; the Mac keeps the NAT open).
 The Mac's LAN address on $UPLINK is ${MACIP:-?}.

Press Enter when the client checks are done (Ctrl-C aborts and cleans up).
EOF
read -r _
row "pf states from 100.64.99.2 (NAT used)" "$(pfctl -ss 2>/dev/null | grep -c '100.64.99.2' || true)"
row "tunnel transfer (rx, tx bytes)" "$(wg show "$UTUN" transfer | awk '{print $2", "$3}')"
row "forwarding during test" "$(sysctl -n net.inet.ip.forwarding)"
echo
echo "Cleaning up (wg-quick down, anchor flush, pfctl -X $token, sysctl restore)..."
cleanup
trap - EXIT INT TERM
row "after: net.inet.ip.forwarding / pf" "$(sysctl -n net.inet.ip.forwarding) / $(pfstatus)"
cat <<'EOF'

Checklist SP3 (fill in):
 [ ] pf.conf anchors present; Internet Sharing detected → aborts (try once with it on)
 [ ] pfctl -E gave a token; after -X the pf Status equals the one before
 [ ] client → lan-host:port OK through the Mac (LAN-OK)
 [ ] client → lan-host:22 blocked (here by the informative pf rule; relnet: engine, X2)
 [ ] exit: curl ifconfig.me = Mac public IP (VPS client) / pf states > 0 (Docker client)
 [ ] throughput client → LAN ≥ 200 Mbit/s (note the figure)
 [ ] diff before/after empty: anchor empty, forwarding and pf status restored
EOF

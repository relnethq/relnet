#!/usr/bin/env bash
# M6 F0 spike SP11 — manual (sudo on a real
# Mac with Wi-Fi and a phone hotspot). Changing networks with an exit node
# in use: today relnet's sockets stay bound (IP_BOUND_IF) to the old
# interface/route and you need `relnet down` + `up`. This
# measures the baseline and, once stream X3 lands, the fix:
#   - the routing socket notifications (`route -n monitor`: RTM_ADD /
#     RTM_DELETE / RTM_CHANGE of the default route) and their timing;
#   - seconds from the switch until traffic flows again through the exit
#     (curl ifconfig.me = the exit's IP) and to a peer over the relay
#     (ping <peer mesh ip>); criterion < 5 s;
#   - leaks while switching: packets to the probe's IP or to port 53 on the
#     physical interfaces (tcpdump on Wi-Fi; the hotspot may be the same
#     en0 or a new interface: both are captured if given).
#
#   sudo scripts/spike-rebind-macos.sh <exit-public-ip> <peer-mesh-ip> [extra-if]
#
# Before: `sudo relnet up ... -exit-node <exit>` running and working (curl
# ifconfig.me shows <exit-public-ip>), and <peer-mesh-ip> reachable over the
# relay (relnet status: path relay). Until stream D lands, DNS queries on
# the physical interface are expected (DNS does not go through the exit in
# M5): they are counted apart.
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "spike-rebind-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "spike-rebind-macos: run with sudo" >&2; exit 2; }
EXITIP=${1:?usage: sudo $0 <exit-public-ip> <peer-mesh-ip> [extra-if]}
PEER=${2:?usage: sudo $0 <exit-public-ip> <peer-mesh-ip> [extra-if]}
EXTRA=${3:-}
PHYS=$(route -n get default | awk '/interface:/ {print $2}')
WIFI=$(networksetup -listallhardwareports | awk '/Wi-Fi/ {getline; print $2}')
PROBE=ifconfig.me
PROBEIP=$(dig +short "$PROBE" A | grep -E '^[0-9.]+$' | head -1)
work=$(mktemp -d)
pids=()
cleanup() {
	set +e
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
	pkill -f 'route -n monitor' 2>/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT TERM
row() { printf '%-58s %s\n' "$1" "$2"; }
now() { perl -MTime::HiRes=time -e 'printf "%.2f\n", time'; }

row "Wi-Fi interface / default route interface" "$WIFI / ${PHYS:-?}"
row "probe $PROBE ($PROBEIP) now answers" "$(curl -s -m 4 https://$PROBE || echo fail) (want $EXITIP)"
row "ping $PEER" "$(ping -c1 -t2 "$PEER" >/dev/null 2>&1 && echo ok || echo FAIL)"

for i in $WIFI $EXTRA; do
	tcpdump -n -l -tttt -i "$i" "host $PROBEIP or port 53" >"$work/leak.$i" 2>/dev/null &
	pids+=($!)
done
route -n monitor | while read -r l; do
	case $l in
	RTM_ADD* | RTM_DELETE* | RTM_CHANGE* | RTM_IFINFO* | RTM_NEWADDR* | RTM_DELADDR*) printf '%s %s\n' "$(now)" "$l" ;;
	esac
done >"$work/rtm" &
pids+=($!)
(while :; do
	t=$(now)
	ip=$(curl -s -m 2 "https://$PROBE" || true)
	printf '%s exit %s\n' "$t" "${ip:-fail}"
	sleep 0.5
done) >"$work/exit.log" &
pids+=($!)
(while :; do
	t=$(now)
	if ping -c1 -t1 "$PEER" >/dev/null 2>&1; then r=ok; else r=fail; fi
	printf '%s relay %s\n' "$t" "$r"
	sleep 0.5
done) >"$work/relay.log" &
pids+=($!)

sleep 3
echo
echo "Now: switch Wi-Fi to the phone hotspot (menu bar), wait until both probes"
echo "recover or 60 s pass, then press Enter. Then switch back and press Enter again."
read -r _
t1=$(now)
echo "(marked switch #1 done at $t1)"
read -r _
t2=$(now)
echo "(marked switch #2 done at $t2)"
sleep 10
cleanup
trap - EXIT INT TERM

# The longest run of failures (or wrong exit IP) in each log, in seconds.
gap() { # gap FILE OKPATTERN
	awk -v ok="$2" '{ if ($3 ~ ok) { if (start) { d = $1 - start; if (d > m) m = d; start = 0 } }
		else if (!start) start = $1 }
		END { if (start) print "still failing"; else printf "%.1f s\n", m }' "$1"
}
echo
echo "== routing socket messages (default route and addresses)"
grep -E 'default|RTM_NEWADDR|RTM_DELADDR|RTM_IFINFO' "$work/rtm" | head -40 || true
echo
row "longest outage via exit (want < 5 s)" "$(gap "$work/exit.log" "^$EXITIP\$")"
row "longest outage to $PEER over relay (want < 5 s)" "$(gap "$work/relay.log" '^ok$')"
row "probe answered with an IP other than the exit (leak)" "$(awk -v e="$EXITIP" '$3 != e && $3 != "fail"' "$work/exit.log" | wc -l | tr -d ' ') times"
for i in $WIFI $EXTRA; do
	row "packets to $PROBEIP on $i (want 0)" "$(grep -c "$PROBEIP" "$work/leak.$i" || true)"
	row "DNS packets on $i (want 0 since stream D)" "$(grep -c '\.53[: ]' "$work/leak.$i" || true)"
	grep '\.53[: ]' "$work/leak.$i" | head -20 | sed 's/^/    /' || true
done
cp "$work/exit.log" "$work/relay.log" "$work/rtm" "$work"/leak.* /var/tmp/ 2>/dev/null && echo "(raw logs in /var/tmp/{exit,relay}.log, /var/tmp/rtm, /var/tmp/leak.<if>)"
rm -rf "$work"

cat <<'EOF'

Checklist SP11 (first run = M5.1 baseline):
 [ ] route -n monitor shows RTM_DELETE/RTM_ADD of default on each switch (note delay)
 [ ] traffic through the exit back in < 5 s after each switch (baseline: expected to fail)
 [ ] traffic to the peer over the relay back in < 5 s
 [ ] 0 packets to the probe on the physical interface; probe never shows the local IP
 [ ] with stream X3: relnet's log shows "network changed: rebinding" once per switch
     (and "network change: socket rebound, paths probed again") and never while just idling
EOF

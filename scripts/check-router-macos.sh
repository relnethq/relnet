#!/usr/bin/env bash
# shellcheck disable=SC2015 # ok/row never fail: "A && ok || bad" is an if-then-else here
# M6 stream X (X1-X2): check a Mac as relnet subnet router / exit node.
# Manual, on a real Mac with sudo. Nothing here is run by the tests.
#
#   sudo scripts/check-router-macos.sh <relnet-binary> <control-url> <auth-key> <lan-cidr> [lan-host:port]
#   e.g. sudo scripts/check-router-macos.sh ./relnet https://ctl.example:8443 rla_xxx 192.168.50.0/24 192.168.50.10:80
#
# It runs `relnet up -advertise-routes <lan-cidr> -advertise-exit-node` with
# its own state dir, checks what macOS shows while it routes, then stops it
# (SIGTERM, like relnet down) and checks that pf, the anchor and
# net.inet.ip.forwarding are exactly as before. Then it does the same with
# a crash (kill -9) and checks that the NEXT start cleans up. Approve the
# routes in the control (relnet routes approve, or auto_approvers) when
# asked. The traffic part (client → LAN :80 ok, :22 blocked, curl
# ifconfig.me = the Mac's public IP) is done from a client node by hand.
# RELNET_UP_FLAGS adds flags to relnet up (e.g. -insecure for a plain-HTTP
# control on the Mac's LAN address, so peers learn an endpoint they reach).
set -euo pipefail

[ "$(uname)" = Darwin ] || { echo "check-router-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "check-router-macos: run with sudo" >&2; exit 2; }
RELNET=${1:?usage: sudo $0 <relnet-binary> <control-url> <auth-key> <lan-cidr> [lan-host:port]}
CTL=${2:?control url}
KEY=${3:?auth key}
LAN=${4:?lan cidr}
LANHP=${5:-}
ANCHOR=com.apple/relnet
STATE=$(mktemp -d)/relnet
work=$(mktemp -d)
pid=
fails=0
row() { printf '%-58s %s\n' "$1" "$2"; }
ok() { row "$1" "ok"; }
bad() { row "$1" "FAIL ${2:-}"; fails=$((fails + 1)); }
pfstatus() { pfctl -si 2>/dev/null | awk '/^Status:/ {print $2}'; }
snapshot() {
	{
		echo "forwarding=$(sysctl -n net.inet.ip.forwarding)"
		echo "pf=$(pfstatus)"
		echo "-- nat in $ANCHOR"
		pfctl -a "$ANCHOR" -sn 2>/dev/null
		echo "-- rules in $ANCHOR"
		pfctl -a "$ANCHOR" -sr 2>/dev/null
	} >"$1"
}
cleanup() {
	set +e
	[ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

start() {
	# RELNET_UP_FLAGS is a space-separated list of flags; split it into an
	# array (the ${a[@]+...} form keeps bash 3.2 happy when it is empty).
	local up_flags=()
	read -r -a up_flags <<<"${RELNET_UP_FLAGS:-}"
	RELNET_AUTH_KEY="$KEY" "$RELNET" up -control "$CTL" -state-dir "$STATE" -name mac-router \
		-advertise-routes "$LAN" -advertise-exit-node ${up_flags[@]+"${up_flags[@]}"} >"$work/log" 2>&1 &
	pid=$!
}
wait_forwarding() {
	for _ in $(seq 1 120); do
		# fwd.json of this run: after a kill -9 the old forwarding and NAT
		# are still there, so they alone do not mean the new run is up.
		if [ "$(sysctl -n net.inet.ip.forwarding)" = 1 ] && pfctl -a "$ANCHOR" -sn 2>/dev/null | grep -q '^nat' &&
			grep -q "\"pid\":$pid," "/Library/Application Support/relnet/fwd.json" 2>/dev/null; then
			return 0
		fi
		sleep 1
	done
	return 1
}

[ -f /Library/Application\ Support/relnet/fwd.json ] && echo "note: a previous fwd.json exists (crash leftovers): the first start cleans it"
PFSUM=$(shasum /etc/pf.conf)
snapshot "$work/before"
row "before: forwarding / pf" "$(sysctl -n net.inet.ip.forwarding) / $(pfstatus)"

echo "== 1. start, approve the routes in the control if needed (waits up to 120 s)"
start
if wait_forwarding; then ok "forwarding=1 and NAT in $ANCHOR"; else bad "forwarding/NAT did not come up" "(log: $(tail -3 "$work/log" | tr '\n' ' '))"; fi
UPLINK=$(route -n get default | awk '/interface:/ {print $2}')
pfctl -a "$ANCHOR" -sn 2>/dev/null | grep -q "nat on $UPLINK inet from 100.64.0.0/10 to any -> ($UPLINK)" &&
	ok "NAT on the default route's interface ($UPLINK)" || bad "NAT rule" "$(pfctl -a "$ANCHOR" -sn 2>/dev/null)"
[ "$(pfstatus)" = Enabled ] && ok "pf enabled (with relnet's reference)" || bad "pf not enabled"
grep -q 'macOS (beta)' "$work/log" && ok "beta notice in the log (sleep: $(grep -o 'may sleep ([^)]*)' "$work/log" || echo 'no'))" || bad "beta notice"
[ "$(shasum /etc/pf.conf)" = "$PFSUM" ] && ok "/etc/pf.conf untouched (relnet never writes it)" || bad "/etc/pf.conf changed"
if [ -n "$LANHP" ]; then
	cat <<EOF

   From a client node (relnet up -accept-routes -exit-node mac-router), check by hand:
     nc -zw3 ${LANHP%:*} ${LANHP##*:} && echo LAN-OK          # allowed by the ACL
     nc -zw3 ${LANHP%:*} 22 || echo "22 blocked"              # not in the ACL
     curl -s ifconfig.me                                      # = this Mac's public IP: $(curl -s -m 5 https://ifconfig.me || echo ?)
   Optional, Wi-Fi change: switch networks now; within ~10 s the log says
   "the uplink is now <if>" and the NAT follows (pfctl -a $ANCHOR -sn).
   Press Enter when done.
EOF
	read -r _
fi

echo "== 2. stop (SIGTERM = relnet down): everything back"
kill "$pid"
wait "$pid" 2>/dev/null || true
pid=
snapshot "$work/after"
diff "$work/before" "$work/after" >/dev/null && ok "pf, anchor, forwarding as before" || { bad "state differs after stop"; diff "$work/before" "$work/after" || true; }
[ ! -f "/Library/Application Support/relnet/fwd.json" ] && ok "fwd.json removed" || bad "fwd.json left"

echo "== 3. crash (kill -9) and restart: the next start cleans up"
start
wait_forwarding && ok "routing again" || bad "routing again"
kill -9 "$pid"
wait "$pid" 2>/dev/null || true
pid=
[ -f "/Library/Application Support/relnet/fwd.json" ] && ok "after the crash fwd.json records what to undo" || bad "no fwd.json after the crash"
start
wait_forwarding && ok "restart routes (leftovers undone first)" || bad "restart"
kill "$pid"
wait "$pid" 2>/dev/null || true
pid=
snapshot "$work/after2"
diff "$work/before" "$work/after2" >/dev/null && ok "after crash + restart + stop: as before" || { bad "state differs after crash recovery"; diff "$work/before" "$work/after2" || true; }

echo "== 4. Internet Sharing on → relnet refuses (optional: turn it on in System Settings first)"
if pgrep -x InternetSharing >/dev/null; then
	start
	sleep 8
	grep -q 'Internet Sharing is on' "$work/log" && ok "refused with Internet Sharing on" || bad "did not refuse"
	kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true; pid=
else
	row "Internet Sharing is off" "skipped (turn it on and rerun to check the refusal)"
fi

echo
cat <<'EOF'
Checklist X1-X2 (paste into the M6c integration commit):
 [ ] 1. forwarding=1 and NAT in com.apple/relnet on the default route's interface; pf enabled; beta notice
 [ ] client → lan-host:port OK, :22 blocked, curl ifconfig.me = Mac public IP
 [ ] 2. after stop: pfctl -si Status, anchor empty, net.inet.ip.forwarding as before; fwd.json gone
 [ ] 3. kill -9 + restart + stop: as before
 [ ] 4. Internet Sharing on → refuses
 [ ] Wi-Fi change while routing: "the uplink is now ..." and NAT follows
EOF
[ "$fails" = 0 ] && echo "ALL OK" || { echo "$fails check(s) failed"; exit 1; }

#!/usr/bin/env bash
# Root end-to-end test of relnet on Linux network namespaces.
#
#   sudo scripts/netns-e2e.sh [run]   full scenario, once per backend, then clean up
#   sudo scripts/netns-e2e.sh up      only create the lab (used by demo-m2.sh)
#   sudo scripts/netns-e2e.sh down    remove everything the lab created
#
# Lab: namespaces ns-ctl (10.99.0.1), ns-db (10.99.0.2), ns-bot (10.99.0.3)
# on bridge rn-br0 (10.99.0.0/24), whose 10.99.0.254 lives in the root
# namespace so the CLI and a webhook receiver can run there.
#
# The scenario runs the control server in ns-ctl and `relnet up` in ns-db
# and ns-bot, then asserts with ping/nc: open mesh, policy grants (no grant =
# no traffic), a node:bot → node:db:5432 grant (5432 ok, 22 and the reverse
# direction blocked) and its revocation. It runs for each backend in
# BACKENDS (default "userspace kernel"); kernel is skipped when the host
# cannot create a wireguard link or lacks wg/nft.

#
# Env: RELNET_BIN (default bin/relnet, built if missing), BACKENDS,
# RELNET_E2E_DIR (default /tmp/relnet-e2e), KEEP=1 (leave the lab up on exit).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RELNET=${RELNET_BIN:-$ROOT/bin/relnet}
WORK=${RELNET_E2E_DIR:-/tmp/relnet-e2e}
BACKENDS=${BACKENDS:-userspace kernel}
BR=rn-br0
SUBNET=10.99.0
ROOT_IP=$SUBNET.254
NSS="ns-ctl ns-db ns-bot"
CTL_URL=http://$SUBNET.1:7070
FW_COMMENT=relnet-e2e

log() { printf '%s\n' "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }
pass() { log "ok   $*"; }
skip() { log "SKIP $*"; }

ns_ip() {
	case $1 in
	ns-ctl) echo "$SUBNET.1" ;;
	ns-db) echo "$SUBNET.2" ;;
	ns-bot) echo "$SUBNET.3" ;;
	*) die "unknown namespace $1" ;;
	esac
}

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo $0 $*)"; }

need_tools() {
	local t
	for t in "$@"; do
		command -v "$t" >/dev/null 2>&1 || die "missing tool: $t"
	done
}

# ---- lab ----

lab_up() {
	need_root up
	need_tools ip
	lab_down 2>/dev/null || true
	mkdir -p "$WORK"
	chmod 700 "$WORK"
	ip link add "$BR" type bridge
	ip addr add "$ROOT_IP/24" dev "$BR"
	ip link set "$BR" up
	local ns short
	for ns in $NSS; do
		short=rn-${ns#ns-}
		ip netns add "$ns"
		ip link add "$short" type veth peer name eth0 netns "$ns"
		ip link set "$short" master "$BR" up
		ip -n "$ns" addr add "$(ns_ip "$ns")/24" dev eth0
		ip -n "$ns" link set eth0 up
		ip -n "$ns" link set lo up
	done
	# Hosts with Docker drop bridged traffic in FORWARD when br_netfilter
	# is loaded; let the lab bridge through (removed by down).
	if command -v iptables >/dev/null 2>&1; then
		iptables -I FORWARD -i "$BR" -o "$BR" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null || true
	fi
	log "lab up: $NSS on $BR $SUBNET.0/24 (root $ROOT_IP)"
}

lab_down() {
	local ns pids
	for ns in $NSS; do
		ip netns list 2>/dev/null | grep -qw "$ns" || continue
		pids=$(ip netns pids "$ns" 2>/dev/null || true)
		if [ -n "$pids" ]; then
			# shellcheck disable=SC2086 # word splitting of the pid list is intended
			kill $pids 2>/dev/null || true
			sleep 1
			pids=$(ip netns pids "$ns" 2>/dev/null || true)
			# shellcheck disable=SC2086
			[ -z "$pids" ] || kill -9 $pids 2>/dev/null || true
		fi
		ip netns del "$ns" 2>/dev/null || true
	done
	for ns in $NSS; do
		ip link del "rn-${ns#ns-}" 2>/dev/null || true
	done
	ip link del "$BR" 2>/dev/null || true
	if command -v iptables >/dev/null 2>&1; then
		while iptables -D FORWARD -i "$BR" -o "$BR" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null; do :; done
	fi
	rm -rf "$WORK"
}

# assert_clean fails if anything of the lab is left behind.
assert_clean() {
	local left=""
	local ns
	for ns in $NSS; do
		if ip netns list | grep -qw "$ns"; then left="$left netns:$ns"; fi
	done
	if ip link show "$BR" >/dev/null 2>&1; then left="$left link:$BR"; fi
	if ip -o link show | grep -q ' rn-'; then left="$left links:rn-*"; fi
	if [ -e "$WORK" ]; then left="$left dir:$WORK"; fi
	[ -z "$left" ] || die "leftovers after down:$left"
	pass "down left nothing behind"
}

# ---- helpers ----

# eventually TIMEOUT CMD...: retry CMD until it succeeds or TIMEOUT seconds pass.
eventually() {
	local end=$((SECONDS + $1))
	shift
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 0.3
	done
}

reach() { ip netns exec "$1" nc -z -w 1 "$2" "$3" >/dev/null 2>&1; }
noreach() { ! reach "$@"; }
pings() { ip netns exec "$1" ping -c 1 -W 1 "$2" >/dev/null 2>&1; }

# rn ARGS...: the relnet CLI from the root namespace.
rn() { "$RELNET" "$@"; }

registered() { [ -n "$(mesh_ip db)" ] && [ -n "$(mesh_ip bot)" ]; }

ensure_binary() {
	if [ ! -x "$RELNET" ]; then
		need_tools go
		log "building $RELNET"
		(cd "$ROOT" && go build -o "$RELNET" ./cmd/relnet)
	fi
}

kernel_available() {
	command -v wg >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 || return 1
	modprobe wireguard 2>/dev/null || true
	ip link add rn-wgprobe type wireguard 2>/dev/null || return 1
	ip link del rn-wgprobe
}

start_control() {
	ip netns exec ns-ctl "$RELNET" control -listen "$SUBNET.1:7070" -db "$WORK/ctl.db" \
		-secret-key-file "$WORK/relnet.key" -sweep 1s 2>"$WORK/ctl.log" &
	local token=""
	eventually 10 test -s "$WORK/relnet.admin-token" || { cat "$WORK/ctl.log" >&2; die "control did not start"; }
	token=$(cat "$WORK/relnet.admin-token")
	export RELNET_API=$CTL_URL RELNET_API_TOKEN=$token
}

# start_agent NS NAME BACKEND KEY
start_agent() {
	local ns=$1 name=$2 backend=$3 key=$4
	mkdir -p "$WORK/$ns"
	ip netns exec "$ns" env RELNET_AUTH_KEY="$key" "$RELNET" up -control "$CTL_URL" -name "$name" \
		-iface relnet0 -endpoint "$(ns_ip "$ns"):51820" -insecure -state-dir "$WORK/$ns/state" \
		-backend "$backend" >"$WORK/$ns.log" 2>&1 &
}

# mesh_ip NAME: the node's mesh IP from the API.
mesh_ip() {
	rn nodes list -network lab -json | jq -r --arg n "$1" '(. // [])[] | select(.name == $n) | .ip'
}

on_exit() {
	local rc=$?
	if [ "$rc" -ne 0 ] && [ -d "$WORK" ]; then
		local f
		for f in "$WORK"/*.log; do
			[ -e "$f" ] || continue
			log "---- $f"
			tail -n 40 "$f" >&2 || true
		done
	fi
	if [ "${KEEP:-}" != 1 ]; then lab_down; fi
	exit "$rc"
}

# ---- scenario ----

scenario() {
	local backend=$1
	log "== backend $backend"
	lab_up
	start_control
	rn network create lab >/dev/null || die "network create"
	local key
	key=$(rn authkey create -network lab -reusable -ttl 1h) || die "authkey create"
	start_agent ns-db db "$backend" "$key"
	start_agent ns-bot bot "$backend" "$key"
	ip netns exec ns-db nc -lk 5432 >/dev/null 2>&1 &
	ip netns exec ns-db nc -lk 22 >/dev/null 2>&1 &
	ip netns exec ns-bot nc -lk 8080 >/dev/null 2>&1 &

	local dbip botip
	eventually 15 registered || die "$backend: agents did not register"
	dbip=$(mesh_ip db)
	botip=$(mesh_ip bot)
	log "db $dbip, bot $botip"

	eventually 15 pings ns-bot "$dbip" || die "$backend: bot cannot ping db over the mesh"
	pass "$backend: open mesh, bot pings db"
	eventually 5 pings ns-db "$botip" || die "$backend: db cannot ping bot"
	pass "$backend: open mesh, db pings bot"
	reach ns-bot "$dbip" 5432 || die "$backend: open mesh, bot → db:5432"
	reach ns-bot "$dbip" 22 || die "$backend: open mesh, bot → db:22"
	pass "$backend: open mesh, TCP both ports"

	rn network set-policy lab grants >/dev/null || die "network set-policy"
	eventually 5 noreach ns-bot "$dbip" 5432 || die "$backend: grants without a grant still lets bot → db:5432"
	pass "$backend: policy grants, no grant, no traffic"

	local acc id
	acc=$(rn access create -network lab -subject node:bot -target node:db -ports 5432 -ttl 10m -json) || die "access create"
	id=$(printf '%s' "$acc" | jq -r .id)
	# Usually at once, but if one end adds the other first its handshake is
	# lost, and WireGuard tries again after 5 s.
	eventually 15 reach ns-bot "$dbip" 5432 || die "$backend: grant bot → db:5432 not applied"
	pass "$backend: grant opens bot → db:5432"
	noreach ns-bot "$dbip" 22 || die "$backend: db:22 reachable without a grant"
	pass "$backend: db:22 stays blocked"
	noreach ns-db "$botip" 8080 || die "$backend: grant is not one-way (db → bot:8080 open)"
	pass "$backend: grant is one-way"

	rn access revoke -network lab "$id" >/dev/null || die "access revoke"
	eventually 5 noreach ns-bot "$dbip" 5432 || die "$backend: revoke did not cut bot → db:5432"
	pass "$backend: revoke cuts bot → db:5432"

	lab_down
	assert_clean
}

run() {
	need_root run
	need_tools ip nc jq ping
	ensure_binary
	trap on_exit EXIT
	local b
	for b in $BACKENDS; do
		if [ "$b" = kernel ] && ! kernel_available; then
			skip "kernel backend: no wireguard link support or wg/nft missing on this host"
			continue
		fi
		scenario "$b"
	done
	log "netns e2e: done"
}

case ${1:-run} in
run) run ;;
up) lab_up ;;
down)
	need_root down
	lab_down
	assert_clean
	;;
*)
	log "usage: $0 [run|up|down]"
	exit 2
	;;
esac

#!/usr/bin/env bash
# M2 demo: a database node and a deploy bot that gets
# temporary access to port 5432 only, enforced by WireGuard + the filter,
# with every step delivered as a signed webhook and seen by `relnet events`.
#
#   sudo scripts/demo-m2.sh          (Linux root; from a Mac: scripts/dev-linux.sh demo)
#
# Exit 0 = every assertion held; 1 = an assertion failed; 2 = the demo cannot
# run here (not root, a tool or binary missing). Rootless twin:
# go test ./internal/e2e -run TestDemo -v
#
# Env: RELNET_BIN (default bin/relnet), BACKEND (default auto),
# DEMO_DIR (default /tmp/relnet-demo), KEEP=1 (leave the lab up).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RELNET=${RELNET_BIN:-$ROOT/bin/relnet}
RECEIVER=$(dirname "$RELNET")/webhook-receiver
D=${DEMO_DIR:-/tmp/relnet-demo}
BACKEND=${BACKEND:-auto}
export RELNET_API=http://10.99.0.1:7070

log() { printf '%s\n' "$*" >&2; }
fail() { log "FAIL $*"; exit 1; }
unavailable() { log "demo unavailable: $*"; exit 2; }
pass() { log "ok   $*"; }

eventually() {
	local end=$((SECONDS + $1))
	shift
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 0.3
	done
}
reach() { ip netns exec "$1" nc -z -w 2 "$2" "$3" >/dev/null 2>&1; }
noreach() { ! reach "$@"; }

# rn ARGS...: the CLI; any error fails the demo. Only stdout is returned
# (the CLI prints notes such as the auth key summary on stderr).
rn() {
	local out rc=0
	out=$("$RELNET" "$@" 2>"$D/rn.err") || rc=$?
	[ "$rc" -eq 0 ] || fail "relnet $*: $(cat "$D/rn.err")"
	cat "$D/rn.err" >&2
	printf '%s\n' "$out"
}
registered() { rn nodes list -network lab -json | jq -e --arg n "$1" 'any(.[]?; .name == $n)' >/dev/null; }

cleanup() {
	local rc=$?
	if [ "$rc" -ne 0 ]; then
		local f
		for f in "$D"/*.log; do
			[ -e "$f" ] || continue
			log "---- $f"
			tail -n 30 "$f" >&2 || true
		done
	fi
	jobs -p | xargs -r kill 2>/dev/null || true
	if [ "${KEEP:-}" != 1 ]; then
		"$ROOT/scripts/netns-e2e.sh" down >/dev/null 2>&1 || true
		rm -rf "$D"
	fi
	exit "$rc"
}

[ "$(id -u)" -eq 0 ] || unavailable "run as root (Linux), or scripts/dev-linux.sh demo from a Mac"
for t in ip nc jq; do command -v "$t" >/dev/null 2>&1 || unavailable "missing tool: $t"; done

# Build (go may be missing under sudo: then use prebuilt binaries).
if command -v go >/dev/null 2>&1; then
	(cd "$ROOT" && go build -o "$RELNET" ./cmd/relnet)
	if [ -d "$ROOT/examples/webhook-receiver" ]; then
		(cd "$ROOT" && go build -o "$RECEIVER" ./examples/webhook-receiver)
	fi
fi
[ -x "$RELNET" ] || unavailable "no relnet binary at $RELNET"
[ -x "$RECEIVER" ] || unavailable "no webhook receiver at $RECEIVER"

trap cleanup EXIT
"$ROOT/scripts/netns-e2e.sh" up # ns-ctl(.1) ns-db(.2) ns-bot(.3) + bridge, 10.99.0.254 in the root ns
rm -rf "$D"
mkdir -p "$D"
chmod 700 "$D"

ip netns exec ns-ctl "$RELNET" control -listen 10.99.0.1:7070 -db "$D/d.db" -webhook-allow-private \
	-secret-key-file "$D/relnet.key" 2>"$D/ctl.log" &
eventually 10 test -s "$D/relnet.admin-token" || fail "control server did not start"
RELNET_API_TOKEN=$(cat "$D/relnet.admin-token")
export RELNET_API_TOKEN

rn network create lab >/dev/null
# The webhook first: its whsec_ secret is only shown here.
WH=$(rn webhook create -network lab -url http://10.99.0.254:9000/hook -json)
WEBHOOK_SECRET=$(printf '%s' "$WH" | jq -r .secret)
[[ $WEBHOOK_SECRET == whsec_* ]] || fail "webhook create returned no whsec_ secret"
WEBHOOK_SECRET=$WEBHOOK_SECRET "$RECEIVER" -listen 10.99.0.254:9000 >"$D/hook.log" 2>&1 &
"$RELNET" events -network lab -f >"$D/events.log" 2>&1 &

DBKEY=$(rn authkey create -network lab -tags db -ttl 1h)
RELNET_AUTH_KEY=$DBKEY ip netns exec ns-db "$RELNET" up -control "$RELNET_API" -name db \
	-endpoint 10.99.0.2:51820 -insecure -state-dir "$D/db" -backend "$BACKEND" >"$D/db.log" 2>&1 &
ip netns exec ns-db nc -lk 5432 >/dev/null 2>&1 &
ip netns exec ns-db nc -lk 22 >/dev/null 2>&1 &

eventually 15 registered db || fail "db did not register"
rn network set-policy lab grants >/dev/null
ACC=$(rn access create -network lab -subject agent:deploy-bot -target node:db -ports 5432 -ttl 2m -json)
DBIP=$(printf '%s' "$ACC" | jq -r '.target_ips[0] // empty')
JOIN=$(printf '%s' "$ACC" | jq -r '.join_key // empty')
ACCID=$(printf '%s' "$ACC" | jq -r .id)
[ -n "$DBIP" ] || fail "access has no target_ips (is db registered?)"
[ -n "$JOIN" ] || fail "identity grant returned no join_key"
log "db is $DBIP; deploy-bot joins with its grant's join key"

RELNET_AUTH_KEY=$JOIN ip netns exec ns-bot "$RELNET" up -control "$RELNET_API" \
	-endpoint 10.99.0.3:51820 -insecure -state-dir "$D/bot" -backend "$BACKEND" >"$D/bot.log" 2>&1 &
BOT=$!

eventually 20 reach ns-bot "$DBIP" 5432 || fail "deploy-bot cannot reach db:5432"
pass "deploy-bot → db:5432 open"
noreach ns-bot "$DBIP" 22 || fail "deploy-bot → db:22 open, want blocked"
pass "deploy-bot → db:22 blocked"

rn access revoke -network lab "$ACCID" >/dev/null
eventually 5 noreach ns-bot "$DBIP" 5432 || fail "deploy-bot → db:5432 still open after revoke"
pass "revoke cut deploy-bot → db:5432"
rc=0
wait "$BOT" || rc=$?
[ "$rc" -eq 3 ] || fail "deploy-bot agent exited with $rc, want 3 (removed by the control server)"
pass "deploy-bot agent exited with code 3"

# Receiver: node.registered x2, network.updated, access.created,
# access.revoked, node.removed (access_revoked), every signature valid.
events_seen() {
	local f=$1 e
	for e in network.updated access.created access.revoked access_revoked; do
		grep -q "$e" "$f" || return 1
	done
	[ "$(grep -o 'node.registered' "$f" | wc -l)" -ge 2 ]
}
eventually 10 events_seen "$D/hook.log" || fail "webhook receiver missed events: $(cat "$D/hook.log")"
if grep -q 'firma inválida' "$D/hook.log"; then fail "webhook receiver saw an invalid signature"; fi
pass "webhook: node.registered x2, network.updated, access.created, access.revoked, node.removed(access_revoked), signatures valid"
eventually 10 events_seen "$D/events.log" || fail "relnet events -f missed events: $(cat "$D/events.log")"
pass "relnet events -f saw the same events"

log "demo M2: OK"

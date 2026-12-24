#!/usr/bin/env bash
# M3 demo: four nodes behind real NATs with no public
# endpoint and no open port connect by themselves. Two behind port-restricted
# NATs (Linux MASQUERADE) go direct by hole punching; one behind a symmetric
# NAT falls back to the relay embedded in the control server; the relay only
# carries what the grants allow, and a revocation cuts it.
#
#   sudo scripts/demo-m3.sh          (Linux root; from a Mac: scripts/dev-linux.sh demo-m3)
#
# Lab: scripts/nat-lab.sh (a, b = pr; c = sym; d = all UDP dropped). Exit 0 =
# every assertion held; 1 = an assertion failed; 2 = the demo cannot run here
# (not root, a tool or binary missing). Rootless twin:
# go test ./internal/e2e -run TestDemoM3 -v
#
# Env: RELNET_BIN (default bin/relnet), DEMO_DIR (default /tmp/relnet-demo-m3),
# KEEP=1 (leave the lab up).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RELNET=${RELNET_BIN:-$ROOT/bin/relnet}
D=${DEMO_DIR:-/tmp/relnet-demo-m3}
CTL=198.51.100.1
export RELNET_API=http://$CTL:7070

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

# rn ARGS...: the CLI, from ns-natctl (the root namespace has no address on
# rn-inet); any error fails the demo. Only stdout is returned.
rn() {
	local out rc=0
	out=$(ip netns exec ns-natctl "$RELNET" "$@" 2>"$D/rn.err") || rc=$?
	[ "$rc" -eq 0 ] || fail "relnet $*: $(cat "$D/rn.err")"
	printf '%s\n' "$out"
}

# relnet status -json of node N (run in its namespace: it asks the control
# server through its NAT).
status_of() { ip netns exec "ns-$1" "$RELNET" status -state-dir "$D/st-$1" -json 2>/dev/null || true; }
ip_of() { status_of "$1" | jq -r '.agent.ip // empty'; }
# path_of FROM TO: FROM's path to TO (direct|relay|none|legacy), empty if
# FROM does not see TO.
path_of() { status_of "$1" | jq -r --arg n "$2" '[.agent.peers[]? | select(.name == $n) | .path][0] // empty'; }
has_path() { [ "$(path_of "$1" "$2")" = "$3" ]; }
gone() { [ -z "$(path_of "$1" "$2")" ]; }
wait_path() { eventually "$4" has_path "$1" "$2" "$3"; } # wait_path FROM TO PATH SECS
wait_gone() { eventually "$3" gone "$1" "$2"; }          # wait_gone FROM TO SECS
wait_token() { eventually 10 test -s "$1" && cat "$1"; } # wait_token TOKEN_FILE
up_node() { [ -n "$(ip_of "$1")" ]; }
reach() { ip netns exec "ns-$1" nc -z -w 3 "$2" "$3" >/dev/null 2>&1; }

cleanup() {
	local rc=$?
	if [ "$rc" -eq 1 ]; then
		local f
		for f in "$D"/*.log; do
			[ -e "$f" ] || continue
			log "---- $f"
			tail -n 30 "$f" >&2 || true
		done
	fi
	if [ "${KEEP:-}" != 1 ]; then
		"$ROOT/scripts/nat-lab.sh" down >&2 || rc=1
		rm -rf "$D"
	fi
	exit "$rc"
}

[ "$(id -u)" -eq 0 ] || unavailable "run as root (Linux), or scripts/dev-linux.sh demo-m3 from a Mac"
for t in ip iptables conntrack nc jq; do command -v "$t" >/dev/null 2>&1 || unavailable "missing tool: $t"; done
if command -v go >/dev/null 2>&1; then
	(cd "$ROOT" && go build -o "$RELNET" ./cmd/relnet)
fi
[ -x "$RELNET" ] || unavailable "no relnet binary at $RELNET"

trap cleanup EXIT
NAT_A=pr NAT_B=pr NAT_C=sym NAT_D=block "$ROOT/scripts/nat-lab.sh" up
rm -rf "$D"
mkdir -p "$D"
chmod 700 "$D"

ip netns exec ns-natctl "$RELNET" control -listen "$CTL:7070" -stun-listen "$CTL:3478" -db "$D/d.db" \
	-secret-key-file "$D/relnet.key" 2>"$D/ctl.log" &
RELNET_API_TOKEN=$(wait_token "$D/relnet.admin-token") || fail "control server did not start"
export RELNET_API_TOKEN
if command -v curl >/dev/null 2>&1; then
	code=$(ip netns exec ns-natctl curl -s -o /dev/null -w '%{http_code}' "$RELNET_API/v1/relay" || true)
	[ "$code" != 503 ] || unavailable "GET /v1/relay answers 503: this relnet has no relay (M3 stream A not landed?)"
fi

rn network create lab >/dev/null
rn network set-policy lab grants >/dev/null
K=$(rn authkey create -network lab -reusable -ttl 1h)
for n in a b c d; do
	RELNET_AUTH_KEY=$K ip netns exec "ns-$n" "$RELNET" up -control "$RELNET_API" -name "$n" \
		-backend userspace -insecure -state-dir "$D/st-$n" >"$D/$n.log" 2>&1 &
done
for n in a b c d; do eventually 20 up_node "$n" || fail "$n did not come up"; done
pass "a, b (port-restricted), c (symmetric) and d (no UDP) are up, none with a public endpoint"

rn access create -network lab -subject node:a -target node:b -ports 8080 -ttl 10m >/dev/null
G=$(rn access create -network lab -subject node:c -target node:a -ports 8080 -ttl 10m -json | jq -r .id)

# Timeouts include one REKEY_TIMEOUT (5 s) of a first handshake over the relay.
wait_path a b direct 15 || fail "pr/pr did not go direct (a → b: $(path_of a b))"
pass "a → b: direct (hole punching through two MASQUERADE NATs)"
wait_path c a relay 10 || fail "sym did not fall back to the relay (c → a: $(path_of c a))"
pass "c → a: relay (symmetric NAT)"

A=$(ip_of a)
ip netns exec ns-a sh -c 'nc -lk 8080 >/dev/null 2>&1 &'
ip netns exec ns-a sh -c 'nc -lk 22 >/dev/null 2>&1 &'
eventually 10 reach c "$A" 8080 || fail "c → a:8080 over the relay"
pass "c → a:8080 open over the relay"
if reach c "$A" 22; then fail "c → a:22 passes the relay without a grant"; fi
pass "c → a:22 blocked (no grant)"
[ -z "$(path_of d a)" ] || fail "d sees a without a grant (path $(path_of d a))"
pass "d does not see a (no grant)"
# A raw frame d → a through the relay without a grant is covered by the e2e
# (TestM3aRelayGrants), not by the demo.

rn access revoke -network lab "$G" >/dev/null
wait_gone c a 2 || fail "c still sees a after the revocation (path $(path_of c a))"
if reach c "$A" 8080; then fail "c → a:8080 still open after the revocation"; fi
pass "revoke cut c → a over the relay"

log "demo M3: OK"

#!/usr/bin/env bash
# M4 demo: internal DNS, a tag ACL with embedded tests,
# key rotation under an open TCP connection and a person enrolling a laptop
# through SSO (fake identity provider), on Linux network namespaces.
#
#   sudo scripts/demo-m4.sh          (Linux root; from a Mac: scripts/dev-linux.sh demo-m4)
#
# Lab: bridge rn-m4br 10.98.0.0/24 (10.98.0.254 in the root namespace, where
# the CLI runs) with m4-ctl (.1: control server + oidctest on its loopback,
# the "browser" runs here too: the public URL is http://127.0.0.1:7070),
# m4-pg (.2, postgres-prod, tag db), m4-run (.3, runner, tag ci), m4-oth
# (.4, other, no tag) and m4-lap (.5, laptop, relnet up -login).
# systemd-resolved is per host, not per namespace: the script writes
# /etc/netns/<ns>/resolv.conf with the node's own mesh IP (the agent's
# resolver listens on <mesh-ip>:53, free inside the namespace), so getent
# and nc resolve *.mesh through relnet. The resolved path is checked apart
# (scripts/spike-dns.sh).
#
# Sections: acl, dns, rotation, sso; one is skipped, named, only when
# what it needs is missing here (say, no DNS server in relnet status). Exit 0 = every section ran and held; 1 = an
# assertion failed; 2 = the demo cannot run here (not root, a tool missing)
# or a section was skipped. Rootless twin:
# go test ./internal/e2e -run TestDemoM4 -v
#
# Env: RELNET_BIN (default bin/relnet), OIDCTEST_BIN (default
# bin/oidctest), BACKEND (default auto), DEMO_DIR (default
# /tmp/relnet-demo-m4), KEEP=1 (leave the lab up), GAP_MAX (seconds without
# an echo allowed during the rotation, default 3), REUSE_WAIT=1 (wait out
# the 5 min overlap and check that the old node key is refused).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RELNET=${RELNET_BIN:-$ROOT/bin/relnet}
OIDCTEST=${OIDCTEST_BIN:-$(dirname "$RELNET")/oidctest}
D=${DEMO_DIR:-/tmp/relnet-demo-m4}
BACKEND=${BACKEND:-auto}
GAP_MAX=${GAP_MAX:-3}
BR=rn-m4br
NET=10.98.0
NSS="m4-ctl m4-pg m4-run m4-oth m4-lap"
PUBLIC=http://127.0.0.1:7070 # the control server as the browser and the IdP see it (in m4-ctl)
FW_COMMENT=relnet-demo-m4
export RELNET_API=http://$NET.1:7070

log() { printf '%s\n' "$*" >&2; }
fail() { log "FAIL $*"; exit 1; }
unavailable() { log "demo unavailable: $*"; exit 2; }
pass() { log "ok   $*"; }
SKIPPED=()
skip() { log "SKIP $*"; SKIPPED+=("$1"); }

eventually() {
	local end=$((SECONDS + $1))
	shift
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 0.3
	done
}

ns_ip() {
	case $1 in
	m4-ctl) echo "$NET.1" ;; m4-pg) echo "$NET.2" ;; m4-run) echo "$NET.3" ;;
	m4-oth) echo "$NET.4" ;; m4-lap) echo "$NET.5" ;; *) fail "unknown namespace $1" ;;
	esac
}

# ---- lab ----

lab_down() {
	local ns pids
	for ns in $NSS; do
		if ip netns list 2>/dev/null | grep -qw "$ns"; then
			pids=$(ip netns pids "$ns" 2>/dev/null || true)
			# shellcheck disable=SC2086 # one pid per word
			[ -z "$pids" ] || kill $pids 2>/dev/null || true
			sleep 0.2
			pids=$(ip netns pids "$ns" 2>/dev/null || true)
			# shellcheck disable=SC2086
			[ -z "$pids" ] || kill -9 $pids 2>/dev/null || true
			ip netns del "$ns" 2>/dev/null || true
		fi
		rm -rf "/etc/netns/$ns"
	done
	ip link del "$BR" 2>/dev/null || true
	if command -v iptables >/dev/null 2>&1; then
		while iptables -D FORWARD -i "$BR" -o "$BR" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null; do :; done
	fi
}

lab_up() {
	lab_down
	ip link add "$BR" type bridge
	ip addr add "$NET.254/24" dev "$BR"
	ip link set "$BR" up
	local ns
	for ns in $NSS; do
		ip netns add "$ns"
		ip link add "rn4-${ns#m4-}" type veth peer name eth0 netns "$ns"
		ip link set "rn4-${ns#m4-}" master "$BR" up
		ip -n "$ns" addr add "$(ns_ip "$ns")/24" dev eth0
		ip -n "$ns" link set eth0 up
		ip -n "$ns" link set lo up
	done
	if command -v iptables >/dev/null 2>&1; then
		iptables -I FORWARD -i "$BR" -o "$BR" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null || true
	fi
}

# leftovers lists what the demo must not leave behind.
leftovers() {
	local ns
	for ns in $NSS; do
		[ ! -e "/etc/netns/$ns" ] || echo "/etc/netns/$ns"
		! ip netns list 2>/dev/null | grep -qw "$ns" || echo "netns $ns"
	done
	! ip link show "$BR" >/dev/null 2>&1 || echo "bridge $BR"
}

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
	jobs -p | xargs -r kill 2>/dev/null || true
	wait 2>/dev/null || true
	if [ "${KEEP:-}" != 1 ]; then
		lab_down
		rm -rf "$D"
		local left
		left=$(leftovers)
		if [ -n "$left" ]; then
			log "FAIL leftovers after the demo: $left"
			rc=1
		fi
	fi
	exit "$rc"
}

# ---- helpers ----

# rn ARGS...: the CLI from the root namespace; any error fails the demo.
rn() {
	local out rc=0
	out=$("$RELNET" "$@" 2>"$D/rn.err") || rc=$?
	[ "$rc" -eq 0 ] || fail "relnet $*: $(cat "$D/rn.err")"
	printf '%s\n' "$out"
}

# api METHOD PATH [BODY]: raw call with the admin token; prints the HTTP
# status, the body goes to $D/api.json.
api() {
	local args=(-s -o "$D/api.json" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $RELNET_API_TOKEN")
	[ $# -lt 3 ] || args+=(-H 'Content-Type: application/json' --data "$3")
	curl "${args[@]}" "$RELNET_API$2" || true
}

node_ns() { case $1 in postgres-prod) echo m4-pg ;; runner) echo m4-run ;; other) echo m4-oth ;; laptop) echo m4-lap ;; esac; }
status_of() { "$RELNET" status -state-dir "$D/st-$1" -json 2>/dev/null || true; }
ip_of() { status_of "$1" | jq -r '.agent.ip // empty'; }
up_node() { [ -n "$(ip_of "$1")" ]; }
node_json() { rn nodes list -network lab -json | jq -c --arg n "$1" '.[] | select(.name == $n)'; }
pubkey_of() { node_json "$1" | jq -r .public_key; }
in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
reach() { in_ns "$(node_ns "$1")" nc -z -w 3 "$2" "$3" >/dev/null 2>&1; }
resolves() { [ "$(in_ns "$(node_ns "$1")" getent hosts "$2" | awk '{print $1}' | head -n 1)" = "$3" ]; }

# up NAME AUTHKEY: relnet up in the node's namespace.
up() {
	local ns
	ns=$(node_ns "$1")
	RELNET_AUTH_KEY=$2 in_ns "$ns" "$RELNET" up -control "$RELNET_API" -name "$1" -insecure \
		-endpoint "$(ns_ip "$ns"):51820" -state-dir "$D/st-$1" -backend "$BACKEND" >"$D/$1.log" 2>&1 &
}

# use_mesh_dns NAME: programs started in NAME's namespace resolve through
# its relnet resolver (resolv.conf takes no port: the agent is on :53).
use_mesh_dns() {
	local ns
	ns=$(node_ns "$1")
	mkdir -p "/etc/netns/$ns"
	printf 'nameserver %s\n' "$(ip_of "$1")" >"/etc/netns/$ns/resolv.conf"
}

# addr NAME: how the demo reaches NAME: by name when DNS works, else by IP.
addr() { if [ "$HAVE_DNS" = 1 ]; then echo "$1.mesh"; else ip_of "$1"; fi; }

# ---- preflight ----

[ "$(id -u)" -eq 0 ] || unavailable "run as root (Linux), or scripts/dev-linux.sh demo-m4 from a Mac"
for t in ip nc jq curl getent awk; do command -v "$t" >/dev/null 2>&1 || unavailable "missing tool: $t"; done
[ -n "${EPOCHREALTIME:-}" ] || unavailable "needs bash 5 (EPOCHREALTIME)"
if command -v go >/dev/null 2>&1; then
	(cd "$ROOT" && go build -o "$RELNET" ./cmd/relnet && go build -o "$OIDCTEST" ./internal/oidc/oidctest/cmd)
fi
[ -x "$RELNET" ] || unavailable "no relnet binary at $RELNET"
[ -x "$OIDCTEST" ] || unavailable "no oidctest binary at $OIDCTEST"

trap cleanup EXIT
lab_up
rm -rf "$D"
mkdir -p "$D"
chmod 700 "$D"

# ---- control server + fake identity provider (m4-ctl) ----

in_ns m4-ctl "$OIDCTEST" -listen 127.0.0.1:9000 -user alice@example.com >"$D/idp.log" 2>&1 &
eventually 10 in_ns m4-ctl curl -sf -o /dev/null http://127.0.0.1:9000/.well-known/openid-configuration ||
	fail "oidctest did not start"
printf 'secret\n' >"$D/oidc-secret"
in_ns m4-ctl "$RELNET" control -listen 0.0.0.0:7070 -dns-suffix mesh -db "$D/d.db" -secret-key-file "$D/relnet.key" \
	-oidc-issuer http://127.0.0.1:9000 -oidc-insecure -public-url "$PUBLIC" \
	-oidc-client-id relnet -oidc-client-secret-file "$D/oidc-secret" -oidc-admin admin@example.com \
	2>"$D/ctl.log" &
eventually 10 test -s "$D/relnet.admin-token" || fail "control server did not start"
RELNET_API_TOKEN=$(cat "$D/relnet.admin-token")
export RELNET_API_TOKEN

rn network create lab -policy grants >/dev/null

# A section is skipped (named) if what it needs is missing at run time.
HAVE_ACL=1 HAVE_DNS=1 HAVE_ROT=1 HAVE_SSO=1

K=$(rn authkey create -network lab -reusable -tags db -ttl 1h)
KC=$(rn authkey create -network lab -reusable -tags ci -ttl 1h)
up postgres-prod "$K"
up runner "$KC"
up other "$(rn authkey create -network lab -ttl 1h)"
for n in postgres-prod runner other; do eventually 20 up_node "$n" || fail "$n did not come up"; done
pass "postgres-prod (tag db), runner (tag ci) and other are up"
PG=$(ip_of postgres-prod)
in_ns m4-pg sh -c 'nc -lk 22 >/dev/null 2>&1 &'
# 5432 keeps one line per message with its arrival time (the rotation's
# stream); probes without data add nothing.
# shellcheck disable=SC2016 # expanded by the inner bash
in_ns m4-pg bash -c 'nc -lk 5432 | while IFS= read -r _; do printf "%s\n" "$EPOCHREALTIME"; done' >"$D/arrivals" 2>/dev/null &

if [ "$HAVE_DNS" = 1 ] && [ -z "$(status_of runner | jq -r '.agent.dns.server // empty')" ]; then
	HAVE_DNS=0
	skip dns "stream D block D3 not landed (relnet status shows no resolver)"
fi

# ---- ACL (A) ----

if [ "$HAVE_ACL" = 1 ]; then
	cat >"$D/acl.json" <<-'EOF'
	{ // comments are fine for the CLI
	  "groups": {"group:dbas": ["user:alice@example.com"]}, "members": ["group:dbas"],
	  "rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]},
	            {"id": "dbas", "src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432]}],
	  "tests": [{"from": "tag:ci", "to": "tag:db", "port": 5432, "expect": "allow"},
	            {"from": "tag:ci", "to": "tag:db", "port": 22, "expect": "deny"}],
	}
	EOF
	sed 's/"port": 22, "expect": "deny"/"port": 22, "expect": "allow"/' "$D/acl.json" >"$D/acl-bad.json"
	if "$RELNET" acl set -network lab -f "$D/acl-bad.json" -yes >"$D/acl-bad.out" 2>&1; then
		fail "acl set with a failing test was accepted"
	fi
	if [ "$(api GET /v1/networks/lab/acl)" != 200 ] || [ "$(jq -r .version "$D/api.json")" != 0 ]; then
		fail "a refused acl set changed the ACL ($(cat "$D/api.json"))"
	fi
	pass "acl set with a failing embedded test: refused, nothing changed"
	rn acl validate -network lab -f "$D/acl.json" >"$D/acl-validate.out"
	grep -q runner "$D/acl-validate.out" || fail "acl validate does not show runner → postgres-prod: $(cat "$D/acl-validate.out")"
	pass "acl validate shows the diff (runner → postgres-prod:5432)"
	rn acl set -network lab -f "$D/acl.json" -yes >/dev/null
	eventually 10 reach runner "$PG" 5432 || fail "runner → postgres-prod:5432 (tag:ci → tag:db)"
	pass "runner → postgres-prod:5432 open by the ACL"
	if reach runner "$PG" 22; then fail "runner → postgres-prod:22 open, want blocked"; fi
	if reach other "$PG" 5432; then fail "other → postgres-prod:5432 open, want blocked"; fi
	pass "runner → postgres-prod:22 and other → postgres-prod:5432 blocked"
else
	# Without the ACL, a grant opens what the other sections need.
	rn access create -network lab -subject node:runner -target node:postgres-prod -ports 5432 -ttl 1h >/dev/null
	eventually 10 reach runner "$PG" 5432 || fail "runner → postgres-prod:5432 with a grant"
fi

# ---- DNS (D) ----

if [ "$HAVE_DNS" = 1 ]; then
	use_mesh_dns runner
	use_mesh_dns other
	eventually 10 resolves runner postgres-prod.mesh "$PG" || fail "runner: postgres-prod.mesh does not resolve to $PG"
	resolves runner postgres-prod.lab.mesh "$PG" || fail "runner: postgres-prod.lab.mesh does not resolve to $PG"
	pass "runner resolves postgres-prod.mesh and postgres-prod.lab.mesh to $PG"
	if in_ns m4-oth getent hosts postgres-prod.mesh >/dev/null; then fail "other resolves postgres-prod.mesh (it does not see it)"; fi
	pass "other: postgres-prod.mesh not found"
	reach runner postgres-prod.mesh 5432 || fail "runner → postgres-prod.mesh:5432 by name"
	pass "runner → postgres-prod.mesh:5432 by name"
fi

# ---- rotation (K) ----

if [ "$HAVE_ROT" = 1 ]; then
	OLD_PUB=$(pubkey_of postgres-prod)
	OLD_RLN=$(jq -r .node_key "$D/st-postgres-prod/state.json")
	TARGET=$(addr postgres-prod)
	# shellcheck disable=SC2016 # expanded by the inner bash
	in_ns m4-run bash -c 'i=0; while :; do echo "$i"; i=$((i + 1)); sleep 0.05; done | nc '"$TARGET"' 5432' >/dev/null 2>&1 &
	STREAM=$!
	eventually 10 test -s "$D/arrivals" || fail "the TCP stream runner → postgres-prod:5432 does not flow"
	sleep 1
	T0=$EPOCHREALTIME
	rn nodes rotate -network lab "$(node_json postgres-prod | jq -r .id)" >/dev/null
	rotated() { [ "$(pubkey_of postgres-prod)" != "$OLD_PUB" ]; }
	if ! eventually 30 rotated; then
		if [ -z "$(status_of postgres-prod | jq -r '.agent.key // empty')" ]; then
			HAVE_ROT=0
			skip rotation "stream K block K2 not landed (the agent ignored the rotation)"
		else
			fail "postgres-prod did not rotate in 30 s"
		fi
	fi
fi
if [ "$HAVE_ROT" = 1 ]; then
	[ "$(ip_of postgres-prod)" = "$PG" ] || fail "postgres-prod's IP changed with the rotation"
	sleep 4 # the peers learn the new key; the stream must flow again
	kill -0 "$STREAM" 2>/dev/null || fail "the TCP connection runner → postgres-prod broke during the rotation (reset?)"
	GAP=$(awk -v t0="$T0" '$1 >= t0 - 1 { if (p != "" && $1 - p > m) m = $1 - p; p = $1 } END { printf "%.2f", m }' "$D/arrivals")
	LAST=$(tail -n 1 "$D/arrivals")
	awk -v l="$LAST" -v now="$EPOCHREALTIME" 'BEGIN { exit !(now - l < 1) }' || fail "the stream stopped after the rotation"
	awk -v g="$GAP" -v max="$GAP_MAX" 'BEGIN { exit !(g < max) }' || fail "rotation gap ${GAP}s, want < ${GAP_MAX}s"
	pass "postgres-prod rotated its keys with a TCP connection open: same IP, gap ${GAP}s, no reset"
	code=$(curl -s -o "$D/reuse.json" -w '%{http_code}' -H "Authorization: Bearer $OLD_RLN" "$RELNET_API/v1/self" || true)
	if [ "${REUSE_WAIT:-}" = 1 ]; then
		log "waiting 5.5 min for the old node key's overlap to end (REUSE_WAIT=1)"
		sleep 330
		code=$(curl -s -o "$D/reuse.json" -w '%{http_code}' -H "Authorization: Bearer $OLD_RLN" "$RELNET_API/v1/self" || true)
		[ "$code" = 401 ] && [ "$(jq -r .code "$D/reuse.json")" = key_reused ] ||
			fail "old node key after the overlap: $code $(cat "$D/reuse.json"), want 401 key_reused"
		pass "the old node key is refused (401 key_reused)"
	else
		[ "$code" = 200 ] || [ "$(jq -r .code "$D/reuse.json" 2>/dev/null)" = key_reused ] ||
			fail "old node key inside the overlap: $code $(cat "$D/reuse.json")"
		pass "old node key: $code inside its 5 min overlap (REUSE_WAIT=1 checks 401 key_reused; TestDemoM4 does with a fake clock)"
	fi
	kill "$STREAM" 2>/dev/null || true
fi

# ---- SSO (S) ----

if [ "$HAVE_SSO" = 1 ]; then
	in_ns m4-lap "$RELNET" up -login -network lab -name laptop -control "$RELNET_API" -insecure \
		-endpoint "$NET.5:51820" -state-dir "$D/st-laptop" -backend "$BACKEND" >"$D/laptop.log" 2>&1 &
	eventually 15 grep -q '/v1/auth/oidc/start' "$D/laptop.log" || fail "relnet up -login printed no sign-in URL"
	URL=$(grep -o 'http[^ ]*/v1/auth/oidc/start[^ ]*' "$D/laptop.log" | head -n 1)
	CODE=$(grep -io 'code[^A-Za-z0-9]*[A-Z0-9]\{6\}\b' "$D/laptop.log" | head -n 1 | grep -o '[A-Z0-9]\{6\}$' || true)
	[ -n "$CODE" ] || fail "relnet up -login printed no 6-character code: $(cat "$D/laptop.log")"
	# The browser: start → IdP → callback (confirmation page) → approve.
	jar=$D/cookies
	in_ns m4-ctl curl -sS -L -c "$jar" -b "$jar" -o "$D/confirm.html" "$URL" || fail "browser: $URL"
	grep -q "$CODE" "$D/confirm.html" || fail "the confirmation page does not show the code $CODE"
	form=$(tr '\n' ' ' <"$D/confirm.html" | grep -o '<form[^>]*/approve"[^>]*>.*' | sed 's#</form>.*##')
	action=$(printf '%s' "$form" | grep -o 'action="[^"]*"' | head -n 1 | sed 's/^action="//; s/"$//')
	csrf=$(printf '%s' "$form" | grep -o '<input[^>]*name="csrf"[^>]*>' | grep -o 'value="[^"]*"' | sed 's/^value="//; s/"$//')
	[ -n "$action" ] && [ -n "$csrf" ] || fail "no approve form with a csrf field on the confirmation page"
	case $action in http*) ;; *) action=$PUBLIC$action ;; esac
	code=$(in_ns m4-ctl curl -sS -c "$jar" -b "$jar" -o "$D/approved.html" -w '%{http_code}' --data-urlencode "csrf=$csrf" "$action")
	[ "$code" = 200 ] || fail "approve: $code $(cat "$D/approved.html")"
	eventually 20 up_node laptop || fail "laptop did not come up after the sign-in"
	[ "$(node_json laptop | jq -r .owner)" = user:alice@example.com ] || fail "laptop owner: $(node_json laptop | jq -c .owner)"
	pass "laptop enrolled by SSO: owner user:alice@example.com"
	if [ "$HAVE_ACL" = 1 ]; then
		[ "$HAVE_DNS" = 0 ] || use_mesh_dns laptop
		eventually 10 reach laptop "$(addr postgres-prod)" 5432 || fail "laptop → postgres-prod:5432 (group:dbas → tag:db)"
		pass "laptop → $(addr postgres-prod):5432 through group:dbas"
	fi
fi

if [ "${#SKIPPED[@]}" -gt 0 ]; then
	log "demo M4: partial, skipped: ${SKIPPED[*]}"
	exit 2
fi
log "demo M4: OK"

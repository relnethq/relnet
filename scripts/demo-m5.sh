#!/usr/bin/env bash
# M5 demo: a SQLite database of M4 moved to
# PostgreSQL, two `relnet control` behind haproxy (round robin, no sticky
# sessions), an office LAN behind two subnet routers with failover, an exit
# node, access through a group of the identity provider (and losing it), tag
# DNS and short names, and killing the leader; on Linux network namespaces.
#
#   sudo scripts/demo-m5.sh          (Linux root with postgresql, haproxy and socat;
#                                     from a Mac: scripts/dev-linux.sh demo-m5)
#
# Lab:
#   rn-m5br  10.99.0.0/24   m5-ctl .1 (both controls on 127.0.0.1:7071/7072,
#                           haproxy on :7070, PostgreSQL and oidctest on its
#                           loopback; the "browser" runs here: the public URL is
#                           http://127.0.0.1:7070), m5-r1 .2 (router1), m5-r2 .3
#                           (router2), m5-run .4 (runner, tag ci), m5-db1 .5,
#                           m5-db2 .6 (tag db), m5-lap .7 (laptop, SSO), m5-trv .8
#                           (traveller, tag ci, uses an exit node); 10.99.0.254 is
#                           the root namespace, where the CLI runs.
#   rn-m5lan 10.20.0.0/24   the office: router1 .1, router2 .2, m5-lan .5 (billing-db,
#                           listening on 5432 and 22).
#   rn-m5wan 203.0.113.0/24 the Internet: router1 .1, router2 .2, m5-inet .10 (answers
#                           on :80 with the address it sees).
# Nothing outside the lab is touched; at the end every agent is stopped with
# relnet down and the namespaces are checked for leftovers (ip rule, nft
# tables, net.ipv4.ip_forward back to what it was) before they go.
#
# Sections: migrate, ha, routes, dns, exit, groups, leader. One is skipped,
# named, only when the block it needs has not landed (a 501 from the
# control, a missing relnet up flag...). Exit 0 = every section ran and
# held; 1 = an assertion failed; 2 = the demo cannot run here (not root, a
# tool missing) or a section was skipped. Rootless twin:
# go test ./internal/e2e -run TestDemoM5 -v (with RELNET_TEST_PG for HA).
#
# Env: RELNET_BIN (default bin/relnet), OIDCTEST_BIN (default
# bin/oidctest), BACKEND (default auto), DEMO_DIR (default
# /tmp/relnet-demo-m5), KEEP=1 (leave the lab up).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RELNET=${RELNET_BIN:-$ROOT/bin/relnet}
OIDCTEST=${OIDCTEST_BIN:-$(dirname "$RELNET")/oidctest}
D=${DEMO_DIR:-/tmp/relnet-demo-m5}
PGD=$D-pg # owned by the postgres user (D is root's, 0700)
BACKEND=${BACKEND:-auto}
BR=rn-m5br
LANBR=rn-m5lan
WANBR=rn-m5wan
NET=10.99.0
NSS="m5-ctl m5-r1 m5-r2 m5-run m5-db1 m5-db2 m5-lap m5-trv m5-lan m5-inet"
AGENTS="router1 router2 runner db1 db2 laptop laptop2 traveller"
PUBLIC=http://127.0.0.1:7070 # the balancer as the browser and the IdP see it (in m5-ctl)
FW_COMMENT=relnet-demo-m5
BILLING=10.20.0.5
INET=203.0.113.10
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

# eventually_is SECS WANT 'CMD': until CMD's output (re-evaluated each
# time, so it may use pipes and the functions here) is WANT.
eventually_is() {
	local end=$((SECONDS + $1)) want=$2
	until [ "$(eval "$3" 2>/dev/null || true)" = "$want" ]; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 0.3
	done
}

ns_ip() {
	case $1 in
	m5-ctl) echo "$NET.1" ;; m5-r1) echo "$NET.2" ;; m5-r2) echo "$NET.3" ;; m5-run) echo "$NET.4" ;;
	m5-db1) echo "$NET.5" ;; m5-db2) echo "$NET.6" ;; m5-lap) echo "$NET.7" ;; m5-trv) echo "$NET.8" ;;
	*) fail "unknown namespace $1" ;;
	esac
}

node_ns() {
	case $1 in
	router1) echo m5-r1 ;; router2) echo m5-r2 ;; runner) echo m5-run ;; db1) echo m5-db1 ;; db2) echo m5-db2 ;;
	laptop | laptop2) echo m5-lap ;; traveller) echo m5-trv ;; *) fail "unknown node $1" ;;
	esac
}

# ---- lab ----

pg_bin() { find /usr/lib/postgresql -maxdepth 2 -name bin -type d 2>/dev/null | sort -V | tail -n 1; }

lab_down() {
	local ns pids b
	if [ -d "$PGD/data" ] && [ -n "$(pg_bin)" ]; then
		runuser -u postgres -- "$(pg_bin)/pg_ctl" -D "$PGD/data" -m immediate stop >/dev/null 2>&1 || true
	fi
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
	for b in "$BR" "$LANBR" "$WANBR"; do ip link del "$b" 2>/dev/null || true; done
	if command -v iptables >/dev/null 2>&1; then
		for b in "$BR" "$LANBR" "$WANBR"; do
			while iptables -D FORWARD -i "$b" -o "$b" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null; do :; done
		done
	fi
	rm -rf "$PGD"
}

# veth NS BRIDGE IFNAME ADDR/LEN: a link of NS on BRIDGE.
veth() {
	local host
	case $2 in "$LANBR") host=rn5l ;; "$WANBR") host=rn5w ;; *) host=rn5m ;; esac
	host=$host-${1#m5-}
	ip link add "$host" type veth peer name "$3" netns "$1"
	ip link set "$host" master "$2" up
	ip -n "$1" addr add "$4" dev "$3"
	ip -n "$1" link set "$3" up
}

lab_up() {
	lab_down
	local b ns
	for b in "$BR" "$LANBR" "$WANBR"; do
		ip link add "$b" type bridge
		ip link set "$b" up
		if command -v iptables >/dev/null 2>&1; then
			iptables -I FORWARD -i "$b" -o "$b" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null || true
		fi
	done
	ip addr add "$NET.254/24" dev "$BR"
	for ns in $NSS; do
		ip netns add "$ns"
		ip -n "$ns" link set lo up
	done
	for ns in m5-ctl m5-r1 m5-r2 m5-run m5-db1 m5-db2 m5-lap m5-trv; do
		veth "$ns" "$BR" eth0 "$(ns_ip "$ns")/24"
	done
	veth m5-r1 "$LANBR" eth1 10.20.0.1/24
	veth m5-r2 "$LANBR" eth1 10.20.0.2/24
	veth m5-lan "$LANBR" eth0 "$BILLING/24"
	veth m5-r1 "$WANBR" eth2 203.0.113.1/24
	veth m5-r2 "$WANBR" eth2 203.0.113.2/24
	veth m5-inet "$WANBR" eth0 "$INET/24"
}

# leftovers lists what the demo must not leave behind (after lab_down).
leftovers() {
	local ns b
	for ns in $NSS; do
		[ ! -e "/etc/netns/$ns" ] || echo "/etc/netns/$ns"
		! ip netns list 2>/dev/null | grep -qw "$ns" || echo "netns $ns"
	done
	for b in "$BR" "$LANBR" "$WANBR"; do ! ip link show "$b" >/dev/null 2>&1 || echo "bridge $b"; done
	[ ! -e "$PGD" ] || echo "$PGD"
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

in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

# rn ARGS...: the CLI from the root namespace; any error fails the demo.
rn() {
	local out rc=0
	out=$("$RELNET" "$@" 2>"$D/rn.err") || rc=$?
	[ "$rc" -eq 0 ] || fail "relnet $*: $(cat "$D/rn.err")"
	printf '%s\n' "$out"
}

# api METHOD PATH [BODY]: raw call with the admin token through haproxy;
# prints the HTTP status, the body goes to $D/api.json.
api() {
	local args=(-s -o "$D/api.json" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $RELNET_API_TOKEN")
	[ $# -lt 3 ] || args+=(-H 'Content-Type: application/json' --data "$3")
	curl "${args[@]}" "$RELNET_API$2" || true
}

# netmap NAME: the node's current map, with its own node key.
netmap() {
	curl -s -H "Authorization: Bearer $(jq -r .node_key "$D/st-$1/state.json")" "$RELNET_API/v1/self/netmap"
}

status_of() { "$RELNET" status -state-dir "$D/st-$1" -json 2>/dev/null || true; }
ip_of() { status_of "$1" | jq -r '.agent.ip // empty'; }
up_node() { [ -n "$(ip_of "$1")" ]; }
reach() { in_ns "$(node_ns "$1")" nc -z -w 3 "$2" "$3" >/dev/null 2>&1; }
unreachable() { ! reach "$@"; }

# up NAME AUTHKEY [FLAGS...]: relnet up in the node's namespace.
up() {
	local name=$1 key=$2 ns
	shift 2
	ns=$(node_ns "$name")
	RELNET_AUTH_KEY=$key in_ns "$ns" "$RELNET" up -control "$RELNET_API" -name "$name" -insecure \
		-endpoint "$(ns_ip "$ns"):51820" -state-dir "$D/st-$name" -backend "$BACKEND" "$@" >"$D/$name.log" 2>&1 &
}

# down NAME: relnet down in the node's namespace (the agent undoes
# forwarding, policy routing and its nft table).
down() { in_ns "$(node_ns "$1")" "$RELNET" down -state-dir "$D/st-$1" >/dev/null 2>&1 || true; }

use_mesh_dns() {
	local ns
	ns=$(node_ns "$1")
	mkdir -p "/etc/netns/$ns"
	printf 'nameserver %s\n%s' "$(ip_of "$1")" "${2:+search $2
}" >"/etc/netns/$ns/resolv.conf"
}

# route_is NODE PREFIX JQ: GET .../routes has NODE's PREFIX matching JQ.
route_is() {
	[ "$(api GET /v1/networks/lab/routes)" = 200 ] &&
		jq -e --arg n "$1" --arg p "$2" ".data[] | select(.node == \$n and .prefix == \$p) | $3" "$D/api.json" >/dev/null
}

# browse_and_approve LOG: the person opens the URL relnet up -login printed
# in LOG, signs in at the IdP and approves (as in demo-m4.sh).
browse_and_approve() {
	local url code form action csrf status jar=$D/cookies
	eventually 15 grep -q '/v1/auth/oidc/start' "$1" || fail "relnet up -login printed no sign-in URL ($1)"
	url=$(grep -o 'http[^ ]*/v1/auth/oidc/start[^ ]*' "$1" | tail -n 1)
	code=$(grep -io 'code[^A-Za-z0-9]*[A-Z0-9]\{6\}\b' "$1" | tail -n 1 | grep -o '[A-Z0-9]\{6\}$' || true)
	[ -n "$code" ] || fail "relnet up -login printed no 6-character code: $(cat "$1")"
	in_ns m5-ctl curl -sS -L -c "$jar" -b "$jar" -o "$D/confirm.html" "$url" || fail "browser: $url"
	grep -q "$code" "$D/confirm.html" || fail "the confirmation page does not show the code $code"
	form=$(tr '\n' ' ' <"$D/confirm.html" | grep -o '<form[^>]*/approve"[^>]*>.*' | sed 's#</form>.*##')
	action=$(printf '%s' "$form" | grep -o 'action="[^"]*"' | head -n 1 | sed 's/^action="//; s/"$//')
	csrf=$(printf '%s' "$form" | grep -o '<input[^>]*name="csrf"[^>]*>' | grep -o 'value="[^"]*"' | sed 's/^value="//; s/"$//')
	[ -n "$action" ] && [ -n "$csrf" ] || fail "no approve form with a csrf field on the confirmation page"
	case $action in http*) ;; *) action=$PUBLIC$action ;; esac
	status=$(in_ns m5-ctl curl -sS -c "$jar" -b "$jar" -o "$D/approved.html" -w '%{http_code}' --data-urlencode "csrf=$csrf" "$action")
	[ "$status" = 200 ] || fail "approve: $status $(cat "$D/approved.html")"
}

# ctl ID PORT STUN: one `relnet control` on PostgreSQL in m5-ctl.
ctl() {
	ip netns exec m5-ctl "$RELNET" control -listen "127.0.0.1:$2" -dns-suffix mesh -db "$PG" -secret-key-file "$D/relnet.key" \
		-instance-id "$1" -cluster-url "http://127.0.0.1:$2" -stun-listen "$3" -stun-advertise "$NET.1:3478" \
		-trusted-proxy 127.0.0.1 -inactivity 1h \
		-oidc-issuer http://127.0.0.1:9000 -oidc-insecure -public-url "$PUBLIC" \
		-oidc-client-id relnet -oidc-client-secret-file "$D/oidc-secret" -oidc-admin admin@example.com \
		2>"$D/$1.log" &
	echo $! >"$D/$1.pid"
}

# healthz PORT: the HTTP status of the instance's /healthz.
healthz() { in_ns m5-ctl curl -s -o "$D/healthz.json" -w '%{http_code}' "http://127.0.0.1:$1/healthz" || true; }
is_leader() { [ "$(healthz "$1")" = 200 ] && [ "$(jq -r .leader "$D/healthz.json")" = true ]; }

# haproxy_rr CHECK PORT...: haproxy on :7070 round robin over the ports;
# CHECK = http (GET /healthz) or tcp.
haproxy_rr() {
	local check=$1 p
	shift
	{
		printf 'global\n  maxconn 1000\n'
		printf 'defaults\n  mode http\n  timeout connect 2s\n  timeout client 120s\n  timeout server 120s\n'
		printf '  timeout tunnel 1h\n  option redispatch\n  retries 2\n'
		printf 'frontend api\n  bind 0.0.0.0:7070\n  option forwardfor\n  default_backend controls\n'
		printf 'backend controls\n  balance roundrobin\n'
		[ "$check" = tcp ] || printf '  option httpchk GET /healthz\n  http-check expect status 200\n'
		for p in "$@"; do printf '  server c%s 127.0.0.1:%s check inter 500ms fall 2 rise 1\n' "${p: -1}" "$p"; done
	} >"$D/haproxy.cfg"
	in_ns m5-ctl haproxy -f "$D/haproxy.cfg" -db >"$D/haproxy.log" 2>&1 &
}

# ---- preflight ----

[ "$(id -u)" -eq 0 ] || unavailable "run as root (Linux), or scripts/dev-linux.sh demo-m5 from a Mac"
for t in ip nc jq curl getent awk haproxy socat runuser psql nft; do
	command -v "$t" >/dev/null 2>&1 || unavailable "missing tool: $t"
done
[ -n "$(pg_bin)" ] || unavailable "no PostgreSQL server (/usr/lib/postgresql/*/bin)"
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

# ---- PostgreSQL (m5-ctl): the password only in PGPASSWORD, never in a flag ----

PGPASSWORD=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
export PGPASSWORD
mkdir -p "$PGD"
printf '%s\n' "$PGPASSWORD" >"$PGD/pw"
chown -R postgres "$PGD"
chmod 700 "$PGD"
runuser -u postgres -- "$(pg_bin)/initdb" -D "$PGD/data" -U relnet --pwfile="$PGD/pw" -A scram-sha-256 >"$D/initdb.log" 2>&1 ||
	fail "initdb: $(cat "$D/initdb.log")"
rm -f "$PGD/pw"
in_ns m5-ctl runuser -u postgres -- "$(pg_bin)/pg_ctl" -D "$PGD/data" -l "$PGD/log" -w \
	-o "-c listen_addresses=127.0.0.1 -c port=5432 -k $PGD" start >/dev/null || fail "postgres did not start"
in_ns m5-ctl psql -h 127.0.0.1 -U relnet -d postgres -qc 'CREATE DATABASE relnet' || fail "createdb"
PG="postgres://relnet@127.0.0.1:5432/relnet?sslmode=disable"
pass "PostgreSQL $(basename "$(dirname "$(pg_bin)")") in m5-ctl, password in PGPASSWORD"

# ---- migrate (P3): an M4 database (SQLite) → PostgreSQL ----

ip netns exec m5-ctl "$RELNET" control -listen 0.0.0.0:7071 -dns-suffix mesh -db "$D/m4.db" -secret-key-file "$D/relnet.key" \
	-stun-listen "" 2>"$D/m4ctl.log" &
M4PID=$!
eventually 10 test -s "$D/relnet.admin-token" || fail "the SQLite control did not start"
RELNET_API_TOKEN=$(cat "$D/relnet.admin-token")
export RELNET_API_TOKEN
RELNET_API=http://$NET.1:7071 rn network create legacy >/dev/null
RELNET_API=http://$NET.1:7071 rn authkey create -network legacy -reusable -ttl 24h >/dev/null
kill "$M4PID"
wait "$M4PID" 2>/dev/null || true
MIGRATED=0
if in_ns m5-ctl "$RELNET" control migrate -from "$D/m4.db" -to "$PG" >"$D/migrate.log" 2>&1; then
	MIGRATED=1
	pass "relnet control migrate: SQLite (M4) → PostgreSQL"
elif grep -q 'not implemented' "$D/migrate.log"; then
	skip migrate "stream P block P3 not landed (relnet control migrate)"
else
	fail "relnet control migrate: $(cat "$D/migrate.log")"
fi

# ---- two controls behind haproxy (H) ----

printf 'secret\n' >"$D/oidc-secret"
in_ns m5-ctl "$OIDCTEST" -listen 127.0.0.1:9000 -user alice@example.com -groups dba-team >"$D/idp.log" 2>&1 &
eventually 10 in_ns m5-ctl curl -sf -o /dev/null http://127.0.0.1:9000/.well-known/openid-configuration ||
	fail "oidctest did not start"
rm -f "$D/relnet.admin-token" # the SQLite control's; c1 writes its own
ctl c1 7071 :3478
eventually 15 in_ns m5-ctl curl -s -o /dev/null http://127.0.0.1:7071/v1/networks || fail "c1 did not start: $(cat "$D/c1.log")"
if [ "$MIGRATED" = 0 ]; then
	eventually 10 test -s "$D/relnet.admin-token" || fail "c1 printed no admin token"
	RELNET_API_TOKEN=$(cat "$D/relnet.admin-token")
fi
HAVE_HA=1
if [ "$(healthz 7071)" = 501 ]; then
	HAVE_HA=0
	skip ha "stream H not landed (GET /healthz answers 501): one control behind haproxy"
	haproxy_rr tcp 7071
else
	ctl c2 7072 :3479
	eventually_is 15 200 'healthz 7072' || fail "c2 did not start: /healthz $(healthz 7072) $(cat "$D/healthz.json"): $(cat "$D/c2.log")"
	haproxy_rr http 7071 7072
fi
eventually 10 curl -sf -o /dev/null -H "Authorization: Bearer $RELNET_API_TOKEN" "$RELNET_API/v1/networks" ||
	fail "haproxy does not reach the controls: $(cat "$D/haproxy.log")"
if [ "$MIGRATED" = 1 ]; then
	{ [ "$(api GET /v1/networks)" = 200 ] && jq -e '.data[] | select(.name == "legacy")' "$D/api.json" >/dev/null; } ||
		fail "network legacy (M4 database) missing after migrate"
	pass "the M4 network legacy is there, served from PostgreSQL"
	# One network per server: make room for lab.
	[ "$(api DELETE /v1/networks/legacy)" = 204 ] || fail "delete network legacy: $(cat "$D/api.json")"
fi
if [ "$HAVE_HA" = 1 ]; then
	leaders=0
	for p in 7071 7072; do if is_leader "$p"; then leaders=$((leaders + 1)); fi; done
	[ "$leaders" = 1 ] || fail "$leaders leaders among c1 and c2, want 1"
	{ [ "$(api GET /v1/server/instances)" = 200 ] && [ "$(jq '.data | length' "$D/api.json")" = 2 ]; } ||
		fail "server instances: $(cat "$D/api.json")"
	pass "c1 and c2 on one PostgreSQL behind haproxy, one leader"
fi

# ---- network, ACL ----

rn network create lab -policy grants >/dev/null
cat >"$D/acl.json" <<-'EOF'
	{"hosts": {"host:billing-db": "10.20.0.5/32"},
	 "groups": {"group:dbas": ["idp:dba-team"]}, "members": ["group:dbas", "user:alice@example.com"],
	 "tag_owners": {"tag:ci": ["user:admin@example.com"], "tag:db": ["user:admin@example.com"],
	                "tag:router": ["user:admin@example.com"]},
	 "auto_approvers": {"routes": {"10.20.0.0/16": ["tag:router"]}, "exit_node": ["tag:router"]},
	 "rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["host:billing-db", "tag:db"], "ports": [5432]},
	           {"id": "dbas", "src": ["group:dbas"], "dst": ["host:billing-db", "tag:db"], "ports": [5432]},
	           {"id": "web", "src": ["tag:ci"], "dst": ["autogroup:internet"], "all_ports": true}],
	 "tests": [{"from": "tag:ci", "to": "host:billing-db", "port": 5432, "expect": "allow"},
	           {"from": "tag:ci", "to": "10.20.0.5", "port": 22, "expect": "deny"}]}
EOF
# Without stream R: the same ACL minus what only M5 routes understand.
jq 'del(.hosts, .auto_approvers, .tests) | .rules |= map(select(.id != "web") | .dst -= ["host:billing-db"])' \
	"$D/acl.json" >"$D/acl-m4.json"
ACL=$D/acl.json
HAVE_ROUTES=1
if ! "$RELNET" acl set -network lab -yes -f "$ACL" >"$D/acl.out" 2>&1; then
	grep -q 'host\|auto_approvers\|autogroup' "$D/acl.out" || fail "acl set: $(cat "$D/acl.out")"
	HAVE_ROUTES=0
	skip routes "stream R block R1 not landed (the ACL refuses hosts/auto_approvers: $(head -c 200 "$D/acl.out"))"
	ACL=$D/acl-m4.json
	if ! "$RELNET" acl set -network lab -yes -f "$ACL" >"$D/acl.out" 2>&1; then
		# Nor stream G: group:dbas made of alice by hand (as in M4).
		jq '.groups = {"group:dbas": ["user:alice@example.com"]}' "$D/acl-m4.json" >"$D/acl-m4u.json"
		ACL=$D/acl-m4u.json
		"$RELNET" acl set -network lab -yes -f "$ACL" >"$D/acl.out" 2>&1 ||
			fail "acl set (M4 subset): $(cat "$D/acl.out")"
		log "note: the ACL refused idp:dba-team (stream G, G2): group:dbas = alice by hand"
	fi
fi
if [ "$HAVE_ROUTES" = 1 ] && ! "$RELNET" up -h 2>&1 | grep -q -- '-advertise-routes'; then
	HAVE_ROUTES=0
	skip routes "stream C not landed (relnet up has no -advertise-routes/-accept-routes/-exit-node)"
fi
if [ "$HAVE_ROUTES" = 1 ] && [ "$(api GET /v1/networks/lab/routes)" = 501 ]; then
	HAVE_ROUTES=0
	skip routes "stream R block R3 not landed (GET /v1/networks/lab/routes answers 501)"
fi

# The office and the Internet.
in_ns m5-lan sh -c 'nc -lk 5432 >/dev/null 2>&1 & nc -lk 22 >/dev/null 2>&1 &'
# shellcheck disable=SC2016 # expanded by socat's shell
in_ns m5-inet socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR' >/dev/null 2>&1 &
declare -A FWD0
for ns in m5-r1 m5-r2 m5-run m5-trv; do FWD0[$ns]=$(in_ns "$ns" sysctl -n net.ipv4.ip_forward); done

KR=$(rn authkey create -network lab -reusable -tags router -ttl 1h)
KC=$(rn authkey create -network lab -reusable -tags ci -ttl 1h)
KD=$(rn authkey create -network lab -reusable -tags db -ttl 1h)
if [ "$HAVE_ROUTES" = 1 ]; then
	up router1 "$KR" -advertise-routes 10.20.0.0/24 -advertise-exit-node
	eventually 20 up_node router1 || fail "router1 did not come up: $(tail -n 5 "$D/router1.log")"
	eventually 20 route_is router1 10.20.0.0/24 '.approved and .primary' || fail "router1 not approved and primary: $(cat "$D/api.json")"
	up router2 "$KR" -advertise-routes 10.20.0.0/24 -advertise-exit-node
	up runner "$KC" -accept-routes
else
	up runner "$KC"
fi
up db1 "$KD"
up db2 "$KD" -path relay
for n in runner db1 db2; do eventually 20 up_node "$n" || fail "$n did not come up: $(tail -n 5 "$D/$n.log")"; done
in_ns m5-db1 sh -c 'nc -lk 5432 >/dev/null 2>&1 &'
in_ns m5-db2 sh -c 'nc -lk 5432 >/dev/null 2>&1 &'
pass "runner (tag ci), db1 and db2 (tag db) are up"

# ---- subnet routes (R, F, C) ----

if [ "$HAVE_ROUTES" = 1 ]; then
	eventually 20 up_node router2 || fail "router2 did not come up"
	route_is router1 10.20.0.0/24 '.approved_by == "auto:tag:router"' || fail "router1's route not approved by auto_approvers"
	route_is router2 10.20.0.0/24 '.approved and (.primary | not)' || fail "router2 should be approved, not primary"
	"$RELNET" routes list -network lab >"$D/routes.out" 2>&1 || true
	pass "auto_approvers: router1 primary for 10.20.0.0/24, router2 on standby"
	eventually 15 reach runner "$BILLING" 5432 || fail "runner → billing-db 10.20.0.5:5432 through router1"
	if reach runner "$BILLING" 22; then fail "runner → 10.20.0.5:22 open, want blocked by the ACL (router filter)"; fi
	pass "runner → 10.20.0.5:5432 through the router, :22 blocked"
	if reach db1 "$BILLING" 5432; then fail "db1 (no rule) reaches the office"; fi
	pass "db1 (no rule to billing-db) does not reach it"
fi

# ---- DNS (N) ----

HAVE_DNS=1
if ! netmap runner | jq -e '.dns.records[] | select(.name == "db.tag.mesh")' >/dev/null; then
	HAVE_DNS=0
	skip dns "stream N block N1 not landed (no db.tag.mesh in runner's map)"
fi
if [ "$HAVE_DNS" = 1 ]; then
	use_mesh_dns runner
	eventually_is 10 2 "in_ns m5-run getent ahostsv4 db.tag.mesh | awk '{print \$1}' | sort -u | wc -l | tr -d ' '" ||
		fail "runner: db.tag.mesh does not give db1 and db2: $(in_ns m5-run getent ahostsv4 db.tag.mesh || true)"
	pass "runner: db.tag.mesh → the two tag:db nodes"
	if [ "$HAVE_ROUTES" = 1 ]; then
		eventually_is 10 "$BILLING" "in_ns m5-run getent hosts billing-db.mesh | awk '{print \$1}'" ||
			fail "runner: billing-db.mesh does not resolve to $BILLING (N3)"
		pass "runner: billing-db.mesh → $BILLING (a host of the ACL it may reach)"
	fi
	[ "$(api PUT /v1/networks/lab/dns '{"aliases": [], "search": true}')" = 200 ] || fail "dns set -search on: $(cat "$D/api.json")"
	eventually_is 10 '["mesh"]' 'netmap runner | jq -c .dns.search' || fail "runner's map has no search domain mesh"
	# The OS side (resolved) is checked apart (SP9, scripts/spike-dns-search.sh): in a
	# namespace resolv.conf stands in for it.
	use_mesh_dns runner mesh
	eventually_is 10 "$(ip_of db1)" "in_ns m5-run getent hosts db1 | awk '{print \$1}'" || fail "runner: short name db1"
	pass "short names on: runner resolves db1"
fi

# ---- failover and exit node ----

if [ "$HAVE_ROUTES" = 1 ]; then
	down router1
	eventually 45 route_is router2 10.20.0.0/24 '.primary' || fail "router2 did not take over 10.20.0.0/24 in 45 s"
	eventually 15 reach runner "$BILLING" 5432 || fail "runner → billing-db through router2"
	pass "router1 down: router2 primary, runner reaches billing-db through it"

	up traveller "$KC" -exit-node router2
	eventually 20 up_node traveller || fail "traveller did not come up"
	seen=
	got_ip() { seen=$(in_ns m5-trv nc -w 3 "$INET" 80 </dev/null 2>/dev/null | tr -d '\r\n'); [ "$seen" = 203.0.113.2 ]; }
	eventually 20 got_ip || fail "traveller → Internet: the server saw '$seen', want router2's 203.0.113.2"
	pass "traveller uses router2 as exit node: the Internet sees 203.0.113.2"
	if reach traveller "$BILLING" 22; then fail "the exit node gives its LAN (10.20.0.5:22), want Internet only"; fi
	pass "the exit node does not give its LAN"
	exit_offered() { netmap traveller | jq -r '.peers[] | select(.name == "router2") | select(.exit_node) | .name'; }
	eventually_is 10 router2 exit_offered ||
		fail "traveller's map does not offer router2 as exit node"
fi

# ---- groups of the identity provider (G) ----

LAPFLAGS=()
[ "$HAVE_ROUTES" = 0 ] || LAPFLAGS=(-accept-routes)
in_ns m5-lap "$RELNET" up -login -network lab -name laptop -control "$RELNET_API" -insecure \
	-endpoint "$NET.7:51820" -state-dir "$D/st-laptop" -backend "$BACKEND" ${LAPFLAGS[@]+"${LAPFLAGS[@]}"} >"$D/laptop.log" 2>&1 &
browse_and_approve "$D/laptop.log"
eventually 20 up_node laptop || fail "laptop did not come up after the sign-in"
HAVE_GROUPS=1
if [ "$(api GET /v1/users)" != 200 ] || [ "$(jq -c '.data[] | select(.email == "alice@example.com") | .groups' "$D/api.json")" != '["dba-team"]' ]; then
	HAVE_GROUPS=0
	skip groups "stream G not landed (alice's groups: $(jq -c '.data[] | .groups' "$D/api.json" 2>/dev/null))"
fi
if [ "$HAVE_GROUPS" = 1 ]; then
	TARGET=$(ip_of db1)
	[ "$HAVE_ROUTES" = 0 ] || TARGET=$BILLING
	eventually 15 reach laptop "$TARGET" 5432 || fail "laptop → $TARGET:5432 through idp:dba-team"
	pass "alice (dba-team at the IdP) reaches $TARGET:5432 from her laptop"
	in_ns m5-ctl curl -sf -o /dev/null -d groups= http://127.0.0.1:9000/_groups || fail "oidctest: set groups"
	in_ns m5-lap "$RELNET" up -login -network lab -name laptop2 -control "$RELNET_API" -insecure -listen-port 51821 \
		-endpoint "$NET.7:51821" -state-dir "$D/st-laptop2" -backend "$BACKEND" -iface relnet1 >"$D/laptop2.log" 2>&1 &
	browse_and_approve "$D/laptop2.log"
	lost() { unreachable laptop "$TARGET" 5432; }
	eventually 2 lost || fail "laptop still reaches $TARGET:5432 2 s after alice left dba-team"
	pass "out of dba-team at the IdP: at her next sign-in the laptop loses access"
fi

# ---- kill the leader (H) ----

if [ "$HAVE_HA" = 1 ]; then
	TARGET=$(ip_of db2) # db2 forces the relay path
	eventually 15 reach runner "$TARGET" 5432 || fail "runner → db2 over the relay"
	LEADER=
	for p in 7071 7072; do if is_leader "$p"; then LEADER=c${p: -1}; fi; done
	[ -n "$LEADER" ] || fail "no leader before the kill"
	OTHER=$([ "$LEADER" = c1 ] && echo 7072 || echo 7071)
	kill -9 "$(cat "$D/$LEADER.pid")"
	T0=$SECONDS
	eventually 20 is_leader "$OTHER" || fail "no new leader 20 s after $LEADER died"
	pass "$LEADER (leader) killed: c${OTHER: -1} leads after $((SECONDS - T0)) s"
	eventually 15 reach runner "$TARGET" 5432 || fail "the relay is not back 15 s after the new leader"
	pass "runner → db2 over the relay again, through the new leader ($((SECONDS - T0)) s after the kill)"
	jq 'del(.tests) | .rules |= map(select(.id != "ci-db"))' "$ACL" >"$D/acl-noci.json"
	rn acl set -network lab -yes -f "$D/acl-noci.json" >/dev/null
	gone() { unreachable runner "$(ip_of db1)" 5432; }
	eventually 2 gone || fail "an ACL change on the survivor did not reach runner in 2 s"
	pass "ACL change through the survivor reaches runner in < 2 s"
fi

# ---- relnet down everywhere; leftovers in the namespaces ----

for n in $AGENTS; do [ ! -d "$D/st-$n" ] || down "$n"; done
sleep 1
for ns in m5-r1 m5-r2 m5-run m5-trv; do
	[ "$(in_ns "$ns" sysctl -n net.ipv4.ip_forward)" = "${FWD0[$ns]}" ] || fail "$ns: ip_forward not restored after down"
	! in_ns "$ns" nft list tables 2>/dev/null | grep -q relnet || fail "$ns: nft table left after down"
	! in_ns "$ns" ip rule show | grep -q 51820 || fail "$ns: policy routing left after down"
done
pass "relnet down: forwarding, nft tables and policy routing gone"

if [ "${#SKIPPED[@]}" -gt 0 ]; then
	log "demo M5: partial, skipped: ${SKIPPED[*]}"
	exit 2
fi
log "demo M5: OK"

#!/usr/bin/env bash
# M6 demo: three `relnet control` on one PostgreSQL with
# the relay mesh behind haproxy (round robin), relay pairs across instances
# that survive killing the leader and an instance, an office LAN behind a
# router that is also an exit node, a printer of the LAN sending to the
# mesh (LAN → mesh), split DNS through the router, DNS through the exit
# node without leaks, IPv6 inside the mesh (and NAT66 through the exit),
# the IdP's groups refreshed without the person doing anything, and the
# management CLI; on Linux network namespaces.
#
#   sudo scripts/demo-m6.sh          (Linux root with postgresql, haproxy, socat, dnsmasq
#                                     and tcpdump; from a Mac: scripts/dev-linux.sh demo-m6)
#
# Lab:
#   rn-m6br  10.98.0.0/24   m6-ctl .1 (c1/c2/c3 on 127.0.0.1:7071-7073, haproxy on :7070
#                           round robin and on :7061 preferring c1,
#                           PostgreSQL and oidctest on its loopback; the "browser" runs here),
#                           m6-r1 .2 (router1: router + exit), m6-run .4 (runner, tag ci),
#                           m6-db1 .5 (tag db), m6-logs .6 (tag syslog), m6-lap .7 (laptop, SSO),
#                           m6-trv .8 (traveller, tag ci, exit node); .254 = root namespace (CLI).
#   rn-m6lan 10.20.0.0/24   router1 .1, m6-lan .5 (billing-db: 5432, 22) and .53 (corp-dns:
#                           git.corp.example.com = 10.20.0.80), m6-prn .7 (the printer, no relnet),
#                           m6-str .8 (a stranger on the LAN, not offered).
#   rn-m6wan 203.0.113.0/24 + 2001:2:113::/64: router1 .1/::1, m6-inet .10/::10 (answers :80
#                           with the address it sees) and .53 (a resolver that knows example.org).
# Nothing outside the lab is touched; at the end every agent goes down and
# the namespaces are checked for leftovers (ip rule, ip -6 rule, nft tables,
# ip_forward and IPv6 forwarding, accept_ra) before they go.
#
# Sections: ha, mesh, routes, lan, splitdns, exitdns, ipv6, groups, cli. One
# is skipped, named, only when the block it needs has not landed (a 501 or
# "not implemented yet (M6)"). Exit 0 = every section ran and held; 1 = an
# assertion failed; 2 = the demo cannot run here (not root, a tool missing)
# or a section was skipped. Rootless twin: go test ./internal/e2e -run
# TestDemoM6 -v (with RELNET_TEST_PG for the three instances).
#
# Env: RELNET_BIN (default bin/relnet), OIDCTEST_BIN (default
# bin/oidctest), BACKEND (default userspace: the relay pairs need it),
# DEMO_DIR (default /tmp/relnet-demo-m6), KEEP=1 (leave the lab up).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RELNET=${RELNET_BIN:-$ROOT/bin/relnet}
OIDCTEST=${OIDCTEST_BIN:-$(dirname "$RELNET")/oidctest}
D=${DEMO_DIR:-/tmp/relnet-demo-m6}
PGD=$D-pg
BACKEND=${BACKEND:-userspace}
BR=rn-m6br
LANBR=rn-m6lan
WANBR=rn-m6wan
NET=10.98.0
NSS="m6-ctl m6-r1 m6-run m6-db1 m6-logs m6-lap m6-trv m6-lan m6-prn m6-str m6-inet"
AGENT_NSS="m6-r1 m6-run m6-db1 m6-logs m6-lap m6-trv"
AGENTS="router1 runner db1 logs laptop traveller"
PUBLIC=http://127.0.0.1:7070
FW_COMMENT=relnet-demo-m6
BILLING=10.20.0.5
CORPDNS=10.20.0.53
GITCORP=10.20.0.80
PRINTER=10.20.0.7
INET=203.0.113.10
INET6=2001:2:113::10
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
	m6-ctl) echo "$NET.1" ;; m6-r1) echo "$NET.2" ;; m6-run) echo "$NET.4" ;; m6-db1) echo "$NET.5" ;;
	m6-logs) echo "$NET.6" ;; m6-lap) echo "$NET.7" ;; m6-trv) echo "$NET.8" ;;
	*) fail "unknown namespace $1" ;;
	esac
}

node_ns() {
	case $1 in
	router1) echo m6-r1 ;; runner) echo m6-run ;; db1) echo m6-db1 ;; logs) echo m6-logs ;;
	laptop) echo m6-lap ;; traveller) echo m6-trv ;; *) fail "unknown node $1" ;;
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

# veth NS BRIDGE IFNAME ADDR/LEN...: a link of NS on BRIDGE.
veth() {
	local ns=$1 br=$2 ifn=$3 host a
	shift 3
	case $br in "$LANBR") host=rn6l ;; "$WANBR") host=rn6w ;; *) host=rn6m ;; esac
	host=$host-${ns#m6-}
	ip link add "$host" type veth peer name "$ifn" netns "$ns"
	ip link set "$host" master "$br" up
	for a in "$@"; do ip -n "$ns" addr add "$a" dev "$ifn" nodad; done
	ip -n "$ns" link set "$ifn" up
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
	for ns in m6-ctl $AGENT_NSS; do veth "$ns" "$BR" eth0 "$(ns_ip "$ns")/24"; done
	veth m6-r1 "$LANBR" eth1 10.20.0.1/24
	veth m6-lan "$LANBR" eth0 "$BILLING/24" "$CORPDNS/24"
	veth m6-prn "$LANBR" eth0 "$PRINTER/24"
	veth m6-str "$LANBR" eth0 10.20.0.8/24
	for ns in m6-lan m6-prn m6-str; do ip -n "$ns" route add default via 10.20.0.1; done
	veth m6-r1 "$WANBR" eth2 203.0.113.1/24 2001:2:113::1/64
	veth m6-inet "$WANBR" eth0 "$INET/24" 203.0.113.53/24 "$INET6/64"
	ip -n m6-r1 route add default via 203.0.113.10 dev eth2
	ip -n m6-r1 -6 route add default via "$INET6" dev eth2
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
			tail -n 80 "$f" >&2 || true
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

# rn6 SECTION ARGS...: an M6 command; returns 1 (and skips SECTION) while
# its stream has not landed, fails the demo on any other error.
rn6() {
	local section=$1 rc=0
	shift
	"$RELNET" "$@" >"$D/rn6.out" 2>&1 || rc=$?
	if grep -q 'not implemented yet (M6)\|not_implemented' "$D/rn6.out"; then
		skip "$section" "relnet $*: $(head -c 200 "$D/rn6.out")"
		return 1
	fi
	[ "$rc" -eq 0 ] || fail "relnet $*: $(cat "$D/rn6.out")"
}

# api METHOD PATH [BODY]: raw call through haproxy; prints the HTTP status,
# the body goes to $D/api.json.
api() {
	local args=(-s -o "$D/api.json" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $RELNET_API_TOKEN")
	[ $# -lt 3 ] || args+=(-H 'Content-Type: application/json' --data "$3")
	curl "${args[@]}" "$RELNET_API$2" || true
}

netmap() {
	curl -s -H "Authorization: Bearer $(jq -r .node_key "$D/st-$1/state.json")" "$RELNET_API/v1/self/netmap"
}

status_of() { "$RELNET" status -state-dir "$D/st-$1" -json 2>/dev/null || true; }
ip_of() { status_of "$1" | jq -r '.agent.ip // empty'; }
ip6_of() { status_of "$1" | jq -r '.agent.ip6 // empty'; }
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

down() { in_ns "$(node_ns "$1")" "$RELNET" down -state-dir "$D/st-$1" >/dev/null 2>&1 || true; }

use_mesh_dns() {
	local ns
	ns=$(node_ns "$1")
	mkdir -p "/etc/netns/$ns"
	printf 'nameserver %s\n' "$(ip_of "$1")" >"/etc/netns/$ns/resolv.conf"
}

route_is() {
	[ "$(api GET /v1/networks/lab/routes)" = 200 ] &&
		jq -e --arg n "$1" --arg p "$2" ".data[] | select(.node == \$n and .prefix == \$p) | $3" "$D/api.json" >/dev/null
}

# browse_and_approve LOG: as in demo-m5.sh.
browse_and_approve() {
	local url code form action csrf status jar=$D/cookies
	eventually 15 grep -q '/v1/auth/oidc/start' "$1" || fail "relnet up -login printed no sign-in URL ($1)"
	url=$(grep -o 'http[^ ]*/v1/auth/oidc/start[^ ]*' "$1" | tail -n 1)
	code=$(grep -io 'code[^A-Za-z0-9]*[A-Z0-9]\{6\}\b' "$1" | tail -n 1 | grep -o '[A-Z0-9]\{6\}$' || true)
	[ -n "$code" ] || fail "relnet up -login printed no 6-character code: $(cat "$1")"
	in_ns m6-ctl curl -sS -L -c "$jar" -b "$jar" -o "$D/confirm.html" "$url" || fail "browser: $url"
	grep -q "$code" "$D/confirm.html" || fail "the confirmation page does not show the code $code"
	form=$(tr '\n' ' ' <"$D/confirm.html" | grep -o '<form[^>]*/approve"[^>]*>.*' | sed 's#</form>.*##')
	action=$(printf '%s' "$form" | grep -o 'action="[^"]*"' | head -n 1 | sed 's/^action="//; s/"$//')
	csrf=$(printf '%s' "$form" | grep -o '<input[^>]*name="csrf"[^>]*>' | grep -o 'value="[^"]*"' | sed 's/^value="//; s/"$//')
	[ -n "$action" ] && [ -n "$csrf" ] || fail "no approve form with a csrf field on the confirmation page"
	case $action in http*) ;; *) action=$PUBLIC$action ;; esac
	status=$(in_ns m6-ctl curl -sS -c "$jar" -b "$jar" -o "$D/approved.html" -w '%{http_code}' --data-urlencode "csrf=$csrf" "$action")
	[ "$status" = 200 ] || fail "approve: $status $(cat "$D/approved.html")"
}

# ctl ID PORT STUN: one `relnet control` with the relay mesh on PostgreSQL.
ctl() {
	ip netns exec m6-ctl "$RELNET" control -listen "127.0.0.1:$2" -db "$PG" -secret-key-file "$D/relnet.key" \
		-instance-id "$1" -cluster-url "http://127.0.0.1:$2" -stun-listen "$3" -stun-advertise "$NET.1:3478" \
		-trusted-proxy 127.0.0.1 -inactivity 1h -relay-mesh \
		-oidc-issuer http://127.0.0.1:9000 -oidc-insecure -public-url "$PUBLIC" \
		-oidc-client-id relnet -oidc-client-secret-file "$D/oidc-secret" -oidc-admin admin@example.com \
		-oidc-groups-refresh 1h \
		2>"$D/$1.log" &
	echo $! >"$D/$1.pid"
}

healthz() { in_ns m6-ctl curl -s -o "$D/healthz.json" -w '%{http_code}' "http://127.0.0.1:$1/healthz" || true; }
is_leader() { [ "$(healthz "$1")" = 200 ] && [ "$(jq -r .leader "$D/healthz.json")" = true ]; }
leader_port() {
	local p
	for p in 7071 7072 7073; do if is_leader "$p"; then echo "$p"; fi; done
}

haproxy_rr() {
	local p
	{
		printf 'global\n  maxconn 1000\n'
		printf 'defaults\n  mode http\n  timeout connect 2s\n  timeout client 120s\n  timeout server 120s\n'
		printf '  timeout tunnel 1h\n  option redispatch\n  retries 2\n'
		printf 'frontend api\n  bind 0.0.0.0:7070\n  option forwardfor\n  default_backend controls\n'
		printf 'backend controls\n  balance roundrobin\n  option httpchk GET /healthz\n  http-check expect status 200\n'
		for p in "$@"; do printf '  server c%s 127.0.0.1:%s check inter 500ms fall 2 rise 1\n' "${p: -1}" "$p"; done
		# :7061 prefers c1 and falls back to the others (router1 "lands on c1", §0.1).
		printf 'frontend c1first\n  bind 0.0.0.0:7061\n  option forwardfor\n  default_backend c1first\n'
		printf 'backend c1first\n  option httpchk GET /healthz\n  http-check expect status 200\n'
		for p in "$@"; do
			printf '  server c%s 127.0.0.1:%s check inter 500ms fall 2 rise 1%s\n' "${p: -1}" "$p" "$([ "$p" = 7071 ] || echo ' backup')"
		done
	} >"$D/haproxy.cfg"
	in_ns m6-ctl haproxy -f "$D/haproxy.cfg" -db >"$D/haproxy.log" 2>&1 &
}

# leakcheck NS EXPR CMD...: tcpdump on NS's eth0 while CMD runs; true when
# nothing matched EXPR.
leakcheck() {
	local ns=$1 expr=$2 n
	shift 2
	in_ns "$ns" timeout 15 tcpdump -n -i eth0 -c 100 "$expr" >"$D/leak.txt" 2>/dev/null &
	local tp=$!
	sleep 1
	"$@" || true
	sleep 1
	kill "$tp" 2>/dev/null || true
	wait "$tp" 2>/dev/null || true
	n=$(grep -c . "$D/leak.txt" || true)
	[ "$n" -eq 0 ]
}

# ---- preflight ----

[ "$(id -u)" -eq 0 ] || unavailable "run as root (Linux), or scripts/dev-linux.sh demo-m6 from a Mac"
for t in ip nc jq curl getent awk haproxy socat runuser psql nft dnsmasq tcpdump dig timeout; do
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

declare -A FWD0 FWD60 RA0
for ns in $AGENT_NSS; do
	FWD0[$ns]=$(in_ns "$ns" sysctl -n net.ipv4.ip_forward)
	FWD60[$ns]=$(in_ns "$ns" sysctl -n net.ipv6.conf.all.forwarding)
	RA0[$ns]=$(in_ns "$ns" sysctl -n net.ipv6.conf.eth0.accept_ra)
done
RA0[m6-r1-eth2]=$(in_ns m6-r1 sysctl -n net.ipv6.conf.eth2.accept_ra)

# ---- PostgreSQL, oidctest, three controls behind haproxy ----

PGPASSWORD=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
export PGPASSWORD
mkdir -p "$PGD"
printf '%s\n' "$PGPASSWORD" >"$PGD/pw"
chown -R postgres "$PGD"
chmod 700 "$PGD"
runuser -u postgres -- "$(pg_bin)/initdb" -D "$PGD/data" -U relnet --pwfile="$PGD/pw" -A scram-sha-256 >"$D/initdb.log" 2>&1 ||
	fail "initdb: $(cat "$D/initdb.log")"
rm -f "$PGD/pw"
in_ns m6-ctl runuser -u postgres -- "$(pg_bin)/pg_ctl" -D "$PGD/data" -l "$PGD/log" -w \
	-o "-c listen_addresses=127.0.0.1 -c port=5432 -c max_connections=200 -k $PGD" start >/dev/null || fail "postgres did not start"
in_ns m6-ctl psql -h 127.0.0.1 -U relnet -d postgres -qc 'CREATE DATABASE relnet' || fail "createdb"
PG="postgres://relnet@127.0.0.1:5432/relnet?sslmode=disable"

printf 'secret\n' >"$D/oidc-secret"
# The master key every instance shares (with PostgreSQL it must exist first).
(umask 077 && head -c 32 /dev/urandom | base64 >"$D/relnet.key")
in_ns m6-ctl "$OIDCTEST" -listen 127.0.0.1:9000 -user alice@example.com -groups dba-team >"$D/idp.log" 2>&1 &
eventually 10 in_ns m6-ctl curl -sf -o /dev/null http://127.0.0.1:9000/.well-known/openid-configuration ||
	fail "oidctest did not start"
ctl c1 7071 :3478
eventually 15 test -s "$D/relnet.admin-token" || fail "c1 printed no admin token: $(cat "$D/c1.log")"
RELNET_API_TOKEN=$(cat "$D/relnet.admin-token")
export RELNET_API_TOKEN
ctl c2 7072 :3479
ctl c3 7073 :3480
healthy() { [ "$(healthz "$1")" = 200 ]; }
for p in 7071 7072 7073; do
	eventually 15 healthy "$p" || fail "c${p: -1} not healthy: $(cat "$D/c${p: -1}.log")"
done
haproxy_rr 7071 7072 7073
eventually 10 curl -sf -o /dev/null -H "Authorization: Bearer $RELNET_API_TOKEN" "$RELNET_API/v1/networks" ||
	fail "haproxy does not reach the controls: $(cat "$D/haproxy.log")"
leaders=$(leader_port | wc -l | tr -d ' ')
[ "$leaders" = 1 ] || fail "$leaders leaders among c1-c3, want 1"
pass "c1, c2 and c3 on one PostgreSQL behind haproxy, one leader (ha)"

HAVE_MESH=1
if [ "$(api GET /v1/server/relay)" != 200 ]; then
	HAVE_MESH=0
	skip mesh "stream M not landed (GET /v1/server/relay: $(head -c 200 "$D/api.json"))"
elif ! eventually 20 sh -c "curl -s -H 'Authorization: Bearer $RELNET_API_TOKEN' $RELNET_API/v1/server/relay | jq -e '.mode == \"mesh\"' >/dev/null"; then
	fail "relay mode is not mesh with three -relay-mesh instances: $(cat "$D/api.json")"
fi

# ---- network, IPv6, split DNS, ACL ----

rn network create lab -policy grants >/dev/null
HAVE_IPV6=1
rn6 ipv6 network update lab -ipv6 on || HAVE_IPV6=0
HAVE_SPLIT=1
rn6 splitdns dns upstream add -network lab corp.example.com "$CORPDNS" || HAVE_SPLIT=0
cat >"$D/acl.json" <<-'EOF'
	{"hosts": {"host:billing-db": "10.20.0.5/32", "host:corp-dns": "10.20.0.53/32", "host:printer": "10.20.0.7/32"},
	 "groups": {"group:dbas": ["idp:dba-team"]}, "members": ["group:dbas"],
	 "tag_owners": {"tag:ci": [], "tag:db": [], "tag:router": [], "tag:syslog": []},
	 "auto_approvers": {"routes": {"10.20.0.0/16": ["tag:router"]}, "exit_node": ["tag:router"]},
	 "rules": [{"id": "db", "src": ["group:dbas", "tag:ci"], "dst": ["host:billing-db"], "ports": [5432]},
	           {"id": "dns", "src": ["tag:ci"], "dst": ["host:corp-dns"], "ports": [53]},
	           {"id": "printer", "src": ["host:printer"], "dst": ["tag:syslog"], "ports": [514]},
	           {"id": "ci", "src": ["tag:ci"], "dst": ["autogroup:internet", "tag:db"], "all_ports": true}]}
EOF
# Before router1 offers lan_ingress the printer rule is invalid (lan_src_unroutable).
jq '.rules |= map(select(.id != "printer"))' "$D/acl.json" >"$D/acl-nolan.json"
rn acl set -network lab -yes -f "$D/acl-nolan.json" >/dev/null

# The office and the Internet.
in_ns m6-lan sh -c 'nc -lk 5432 >/dev/null 2>&1 & nc -lk 22 >/dev/null 2>&1 &'
in_ns m6-lan dnsmasq --no-resolv --no-hosts --listen-address="$CORPDNS" --bind-interfaces --port 53 \
	--address=/git.corp.example.com/"$GITCORP" --log-queries --log-facility="$D/corpdns.log" --pid-file="$D/corpdns.pid"
in_ns m6-inet dnsmasq --no-resolv --no-hosts --listen-address=203.0.113.53 --bind-interfaces --port 53 \
	--address=/example.org/"$INET" --pid-file="$D/inetdns.pid"
# shellcheck disable=SC2016 # expanded by socat's shell
in_ns m6-inet socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR' >/dev/null 2>&1 &
# shellcheck disable=SC2016
in_ns m6-inet socat TCP6-LISTEN:80,fork,reuseaddr,ipv6only=1 SYSTEM:'echo $SOCAT_PEERADDR' >/dev/null 2>&1 &

KR=$(rn authkey create -network lab -reusable -tags router -ttl 1h)
KC=$(rn authkey create -network lab -reusable -tags ci -ttl 1h)
KD=$(rn authkey create -network lab -reusable -tags db -ttl 1h)
KS=$(rn authkey create -network lab -reusable -tags syslog -ttl 1h)

# router1 through c1 (haproxy :7061, falling back to c2/c3); the rest round robin.
RELNET_API=http://$NET.1:7061 up router1 "$KR" -advertise-routes 10.20.0.0/24 -advertise-exit-node \
	-lan-ingress 10.20.0.7/32 -dns auto -exit-node-dns-upstream 203.0.113.53
up runner "$KC" -accept-routes -dns auto -path relay
up db1 "$KD" -dns auto -path relay
up logs "$KS"
for n in router1 runner db1 logs; do eventually 25 up_node "$n" || fail "$n did not come up: $(tail -n 5 "$D/$n.log")"; done
in_ns m6-db1 sh -c 'nc -lk 22 >/dev/null 2>&1 & nc -6 -lk 22 >/dev/null 2>&1 & nc -lk 5432 >/dev/null 2>&1 &'
in_ns m6-logs sh -c 'nc -lk 22 >/dev/null 2>&1 &'
# syslog on :514: echo back and record who sent it (router1 after SNAT).
# shellcheck disable=SC2016 # expanded by socat's shell
in_ns m6-logs socat UDP-RECVFROM:514,fork SYSTEM:"cat; echo \$SOCAT_PEERADDR >>$D/syslog-src" >/dev/null 2>&1 &
pass "router1 (tag router), runner (tag ci), db1 (tag db) and logs (tag syslog) are up"

# ---- routes ----

eventually 20 route_is router1 10.20.0.0/24 '.approved and .primary' || fail "router1 not approved and primary: $(cat "$D/api.json")"
eventually 15 reach runner "$BILLING" 5432 || fail "runner → billing-db 10.20.0.5:5432 through router1"
if reach runner "$BILLING" 22; then fail "runner → 10.20.0.5:22 open, want blocked"; fi
pass "runner → billing-db:5432 through router1, :22 blocked (routes)"

# ---- relay mesh: pairs across instances, kill the leader, kill c1 ----

if [ "$HAVE_MESH" = 1 ]; then
	DB1=$(ip_of db1)
	eventually 15 reach runner "$DB1" 22 || fail "runner → db1 over the relay"
	rn6 mesh server relay >/dev/null || true
	LP=$(leader_port)
	kill -9 "$(cat "$D/c${LP: -1}.pid")"
	T0=$SECONDS
	eventually 10 reach runner "$DB1" 22 || fail "runner → db1 not back 10 s after the leader (c${LP: -1}) died"
	pass "leader c${LP: -1} killed: runner ↔ db1 over the relay after $((SECONDS - T0)) s (mesh)"
	if [ "$LP" != 7071 ]; then
		kill -9 "$(cat "$D/c1.pid")"
		T0=$SECONDS
		eventually 10 reach runner "$DB1" 22 || fail "runner → db1 not back 10 s after c1 died"
		eventually 10 sh -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer $RELNET_API_TOKEN' $RELNET_API/v1/networks)\" = 200 ]" ||
			fail "the API is gone with one instance left"
		pass "c1 killed too: the agents reconnect through the survivor in $((SECONDS - T0)) s"
	fi
fi

# ---- LAN → mesh ----

HAVE_LAN=1
if ! "$RELNET" acl set -network lab -yes -f "$D/acl.json" >"$D/acl.out" 2>&1; then
	HAVE_LAN=0
	skip lan "streams A/F not landed (the ACL refuses src host:printer: $(head -c 200 "$D/acl.out"))"
fi
if [ "$HAVE_LAN" = 1 ]; then
	LOGS=$(ip_of logs)
	R1=$(ip_of router1)
	sent() { in_ns m6-prn sh -c "echo hello | nc -u -w 2 $LOGS 514" | grep -q hello; }
	eventually 15 sent || fail "printer → logs:514 through router1 (LAN → mesh)"
	grep -q "$R1" "$D/syslog-src" || fail "logs saw $(cat "$D/syslog-src"), want router1's mesh IP $R1 (SNAT)"
	if in_ns m6-prn nc -z -w 3 "$LOGS" 22; then fail "printer → logs:22 open"; fi
	if in_ns m6-str sh -c "echo hi | nc -u -w 2 $LOGS 514" | grep -q hi; then fail "the stranger (10.20.0.8) reaches logs:514"; fi
	pass "printer → logs:514 (seen as router1), :22 and the stranger blocked (lan)"
fi

# ---- split DNS ----

if [ "$HAVE_SPLIT" = 1 ]; then
	use_mesh_dns runner
	use_mesh_dns db1
	got() { [ "$(in_ns m6-run dig +short +time=2 +tries=1 git.corp.example.com @"$(ip_of runner)")" = "$GITCORP" ]; }
	eventually 15 got || fail "runner: git.corp.example.com does not resolve to $GITCORP through router1"
	if [ -n "$(in_ns m6-db1 dig +short +time=2 +tries=1 git.corp.example.com @"$(ip_of db1)" || true)" ]; then
		fail "db1 (no right to corp-dns:53) resolves git.corp.example.com"
	fi
	pass "split DNS: runner resolves git.corp.example.com through router1, db1 does not (splitdns)"
fi

# ---- exit node with DNS ----

up traveller "$KC" -exit-node router1 -dns auto
eventually 25 up_node traveller || fail "traveller did not come up"
seen=
got_ip() { seen=$(in_ns m6-trv nc -w 3 "$INET" 80 </dev/null 2>/dev/null | tr -d '\r\n'); [ "$seen" = 203.0.113.1 ]; }
eventually 20 got_ip || fail "traveller → Internet: the server saw '$seen', want router1's 203.0.113.1"
if [ -z "$(status_of traveller | jq -r '.agent.dns.server // empty')" ]; then
	skip exitdns "traveller has no resolver (status shows no dns)"
else
	use_mesh_dns traveller
	resolve() { [ "$(in_ns m6-trv dig +short +time=2 +tries=1 example.org)" = "$INET" ]; }
	eventually 10 resolve || fail "traveller: example.org through router1"
	q() { for i in $(seq 1 20); do in_ns m6-trv dig +short +time=1 +tries=1 "n$i-$RANDOM.example.org" >/dev/null || true; done; }
	leakcheck m6-trv 'udp port 53 or tcp port 53' q || fail "DNS leak: $(head -n 5 "$D/leak.txt")"
	pass "traveller's DNS goes through router1: 0 queries on its physical interface (exitdns)"
fi

# ---- IPv6 ----

if [ "$HAVE_IPV6" = 1 ]; then
	DB16=
	eventually 15 sh -c "[ -n \"\$($RELNET status -state-dir $D/st-db1 -json | jq -r '.agent.ip6 // empty')\" ]" ||
		fail "db1 has no mesh IPv6"
	DB16=$(ip6_of db1)
	eventually 10 in_ns m6-run ping -6 -c1 -W2 "$DB16" >/dev/null || fail "runner: ping6 db1 ($DB16)"
	in_ns m6-run nc -6 -z -w 3 "$DB16" 22 || fail "runner → [db1]:22 over IPv6"
	pass "runner → db1 over IPv6 inside the mesh ($DB16)"
	got6() { seen=$(in_ns m6-trv curl -6 --http0.9 -s -m 3 "http://[$INET6]/" | tr -d '\r\n[]'); [ "$seen" = 2001:0002:0113:0000:0000:0000:0000:0001 ] || [ "$seen" = 2001:2:113::1 ]; }
	eventually 15 got6 || fail "traveller → Internet over IPv6: the server saw '$seen', want router1 (NAT66)"
	pass "the exit node carries IPv6 too (NAT66) (ipv6)"
fi

# ---- groups refreshed without signing in again ----

in_ns m6-lap "$RELNET" up -login -network lab -name laptop -control "$RELNET_API" -insecure -accept-routes \
	-endpoint "$NET.7:51820" -state-dir "$D/st-laptop" -backend "$BACKEND" >"$D/laptop.log" 2>&1 &
browse_and_approve "$D/laptop.log"
eventually 20 up_node laptop || fail "laptop did not come up after the sign-in"
eventually 15 reach laptop "$BILLING" 5432 || fail "laptop → billing-db through idp:dba-team"
in_ns m6-ctl curl -sf -o /dev/null -d groups= http://127.0.0.1:9000/_groups || fail "oidctest: set groups"
[ "$(api GET /v1/users)" = 200 ] || fail "users list"
ALICE=$(jq -r '.data[] | select(.email == "alice@example.com") | .id' "$D/api.json")
if rn6 groups users refresh "$ALICE"; then
	lost() { unreachable laptop "$BILLING" 5432; }
	eventually 3 lost || fail "laptop still reaches billing-db after alice's refresh"
	disabled() { rn nodes list -network lab | grep -q 'laptop.*disabled (idp_group_removed)'; }
	eventually 5 disabled || fail "laptop not disabled (idp_group_removed): $(rn nodes list -network lab)"
	pass "alice out of dba-team at the IdP: users refresh cuts her laptop, disabled (groups)"
fi

# ---- management CLI ----

AKID=$(rn authkey list -network lab -json 2>/dev/null | jq -r '.[0].id // .data[0].id // empty' || true)
if [ -z "$AKID" ]; then
	skip cli "stream K not landed (relnet authkey list -json gave no key)"
elif rn6 cli authkey rotate -network lab "$AKID" -grace 0; then
	rn token create -description relnet-demo >/dev/null
	rn token list | grep -q relnet-demo || fail "relnet token list lacks relnet-demo"
	if "$RELNET" network rm lab </dev/null >"$D/rm.out" 2>&1; then fail "network rm without a terminal nor -yes succeeded"; fi
	down db1
	rn nodes rm -network lab db1 -yes >/dev/null
	pass "authkey rotate -grace 0, token list, nodes rm, network rm needs -yes (cli)"
fi

# ---- relnet down everywhere; leftovers in the namespaces ----

for n in $AGENTS; do [ ! -d "$D/st-$n" ] || down "$n"; done
sleep 1
"$RELNET" network rm lab -yes >/dev/null 2>&1 || true
for ns in $AGENT_NSS; do
	[ "$(in_ns "$ns" sysctl -n net.ipv4.ip_forward)" = "${FWD0[$ns]}" ] || fail "$ns: ip_forward not restored after down"
	[ "$(in_ns "$ns" sysctl -n net.ipv6.conf.all.forwarding)" = "${FWD60[$ns]}" ] || fail "$ns: IPv6 forwarding not restored"
	[ "$(in_ns "$ns" sysctl -n net.ipv6.conf.eth0.accept_ra)" = "${RA0[$ns]}" ] || fail "$ns: accept_ra (eth0) not restored"
	! in_ns "$ns" nft list tables 2>/dev/null | grep -q relnet || fail "$ns: nft table left after down"
	! in_ns "$ns" ip rule show | grep -q 51820 || fail "$ns: policy routing left after down"
	! in_ns "$ns" ip -6 rule show | grep -q 51820 || fail "$ns: IPv6 policy routing left after down"
done
[ "$(in_ns m6-r1 sysctl -n net.ipv6.conf.eth2.accept_ra)" = "${RA0[m6-r1-eth2]}" ] || fail "router1: accept_ra (eth2) not restored"
pass "relnet down: forwarding v4/v6, accept_ra, nft tables and policy routing gone"

if [ "${#SKIPPED[@]}" -gt 0 ]; then
	log "demo M6: partial, skipped: ${SKIPPED[*]}"
	exit 2
fi
log "demo M6: OK"

#!/usr/bin/env bash
# M7 demo: the version and OS of every agent
# with "update available" against a fake GitHub (and no request at all with
# -update-check=false), "managed by", two offices joined through the mesh
# (site-to-site, masqueraded by default and with the real source IP), the
# real LAN source towards the mesh, an exit node that keeps masquerading
# with -snat-subnet-routes=false, the MSS clamp of a bulk copy between the
# offices and an M6 agent that keeps working; on Linux network namespaces.
#
#   sudo scripts/demo-m7.sh          (Linux root with socat, python3, nft, jq, curl and
#                                     nc; from a Mac: scripts/dev-linux.sh demo-m7)
#
# Lab:
#   rn-m7br  10.97.0.0/24   m7-ctl .1 (control c1 on :7070, the "update check off" c2 on
#                           :7072, oidctest and the fake GitHub on its loopback; the "browser"
#                           runs here), m7-r1 .2 (r1), m7-r2 .3 (r2), m7-logs .4 (logs,
#                           tag syslog), m7-lap .5 (laptop, ana's, SSO), m7-db1 .6 (db1, an
#                           agent that says v0.6.0), m7-ci .7 (ci-runner, ana's auth key),
#                           m7-old .8 (old-logs: the agent of tag v0.6.0, M6, tag syslog);
#                           .254 = the root namespace (CLI).
#   rn-m7a   10.1.0.0/24    office A: r1 .1, m7-a1 .7 (a1), m7-prn .8 (the printer).
#   rn-m7b   10.2.0.0/24    office B: r2 .1, m7-b1 .5 (b1: 443, 22). b1 has no default
#                           route: what reaches it from elsewhere needs the "return route"
#                           of §0.4 (added by the demo, on b1, through r2).
#   rn-m7w   203.0.113.0/24 the Internet: r2 .1, m7-inet .10 (answers :80 with the address
#                           it sees).
# Both office LANs have MTU 1500 and drop ICMP "fragmentation needed"
# (SP3); the tunnel is 1280. Nothing outside the lab is touched; at the
# end every agent goes down and the namespaces are checked for leftovers
# (nft tables, ip route, ip rule, ip_forward) before they go.
#
# Sections: inventory, managedby, site, realip, exit, lansrc, mss, compat.
# One is skipped, named, only when the block it needs has not landed (a
# 501, "not implemented yet (M7)" or an M6 refusal of the ACL). Exit 0 =
# every section ran and held; 1 = an assertion failed; 2 = the demo cannot
# run here (not root, a tool missing) or a section was skipped. Rootless
# twin: go test ./internal/e2e -run TestDemoM7 -v.
#
# Env: RELNET_BIN (default bin/relnet), OIDCTEST_BIN (default
# bin/oidctest), RELNET_M6_BIN (the M6 agent) or RELNET_M6_SRC (its source
# tree; default: git archive of the tag v0.6.0, which dev-linux.sh does on
# the host because a worktree's .git does not resolve in Docker), BACKEND (default userspace), DEMO_DIR (default /tmp/relnet-demo-m7),
# BULK_MB (default 200), KEEP=1 (leave the lab up).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RELNET=${RELNET_BIN:-$ROOT/bin/relnet}
OIDCTEST=${OIDCTEST_BIN:-$(dirname "$RELNET")/oidctest}
D=${DEMO_DIR:-/tmp/relnet-demo-m7}
BACKEND=${BACKEND:-userspace}
BULK_MB=${BULK_MB:-200}
BR=rn-m7br
ABR=rn-m7a
BBR=rn-m7b
WBR=rn-m7w
NET=10.97.0
NSS="m7-ctl m7-r1 m7-r2 m7-logs m7-lap m7-db1 m7-ci m7-old m7-a1 m7-prn m7-b1 m7-inet"
AGENT_NSS="m7-r1 m7-r2 m7-logs m7-lap m7-db1 m7-ci m7-old"
AGENTS="r1 r2 logs laptop db1 ci-runner old-logs"
PUBLIC=http://127.0.0.1:7070 # loopback: http only there with -oidc-insecure
FW_COMMENT=relnet-demo-m7
A1=10.1.0.7
PRINTER=10.1.0.8
B1=10.2.0.5
R1LAN=10.1.0.1
R2LAN=10.2.0.1
INET=203.0.113.10
R2WAN=203.0.113.1
GH_PORT=7080
GH_URL=http://127.0.0.1:$GH_PORT/repos/x/relnet/releases/latest
export RELNET_API=http://$NET.1:7070

log() { printf '%s\n' "$*" >&2; }
fail() { log "FAIL $*"; exit 1; }
unavailable() { log "demo unavailable: $*"; exit 2; }
pass() { log "ok   $*"; }
SKIPPED=()
# SKIP_OK: sections that may be skipped without failing the demo (CI: compat,
# which needs an old tag that a clone may not have).
skip() {
	log "SKIP $*"
	case " ${SKIP_OK:-} " in *" $1 "*) ;; *) SKIPPED+=("$1") ;; esac
}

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
	m7-ctl) echo "$NET.1" ;; m7-r1) echo "$NET.2" ;; m7-r2) echo "$NET.3" ;; m7-logs) echo "$NET.4" ;;
	m7-lap) echo "$NET.5" ;; m7-db1) echo "$NET.6" ;; m7-ci) echo "$NET.7" ;; m7-old) echo "$NET.8" ;;
	*) fail "unknown namespace $1" ;;
	esac
}

node_ns() {
	case $1 in
	r1) echo m7-r1 ;; r2) echo m7-r2 ;; logs) echo m7-logs ;; laptop) echo m7-lap ;; db1) echo m7-db1 ;;
	ci-runner) echo m7-ci ;; old-logs) echo m7-old ;; *) fail "unknown node $1" ;;
	esac
}

# ---- lab ----

lab_down() {
	local ns pids b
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
	for b in "$BR" "$ABR" "$BBR" "$WBR"; do ip link del "$b" 2>/dev/null || true; done
	if command -v iptables >/dev/null 2>&1; then
		for b in "$BR" "$ABR" "$BBR" "$WBR"; do
			while iptables -D FORWARD -i "$b" -o "$b" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null; do :; done
		done
	fi
}

# veth NS BRIDGE IFNAME ADDR/LEN...: a link of NS on BRIDGE (MTU 1500).
veth() {
	local ns=$1 br=$2 ifn=$3 host a
	shift 3
	host=${br#rn-}-${ns#m7-}
	ip link add "$host" type veth peer name "$ifn" netns "$ns"
	ip link set "$host" mtu 1500 master "$br" up
	for a in "$@"; do ip -n "$ns" addr add "$a" dev "$ifn"; done
	ip -n "$ns" link set "$ifn" mtu 1500 up
}

# no_fragneeded NS: the host drops ICMP "fragmentation needed" (SP3), in a
# table of its own (not relnet's: the leftovers check looks for those).
no_fragneeded() {
	in_ns "$1" nft -f - <<-'EOF'
		table inet m7lab {
			chain in { type filter hook input priority 0; icmp type destination-unreachable icmp code frag-needed drop; }
		}
	EOF
}

lab_up() {
	lab_down
	local b ns
	for b in "$BR" "$ABR" "$BBR" "$WBR"; do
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
	for ns in m7-ctl $AGENT_NSS; do veth "$ns" "$BR" eth0 "$(ns_ip "$ns")/24"; done
	veth m7-r1 "$ABR" eth1 "$R1LAN/24"
	veth m7-a1 "$ABR" eth0 "$A1/24"
	veth m7-prn "$ABR" eth0 "$PRINTER/24"
	for ns in m7-a1 m7-prn; do ip -n "$ns" route add default via "$R1LAN"; done
	veth m7-r2 "$BBR" eth1 "$R2LAN/24"
	veth m7-b1 "$BBR" eth0 "$B1/24"
	veth m7-r2 "$WBR" eth2 "$R2WAN/24"
	veth m7-inet "$WBR" eth0 "$INET/24"
	ip -n m7-r2 route add default via "$INET" dev eth2
	for ns in m7-a1 m7-prn m7-b1; do no_fragneeded "$ns"; done
}

# leftovers lists what the demo must not leave behind (after lab_down).
leftovers() {
	local ns b
	for ns in $NSS; do
		[ ! -e "/etc/netns/$ns" ] || echo "/etc/netns/$ns"
		! ip netns list 2>/dev/null | grep -qw "$ns" || echo "netns $ns"
	done
	for b in "$BR" "$ABR" "$BBR" "$WBR"; do ! ip link show "$b" >/dev/null 2>&1 || echo "bridge $b"; done
}

cleanup() {
	local rc=$?
	if [ "$rc" -eq 1 ]; then
		local f
		for f in "$D"/*.log; do
			[ -e "$f" ] || continue
			log "---- $f"
			tail -n 60 "$f" >&2 || true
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

# rn7 SECTION ARGS...: an M7 command (output in $D/rn7.out); returns 1
# (and skips SECTION) while its stream has not landed, fails the demo on
# any other error.
rn7() {
	local section=$1 rc=0
	shift
	"$RELNET" "$@" >"$D/rn7.out" 2>&1 || rc=$?
	if grep -q 'not implemented yet (M7)\|not_implemented' "$D/rn7.out"; then
		skip "$section" "relnet $*: $(head -c 200 "$D/rn7.out")"
		return 1
	fi
	[ "$rc" -eq 0 ] || fail "relnet $*: $(cat "$D/rn7.out")"
}

# api METHOD PATH [BODY]: raw call to c1; prints the HTTP status, the body
# goes to $D/api.json.
api() {
	local args=(-s -o "$D/api.json" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $RELNET_API_TOKEN")
	[ $# -lt 3 ] || args+=(-H 'Content-Type: application/json' --data "$3")
	curl "${args[@]}" "$RELNET_API$2" || true
}

status_of() { "$RELNET" status -state-dir "$D/st-$1" -json 2>/dev/null || true; }
ip_of() { status_of "$1" | jq -r '.agent.ip // empty'; }
up_node() { [ -n "$(ip_of "$1")" ]; }
node_json() { rn nodes get -network lab "$1" -json; }

# up NAME AUTHKEY [FLAGS...]: relnet up (the binary in $BIN, default
# RELNET) in the node's namespace.
up() {
	local name=$1 key=$2 ns
	shift 2
	ns=$(node_ns "$name")
	RELNET_AUTH_KEY=$key in_ns "$ns" "${BIN:-$RELNET}" up -control "$RELNET_API" -name "$name" -insecure \
		-endpoint "$(ns_ip "$ns"):51820" -state-dir "$D/st-$name" -backend "$BACKEND" "$@" >>"$D/$name.log" 2>&1 &
}

down() { in_ns "$(node_ns "$1")" "$RELNET" down -state-dir "$D/st-$1" >/dev/null 2>&1 || true; }

# restart NAME AUTHKEY [FLAGS...]: down and up again with other flags (same
# state directory: same node).
restart() {
	local name=$1
	down "$name"
	eventually 10 sh -c "! ip netns pids $(node_ns "$name") | grep -q ." || true
	up "$@"
	eventually 25 up_node "$name" || fail "$name did not come back: $(tail -n 5 "$D/$name.log")"
}

# srv NS PROTO PORT: a server that answers "ok" and records who it saw in
# $D/src-NS-PORT (one source per line).
srv() {
	local ns=$1 proto=$2 port=$3 f=$D/src-$1-$3
	: >"$f"
	if [ "$proto" = udp ]; then
		# shellcheck disable=SC2016 # expanded by socat's shell
		in_ns "$ns" socat UDP-RECVFROM:"$port",fork SYSTEM:"cat >/dev/null; echo ok; echo \$SOCAT_PEERADDR >>$f" >/dev/null 2>&1 &
	else
		# shellcheck disable=SC2016
		in_ns "$ns" socat TCP-LISTEN:"$port",fork,reuseaddr SYSTEM:"echo \$SOCAT_PEERADDR >>$f; echo ok" >/dev/null 2>&1 &
	fi
}
last_src() { tail -n 1 "$D/src-$1-$2" 2>/dev/null || true; }
saw_src() { grep -qx "$3" "$D/src-$1-$2" 2>/dev/null; }

# tcp NS IP PORT: a TCP connection from NS that gets the server's "ok".
tcp() { [ "$(in_ns "$1" nc -w 3 "$2" "$3" </dev/null 2>/dev/null | tr -d '\r\n')" = ok ]; }
no_tcp() { ! in_ns "$1" nc -z -w 3 "$2" "$3" >/dev/null 2>&1; }
udp() { in_ns "$1" sh -c "echo hola | nc -u -w 2 $2 $3" >/dev/null 2>&1 || true; }

# browse URL: the "browser" in m7-ctl (oidctest signs in at once as -user).
browse() { in_ns m7-ctl curl -sS -L -c "$D/cookies-login" -b "$D/cookies-login" -o "$D/browse.html" -w '%{http_code}' "$1"; }

# browse_and_approve LOG: as in demo-m6.sh (relnet up -login).
browse_and_approve() {
	local url code form action csrf status jar=$D/cookies
	eventually 15 grep -qs '/v1/auth/oidc/start' "$1" || fail "relnet up -login printed no sign-in URL ($1)"
	url=$(grep -o 'http[^ ]*/v1/auth/oidc/start[^ ]*' "$1" | tail -n 1)
	code=$(grep -io 'code[^A-Za-z0-9]*[A-Z0-9]\{6\}\b' "$1" | tail -n 1 | grep -o '[A-Z0-9]\{6\}$' || true)
	[ -n "$code" ] || fail "relnet up -login printed no 6-character code: $(cat "$1")"
	in_ns m7-ctl curl -sS -L -c "$jar" -b "$jar" -o "$D/confirm.html" "$url" || fail "browser: $url"
	grep -q "$code" "$D/confirm.html" || fail "the confirmation page does not show the code $code: $(head -c 600 "$D/confirm.html")"
	form=$(tr '\n' ' ' <"$D/confirm.html" | grep -o '<form[^>]*/approve"[^>]*>.*' | sed 's#</form>.*##')
	action=$(printf '%s' "$form" | grep -o 'action="[^"]*"' | head -n 1 | sed 's/^action="//; s/"$//')
	csrf=$(printf '%s' "$form" | grep -o '<input[^>]*name="csrf"[^>]*>' | grep -o 'value="[^"]*"' | sed 's/^value="//; s/"$//')
	[ -n "$action" ] && [ -n "$csrf" ] || fail "no approve form with a csrf field on the confirmation page"
	case $action in http*) ;; *) action=$PUBLIC$action ;; esac
	status=$(in_ns m7-ctl curl -sS -c "$jar" -b "$jar" -o "$D/approved.html" -w '%{http_code}' --data-urlencode "csrf=$csrf" "$action")
	[ "$status" = 200 ] || fail "approve: $status $(cat "$D/approved.html")"
}

# gh_requests: requests that reached the fake GitHub so far.
gh_requests() { grep -c 'GET /repos/' "$D/gh.log" 2>/dev/null || true; }

# build_version VERSION SRC OUT: relnet built from SRC (a directory) with
# -X main.version=VERSION.
build_version() {
	(cd "$2" && CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$1" -o "$3" ./cmd/relnet)
}

# ---- preflight ----

[ "$(id -u)" -eq 0 ] || unavailable "run as root (Linux), or scripts/dev-linux.sh demo-m7 from a Mac"
for t in ip nc jq curl awk socat nft python3 timeout git sysctl; do
	command -v "$t" >/dev/null 2>&1 || unavailable "missing tool: $t"
done
command -v go >/dev/null 2>&1 || unavailable "missing tool: go (db1 and old-logs are built from source)"
(cd "$ROOT" && go build -o "$RELNET" ./cmd/relnet && go build -o "$OIDCTEST" ./internal/oidc/oidctest/cmd)
[ -x "$RELNET" ] || unavailable "no relnet binary at $RELNET"
[ -x "$OIDCTEST" ] || unavailable "no oidctest binary at $OIDCTEST"

trap cleanup EXIT
lab_up
rm -rf "$D"
mkdir -p "$D"
chmod 700 "$D"

# db1: this source tree saying v0.6.0 (an older M7-capable agent: it
# reports its version). old-logs: the agent of tag v0.6.0 (M6, no lan_src).
RELNET_V060=$D/relnet-v0.6.0-claim
build_version v0.6.0 "$ROOT" "$RELNET_V060" || unavailable "cannot build relnet with -X main.version=v0.6.0"
RELNET_M6=${RELNET_M6_BIN:-}
if [ -n "$RELNET_M6" ]; then
	:
elif [ -n "${RELNET_M6_SRC:-}" ]; then
	if build_version v0.6.0 "$RELNET_M6_SRC" "$D/relnet-m6" >"$D/build-m6.log" 2>&1; then
		RELNET_M6=$D/relnet-m6
	fi
elif git -C "$ROOT" rev-parse -q --verify 'refs/tags/v0.6.0^{commit}' >/dev/null 2>&1; then
	mkdir -p "$D/src-m6"
	git -C "$ROOT" archive v0.6.0 | tar -x -C "$D/src-m6"
	if build_version v0.6.0 "$D/src-m6" "$D/relnet-m6" >"$D/build-m6.log" 2>&1; then
		RELNET_M6=$D/relnet-m6
	fi
fi

declare -A FWD0
for ns in $AGENT_NSS; do FWD0[$ns]=$(in_ns "$ns" sysctl -n net.ipv4.ip_forward); done

# ---- the fake GitHub, oidctest, the control ----

mkdir -p "$D/gh/repos/x/relnet/releases"
printf '{"tag_name": "v0.7.0", "html_url": "http://127.0.0.1:%s/x/relnet/releases/tag/v0.7.0", "draft": false, "prerelease": false}\n' \
	"$GH_PORT" >"$D/gh/repos/x/relnet/releases/latest"
in_ns m7-ctl python3 -m http.server "$GH_PORT" --bind 127.0.0.1 --directory "$D/gh" >"$D/gh.log" 2>&1 &
eventually 10 in_ns m7-ctl curl -sf -o /dev/null "$GH_URL" || fail "the fake GitHub did not start: $(cat "$D/gh.log")"
GH0=$(gh_requests)

printf 'secret\n' >"$D/oidc-secret"
in_ns m7-ctl "$OIDCTEST" -listen 127.0.0.1:9000 -user ana@example.com >"$D/idp.log" 2>&1 &
eventually 10 in_ns m7-ctl curl -sf -o /dev/null http://127.0.0.1:9000/.well-known/openid-configuration ||
	fail "oidctest did not start"

# ctl ID PORT [FLAGS...]: one `relnet control` on SQLite in m7-ctl.
ctl() {
	local id=$1 port=$2
	shift 2
	in_ns m7-ctl "$RELNET" control -listen "0.0.0.0:$port" -db "$D/$id.db" -secret-key-file "$D/$id.key" \
		-stun-listen "" -inactivity 1h -public-url "http://127.0.0.1:$port" \
		-oidc-issuer http://127.0.0.1:9000 -oidc-insecure -oidc-client-id relnet \
		-oidc-client-secret-file "$D/oidc-secret" -oidc-admin ana@example.com "$@" 2>"$D/$id.log" &
}
ctl c1 7070 -update-check-url "$GH_URL"
eventually 15 test -s "$D/c1.admin-token" || fail "c1 printed no admin token: $(cat "$D/c1.log")"
RELNET_API_TOKEN=$(cat "$D/c1.admin-token")
export RELNET_API_TOKEN

# ---- network and ACL ----

rn network create lab -policy grants >/dev/null
cat >"$D/acl.json" <<-'EOF'
	{"hosts": {"host:oficina-a": "10.1.0.0/24", "host:oficina-b": "10.2.0.0/24", "host:printer": "10.1.0.8/32"},
	 "members": ["user:ana@example.com"],
	 "tag_owners": {"tag:router": [], "tag:syslog": [], "tag:db": [], "tag:ci": [], "tag:laptop": ["user:ana@example.com"]},
	 "auto_approvers": {"routes": {"10.0.0.0/8": ["tag:router"]}, "exit_node": ["tag:router"]},
	 "rules": [{"id": "site", "src": ["host:oficina-a"], "dst": ["host:oficina-b"], "ports": [443, 9]},
	           {"id": "printer", "src": ["host:printer"], "dst": ["tag:syslog"], "ports": [514]},
	           {"id": "laptop", "src": ["tag:laptop"], "dst": ["host:oficina-b", "autogroup:internet"], "all_ports": true}]}
EOF
# Before the routers are up and approved, the rules with LAN sources and
# destinations are invalid (lan_src_unroutable; "only reaches nodes").
jq '.rules |= map(select(.id == "laptop"))' "$D/acl.json" >"$D/acl-base.json"
rn acl set -network lab -yes -f "$D/acl-base.json" >/dev/null

# ---- inventory: managed by (ana's auth key and laptop) ----

# relnet login of ana (as the panel would do it): the CLI in m7-ctl, its
# loopback redirect reached by the "browser" there.
mkdir -p "$D/ana"
HOME=$D/ana XDG_CONFIG_HOME=$D/ana in_ns m7-ctl env -u RELNET_API_TOKEN "$RELNET" login -no-browser -api "$RELNET_API" \
	>"$D/login.log" 2>&1 &
LOGIN_PID=$!
eventually 10 grep -qs '/v1/auth/oidc/start' "$D/login.log" || fail "relnet login printed no URL: $(cat "$D/login.log")"
[ "$(browse "$(grep -o 'http[^ ]*/v1/auth/oidc/start[^ ]*' "$D/login.log" | tail -n 1)")" = 200 ] ||
	fail "ana's sign-in: $(cat "$D/browse.html")"
wait "$LOGIN_PID" || fail "relnet login: $(cat "$D/login.log")"
as_ana() { HOME=$D/ana XDG_CONFIG_HOME=$D/ana env -u RELNET_API_TOKEN "$RELNET" "$@"; }
KCI=$(as_ana authkey create -network lab -reusable -tags ci -ttl 1h) || fail "ana: authkey create"

KR=$(rn authkey create -network lab -reusable -tags router -ttl 1h)
KS=$(rn authkey create -network lab -reusable -tags syslog -ttl 1h)
KD=$(rn authkey create -network lab -reusable -tags db -ttl 1h)

# ---- the offices and the Internet ----

srv m7-b1 tcp 443
srv m7-b1 tcp 22
srv m7-a1 tcp 22
# :9 discards and counts (the scp of §0.7).
in_ns m7-b1 socat TCP-LISTEN:9,fork,reuseaddr SYSTEM:"wc -c >>$D/bulk-b1" >/dev/null 2>&1 &
# shellcheck disable=SC2016 # expanded by socat's shell
in_ns m7-inet socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR' >/dev/null 2>&1 &

# The routers publish their office address (10.x.0.1) as a candidate
# endpoint too, inside the prefix they route: a peer that installs that
# route through that same router drops the endpoint and keeps the route
# (translate), so no is needed.
up r1 "$KR" -advertise-routes 10.1.0.0/24 -lan-ingress 10.1.0.0/24
up r2 "$KR" -advertise-routes 10.2.0.0/24 -advertise-exit-node
up logs "$KS"
up ci-runner "$KCI"
BIN=$RELNET_V060 up db1 "$KD"
in_ns m7-lap "$RELNET" up -login -network lab -name laptop -tags laptop -control "$RELNET_API" -insecure \
	-accept-routes -endpoint "$NET.5:51820" -state-dir "$D/st-laptop" -backend "$BACKEND" >"$D/laptop.log" 2>&1 &
browse_and_approve "$D/laptop.log"
for n in r1 r2 logs ci-runner db1 laptop; do eventually 25 up_node "$n" || fail "$n did not come up: $(tail -n 5 "$D/$n.log")"; done
srv m7-logs udp 514
pass "r1, r2 (routers), logs, ci-runner (ana's key), db1 (v0.6.0) and laptop (ana, SSO) are up"

route_is() {
	[ "$(api GET /v1/networks/lab/routes)" = 200 ] &&
		jq -e --arg n "$1" --arg p "$2" ".data[] | select(.node == \$n and .prefix == \$p) | .approved and .primary" "$D/api.json" >/dev/null
}
eventually 20 route_is r1 10.1.0.0/24 || fail "r1's 10.1.0.0/24 not approved and primary: $(cat "$D/api.json")"
eventually 20 route_is r2 10.2.0.0/24 || fail "r2's 10.2.0.0/24 not approved and primary: $(cat "$D/api.json")"
netmap() { curl -s -H "Authorization: Bearer $(jq -r .node_key "$D/st-$1/state.json")" "$RELNET_API/v1/self/netmap"; }
eventually 20 tcp m7-lap "$B1" 443 || fail "laptop → b1:443 through r2 (masqueraded, M5): $(status_of laptop | jq -c '.agent.routes // empty'); peers $(netmap laptop | jq -c '[.peers[] | {name, endpoints, routes}]')"
[ "$(last_src m7-b1 443)" = "$R2LAN" ] || fail "b1 saw $(last_src m7-b1 443) from the laptop, want r2's LAN IP $R2LAN (masquerade)"

# ---- inventory (§0.1) ----

HAVE_INV=1
if [ "$(api GET /v1/server/release)" = 501 ]; then
	HAVE_INV=0
	skip inventory "stream I not landed (GET /v1/server/release: $(head -c 200 "$D/api.json"))"
fi
if [ "$HAVE_INV" = 1 ]; then
	released() { [ "$(api GET /v1/server/release)" = 200 ] && jq -e '.enabled and .latest == "v0.7.0"' "$D/api.json" >/dev/null; }
	eventually 20 released || fail "GET /v1/server/release never saw v0.7.0: $(cat "$D/api.json")"
	[ "$(gh_requests)" -gt "$GH0" ] || fail "the release is known without asking the fake GitHub"
	rn nodes list -network lab >"$D/nodes.txt"
	head -n 1 "$D/nodes.txt" | grep -q 'VERSION.*OS.*MANAGED BY.*KEY EXPIRES' || fail "nodes list header: $(head -n 1 "$D/nodes.txt")"
	marked() { rn nodes list -network lab | grep -q 'db1.*v0\.6\.0.*update available'; }
	eventually 15 marked || fail "db1 not marked update available: $(rn nodes list -network lab)"
	node_json r1 | jq -e '.agent_version | startswith("dev")' >/dev/null || fail "r1's agent_version: $(node_json r1)"
	node_json r1 | jq -e '.update_available == false' >/dev/null || fail "a dev agent is marked update available"
	node_json r1 | jq -e '.os | startswith("linux/")' >/dev/null || fail "r1's os: $(node_json r1)"
	# -update-check=false (with a URL): no request at all, measured.
	before=$(gh_requests)
	ctl c2 7072 -update-check-url "$GH_URL" -update-check=false
	eventually 15 test -s "$D/c2.admin-token" || fail "c2 printed no admin token: $(cat "$D/c2.log")"
	T2=$(cat "$D/c2.admin-token")
	sleep 5
	r2out=$(curl -s -H "Authorization: Bearer $T2" "http://$NET.1:7072/v1/server/release")
	jq -e '.enabled == false and (.error | test("disabled"))' <<<"$r2out" >/dev/null || fail "c2 release: $r2out"
	[ "$(gh_requests)" = "$before" ] || fail "c2 with -update-check=false asked the fake GitHub ($before → $(gh_requests))"
	pass "nodes list shows VERSION OS MANAGED BY KEY EXPIRES, db1 v0.6.0 update available, dev not, -update-check=false asks nothing (inventory)"
fi

# ---- managed by (§0.2) ----

if [ "$HAVE_INV" = 0 ]; then
	skip managedby "stream I not landed"
else
	managed() { [ "$(node_json "$1" | jq -r '.managed_by // "null"')" = "$2" ]; }
	if ! eventually 10 managed ci-runner user:ana@example.com; then
		skip managedby "ci-runner managed_by $(node_json ci-runner | jq -c .managed_by), want user:ana@example.com (I3?)"
	else
		managed laptop user:ana@example.com || fail "laptop (SSO) managed_by: $(node_json laptop | jq -c .managed_by)"
		node_json logs | jq -e '.managed_by | startswith("token:")' >/dev/null || fail "logs (admin token's key) managed_by: $(node_json logs | jq -c .managed_by)"
		pass "ci-runner and laptop managed by user:ana@example.com, logs by token:<id> (managedby)"
	fi
fi

# ---- site-to-site with masquerade (§0.3) ----

HAVE_SITE=1
if ! "$RELNET" acl set -network lab -yes -f "$D/acl.json" >"$D/acl.out" 2>&1; then
	HAVE_SITE=0
	skip site "stream A not landed (the ACL with a site-to-site rule was refused: $(head -c 300 "$D/acl.out"))"
	jq '.rules |= map(select(.id != "site"))' "$D/acl.json" >"$D/acl-nosite.json"
	rn acl set -network lab -yes -f "$D/acl-nosite.json" >/dev/null
fi
if [ "$HAVE_SITE" = 1 ]; then
	eventually 20 tcp m7-a1 "$B1" 443 || fail "a1 → b1:443 (site-to-site, masqueraded)"
	no_tcp m7-a1 "$B1" 22 || fail "a1 → b1:22 open, want blocked"
	no_tcp m7-b1 "$A1" 22 || fail "b1 → a1:22 open (no rule in that direction)"
	[ "$(last_src m7-b1 443)" = "$R2LAN" ] || fail "b1 saw $(last_src m7-b1 443), want r2's LAN IP $R2LAN"
	pass "a1 → b1:443 through r1 and r2 (b1 sees r2's LAN IP); :22 and b1 → a1 blocked (site)"
fi

# ---- real source IP (§0.4) and the exit node (§0.6) ----

LAP=$(ip_of laptop)
restart r2 "$KR" -advertise-routes 10.2.0.0/24 -advertise-exit-node -snat-subnet-routes=false
# check_return WANT: relnet routes check-return on r2 (in its namespace, as
# root: it pings from r2's mesh IP); WANT is its exit code (0 = OK, 1 = no
# route back); the output goes to $D/rn7.out.
check_return() {
	local rc=0
	in_ns m7-r2 "$RELNET" routes check-return -state-dir "$D/st-r2" "$B1" >"$D/rn7.out" 2>&1 || rc=$?
	[ "$rc" -eq "$1" ] || fail "relnet routes check-return $B1 on r2 exited $rc, want $1: $(cat "$D/rn7.out")"
}
has_mesh_ip() { in_ns m7-r2 ip -4 -o addr show | grep -q " $(ip_of r2)/"; }
eventually 15 has_mesh_ip || fail "r2's mesh IP $(ip_of r2) never on its interface"
# b1 has no route back yet.
check_return 1
! grep -q '^OK' "$D/rn7.out" || fail "check-return said OK without the return route on office B"
grep -q "100.64.0.0/10 via $R2LAN" "$D/rn7.out" || fail "check-return does not say which route is missing: $(cat "$D/rn7.out")"
CHECKED=1
# The return route of office B (Tailscale asks the same): through r2.
in_ns m7-b1 ip route add 10.1.0.0/24 via "$R2LAN"
in_ns m7-b1 ip route add 100.64.0.0/10 via "$R2LAN"
check_return 0
grep -q '^OK' "$D/rn7.out" || fail "check-return with the return route: $(cat "$D/rn7.out")"
# NodeRoutes.snat (the node, not each Route: A3) says r2 keeps the source.
route_snat() { node_json r2 >"$D/api.json" && jq -e '.routes.snat == false' "$D/api.json" >/dev/null; }
eventually 20 tcp m7-lap "$B1" 443 || fail "laptop → b1:443 (rule laptop → host:oficina-b)"
if ! eventually 10 route_snat; then
	skip realip "routes list: r2's snat is not false (A3 not landed?): $(head -c 300 "$D/api.json")"
elif ! saw_src m7-b1 443 "$LAP"; then
	skip realip "b1 saw $(last_src m7-b1 443), want the laptop's mesh IP $LAP (F1 not landed?)"
elif [ "${CHECKED:-}" = 1 ]; then
	pass "r2 -snat-subnet-routes=false: b1 sees the laptop's $LAP; check-return names 100.64.0.0/10, then OK (realip)"
fi

up_exit() {
	down laptop
	in_ns m7-lap "$RELNET" up -control "$RELNET_API" -insecure -accept-routes -exit-node r2 \
		-endpoint "$NET.5:51820" -state-dir "$D/st-laptop" -backend "$BACKEND" >>"$D/laptop.log" 2>&1 &
	eventually 25 up_node laptop
}
up_exit || fail "laptop did not come back with -exit-node r2"
got_ip() { seen=$(in_ns m7-lap nc -w 3 "$INET" 80 </dev/null 2>/dev/null | tr -d '\r\n'); [ "$seen" = "$R2WAN" ]; }
seen=
# No grep -q after nft: it stops reading, nft dies of SIGPIPE and pipefail
# makes a match a failure.
split_nat() { in_ns m7-r2 nft list ruleset 2>/dev/null | grep 'daddr != @routes' >/dev/null; }
if ! eventually 10 split_nat; then
	# Before F1 -snat-subnet-routes=false is M5's -snat=false: no masquerade
	# at all, the exit too (H6).
	fail "r2 has no split masquerade (ip daddr != @routes) in nft: $(in_ns m7-r2 nft list ruleset 2>&1 | grep -A14 'table ip relnet_nat' | tr '\n' ' ')"
else
	eventually 20 got_ip || fail "laptop → Internet through r2 (-snat-subnet-routes=false): the server saw '$seen', want $R2WAN"
	pass "r2 with -snat-subnet-routes=false is still a masquerading exit node (exit)"
fi

# ---- LAN → mesh with the real source (§0.5) and an M6 node (compat) ----

if [ -n "$RELNET_M6" ]; then
	BIN=$RELNET_M6 up old-logs "$KS"
	eventually 25 up_node old-logs || fail "old-logs (v0.6.0) did not come up: $(tail -n 5 "$D/old-logs.log")"
	srv m7-old udp 514
else
	skip compat "no M6 agent: set RELNET_M6_BIN or run from a clone with the v0.6.0 tag ($(head -c 200 "$D/build-m6.log" 2>/dev/null || echo 'git archive v0.6.0 unavailable'))"
fi
restart r1 "$KR" -advertise-routes 10.1.0.0/24 -lan-ingress 10.1.0.0/24 -snat-subnet-routes=false
LOGS=$(ip_of logs)
R1=$(ip_of r1)
printer_logs() { udp m7-prn "$LOGS" 514; saw_src m7-logs 514 "$PRINTER"; }
if ! eventually 20 printer_logs; then
	if [ "$(last_src m7-logs 514)" = "$R1" ]; then
		skip lansrc "logs sees the printer as r1 $R1 with -snat-subnet-routes=false (A2/F2 keep_src not landed?)"
	else
		fail "printer → logs:514: logs saw '$(last_src m7-logs 514)', want $PRINTER"
	fi
else
	pass "r1 -snat-subnet-routes=false: logs sees the printer as $PRINTER (lansrc)"
fi
if [ -n "$RELNET_M6" ]; then
	OLD=$(ip_of old-logs)
	old_seen() { udp m7-prn "$OLD" 514; saw_src m7-old 514 "$R1"; }
	eventually 20 old_seen || fail "printer → old-logs (M6): saw '$(last_src m7-old 514)', want r1's $R1 (SNAT, M6)"
	pass "the M6 agent old-logs still gets the printer, as r1 $R1 (compat)"
fi

# ---- site-to-site with the real source and the MSS clamp (§0.3-§0.4, §0.7) ----

if [ "$HAVE_SITE" = 1 ]; then
	eventually 20 tcp m7-a1 "$B1" 443 || fail "a1 → b1:443 with both routers keeping the source"
	if saw_src m7-b1 443 "$A1"; then
		pass "both routers with -snat-subnet-routes=false: b1 sees a1's $A1 (realip site)"
	else
		skip realip "b1 saw $(last_src m7-b1 443), want a1's $A1 (A2/F3 keep_src site-to-site not landed?)"
	fi
	: >"$D/bulk-b1"
	if ! in_ns m7-r1 nft list ruleset 2>/dev/null | grep maxseg >/dev/null; then
		skip mss "r1 has no MSS clamp in nft (F3 not landed?)"
	elif in_ns m7-a1 sh -c "head -c $((BULK_MB << 20)) /dev/zero | timeout 120 nc -N -w 10 $B1 9" >/dev/null 2>&1 &&
		eventually 10 sh -c "[ \"\$(awk '{s+=\$1} END {print s+0}' $D/bulk-b1)\" -ge $((BULK_MB << 20)) ]"; then
		pass "$BULK_MB MB from a1 to b1 across MTU 1500 → 1280 → 1500 without ICMP frag-needed (mss)"
	else
		fail "$BULK_MB MB a1 → b1 stalled or failed: b1 got $(awk '{s+=$1} END {print s+0}' "$D/bulk-b1") bytes (MSS clamp)"
	fi
else
	skip mss "no site-to-site (stream A)"
fi

# ---- relnet down everywhere; leftovers in the namespaces ----

for n in $AGENTS; do [ ! -d "$D/st-$n" ] || down "$n"; done
sleep 1
for ns in $AGENT_NSS; do
	[ "$(in_ns "$ns" sysctl -n net.ipv4.ip_forward)" = "${FWD0[$ns]}" ] || fail "$ns: ip_forward not restored after down"
	! in_ns "$ns" nft list tables 2>/dev/null | grep -q relnet || fail "$ns: nft table left after down"
	! in_ns "$ns" ip rule show | grep -q 51820 || fail "$ns: policy routing left after down"
	! in_ns "$ns" ip route show | grep -q 'relnet\|wg\|tun' || fail "$ns: a route through the mesh left after down: $(in_ns "$ns" ip route show)"
done
pass "relnet down: forwarding, nft tables, routes and policy routing gone"

if [ "${#SKIPPED[@]}" -gt 0 ]; then
	log "demo M7: partial, skipped: ${SKIPPED[*]}"
	exit 2
fi
log "demo M7: OK"

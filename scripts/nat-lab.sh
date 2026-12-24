#!/usr/bin/env bash
# Root NAT lab of relnet M3: nodes behind real Linux NAT
# routers (iptables, P15) in network namespaces.
#
#   sudo scripts/nat-lab.sh up               create the lab (NAT_A..NAT_D pick each router's NAT)
#   sudo scripts/nat-lab.sh down             kill what runs in it, remove it, check nothing is left
#   sudo scripts/nat-lab.sh set-nat R MODE   R = a|b|c|d, MODE = pr|sym|block (conntrack flushed)
#   sudo scripts/nat-lab.sh run              full M3 check with relnet (below), then down
#   sudo scripts/nat-lab.sh selftest         lab plumbing only, no relnet needed, then down
#   sudo scripts/nat-lab.sh status           show namespaces and NAT rules
#
# From a Mac: scripts/dev-linux.sh nat (run) or
# scripts/dev-linux.sh scripts/nat-lab.sh selftest.
#
# Topology (198.51.100.0/24 = "internet", bridge rn-inet in ns-inet):
#
#   ns-natctl 198.51.100.1            control + relay (:7070) + STUN (:3478)
#   rt-a .10 ─ 10.1.0.0/24 ─ ns-a 10.1.0.2   NAT_A (default pr)
#   rt-b .20 ─ 10.2.0.0/24 ─ ns-b 10.2.0.2   NAT_B (default pr)
#   rt-c .30 ─ 10.3.0.0/24 ─ ns-c 10.3.0.2   NAT_C (default sym)
#   rt-d .40 ─ 10.4.0.0/24 ─ ns-d 10.4.0.2   NAT_D (default block)
#
#   pr    MASQUERADE                         endpoint-independent mapping
#   sym   MASQUERADE --random-fully          symmetric (a port per destination)
#   block MASQUERADE + FORWARD -p udp DROP   all UDP dropped: only the relay (TCP)
#
# Routers forward (ip_forward=1) and drop inbound UDP to themselves, like a
# home router (SP2: then pr<->pr punches in either start order). Nothing on
# rn-inet routes back to 10.x: only what a NAT translates gets through; each
# router has its own conntrack. The control namespace is ns-natctl (not
# netns-e2e.sh's ns-ctl), so the two labs cannot collide by name.
#
# run: starts relnet control in ns-natctl (plus a second one, STUN only, on
# :3479), checks with scripts/stunprobe that the NATs really behave as
# configured (a symmetric router that does not randomize → its assertions
# are skipped with a warning), then brings up userspace agents in ns-a..d and
# asserts with `relnet status -json` (path per peer) and nc over the mesh:
#   pr<->pr     direct or relay, depending on the router (§8, SP2); run in
#               both start orders, result printed
#   pr<->sym, sym<->*, block<->*   relay, and the mesh works
#   kernel backend behind sym (P3): does not connect, logs its warning
#
# Exit 0 = every assertion held; 1 = an assertion failed; 2 = cannot run here
# (not root, tools missing, relnet without M3).
# Env: RELNET_BIN (default bin/relnet), STUNPROBE_BIN (default next to it),
# NAT_LAB_DIR (default /tmp/relnet-nat-lab), NAT_A..NAT_D, KEEP=1.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RELNET=${RELNET_BIN:-$ROOT/bin/relnet}
STUNPROBE=${STUNPROBE_BIN:-$(dirname "$RELNET")/stunprobe}
WORK=${NAT_LAB_DIR:-/tmp/relnet-nat-lab}
NAT_A=${NAT_A:-pr}
NAT_B=${NAT_B:-pr}
NAT_C=${NAT_C:-sym}
NAT_D=${NAT_D:-block}

CTL=198.51.100.1
API=http://$CTL:7070
LETTERS="a b c d"
NSS="ns-inet ns-natctl rt-a rt-b rt-c rt-d ns-a ns-b ns-c ns-d"

log() { printf '%s\n' "$*" >&2; }
fail() { log "FAIL $*"; exit 1; }
unavailable() { log "nat-lab unavailable: $*"; exit 2; }
pass() { log "ok   $*"; }
warn() { log "SKIP $*"; }

x() { local n=$1; shift; ip netns exec "$n" "$@"; }

need_root() { [ "$(id -u)" -eq 0 ] || unavailable "run as root (Linux), or scripts/dev-linux.sh nat from a Mac"; }
need_tools() {
	local t
	for t in "$@"; do command -v "$t" >/dev/null 2>&1 || unavailable "missing tool: $t"; done
}

eventually() {
	local end=$((SECONDS + $1))
	shift
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 0.3
	done
}

octet() { case $1 in a) echo 10 ;; b) echo 20 ;; c) echo 30 ;; d) echo 40 ;; *) fail "unknown router $1" ;; esac; }
lan() { case $1 in a) echo 10.1.0 ;; b) echo 10.2.0 ;; c) echo 10.3.0 ;; d) echo 10.4.0 ;; *) fail "unknown router $1" ;; esac; }
nat_of() { case $1 in a) echo "$NAT_A" ;; b) echo "$NAT_B" ;; c) echo "$NAT_C" ;; d) echo "$NAT_D" ;; esac; }

# ---- lab ----

router() { # router L: rt-L between rn-inet and ns-L
	local l=$1 r=rt-$1 h=ns-$1 net
	net=$(lan "$l")
	ip link add "w-$l" netns "$r" type veth peer name "i-$l" netns ns-inet
	x ns-inet ip link set "i-$l" master rn-inet up
	x "$r" ip link set "w-$l" name wan
	x "$r" ip addr add "198.51.100.$(octet "$l")/24" dev wan
	x "$r" ip link set wan up
	ip link add "l-$l" netns "$r" type veth peer name "h-$l" netns "$h"
	x "$r" ip link set "l-$l" name lan
	x "$r" ip addr add "$net.1/24" dev lan
	x "$r" ip link set lan up
	x "$h" ip link set "h-$l" name eth0
	x "$h" ip addr add "$net.2/24" dev eth0
	x "$h" ip link set eth0 up
	x "$h" ip route add default via "$net.1"
	x "$r" sysctl -qw net.ipv4.ip_forward=1
	x "$r" iptables -A INPUT -i wan -p udp -j DROP
}

set_nat() { # set_nat L pr|sym|block
	local r=rt-$1
	x "$r" iptables -t nat -F POSTROUTING
	x "$r" iptables -F FORWARD
	case $2 in
	pr) x "$r" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE ;;
	sym) x "$r" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE --random-fully ;;
	block)
		x "$r" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE
		x "$r" iptables -A FORWARD -p udp -j DROP
		;;
	*) fail "unknown NAT mode $2 (pr|sym|block)" ;;
	esac
	x "$r" conntrack -F >/dev/null 2>&1 || true
}

lab_up() {
	need_root
	need_tools ip iptables conntrack
	lab_down >/dev/null 2>&1 || true
	mkdir -p "$WORK"
	chmod 700 "$WORK"
	local n l
	for n in $NSS; do
		ip netns add "$n"
		x "$n" ip link set lo up
	done
	x ns-inet ip link add rn-inet type bridge
	x ns-inet ip link set rn-inet up
	ip link add i-ctl netns ns-inet type veth peer name eth0 netns ns-natctl
	x ns-inet ip link set i-ctl master rn-inet up
	x ns-natctl ip addr add "$CTL/24" dev eth0
	x ns-natctl ip link set eth0 up
	for l in $LETTERS; do
		router "$l"
		set_nat "$l" "$(nat_of "$l")"
	done
	log "nat-lab up: a=$NAT_A b=$NAT_B c=$NAT_C d=$NAT_D"
}

lab_down() {
	local n
	for n in $NSS; do
		ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
	done
	sleep 0.2
	for n in $NSS; do
		ip netns pids "$n" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
		ip netns del "$n" 2>/dev/null || true
	done
	[ "${KEEP:-}" = 1 ] || rm -rf "$WORK"
}

# assert_clean: no namespace, link or process of the lab is left.
assert_clean() {
	local n left=""
	for n in $NSS; do
		if ip netns list | awk '{print $1}' | grep -qx "$n"; then left="$left $n"; fi
	done
	[ -z "$left" ] || fail "namespaces left behind:$left"
	if ip -o link show | grep -Eq ': (rn-inet|i-ctl|[wilh]-[a-d])[@:]'; then
		fail "links left behind in the root namespace: $(ip -o link show | grep -E ': (rn-inet|i-ctl|[wilh]-[a-d])[@:]')"
	fi
	pass "nat-lab down: nothing left behind"
}

lab_status() {
	local l
	ip netns list
	for l in $LETTERS; do
		log "-- rt-$l"
		x "rt-$l" iptables -S FORWARD 2>/dev/null | grep -v '^-P' || true
		x "rt-$l" iptables -t nat -S POSTROUTING 2>/dev/null | grep -v '^-P' || true
	done
}

# ---- NAT verification (stunprobe against two STUN ports of ns-natctl) ----

SYM_OK=1

# mapping L: stunprobe from ns-L:4000 to both STUN ports.
mapping() { x "ns-$1" "$STUNPROBE" -timeout 2s -local :4000 "$CTL:3478" "$CTL:3479" 2>/dev/null || true; }

verify_nat() {
	local l out mode
	for l in $LETTERS; do
		mode=$(nat_of "$l")
		out=$(mapping "$l")
		log "     rt-$l ($mode): $(printf '%s' "$out" | tr '\n' ' ')"
		case $mode in
		pr)
			printf '%s\n' "$out" | grep -qx 'mapping same' || fail "rt-$l ($mode): mapping depends on the destination, want endpoint-independent"
			printf '%s\n' "$out" | grep -q "198.51.100.$(octet "$l"):4000$" || fail "rt-$l ($mode): port 4000 not kept"
			pass "rt-$l MASQUERADE: endpoint-independent mapping, port kept"
			;;
		sym)
			if printf '%s\n' "$out" | grep -qx 'mapping different'; then
				pass "rt-$l MASQUERADE --random-fully: a port per destination"
			else
				SYM_OK=0
				warn "rt-$l: this kernel does not randomize with --random-fully; symmetric assertions skipped"
			fi
			;;
		block)
			if printf '%s\n' "$out" | grep -q ' none$'; then
				pass "rt-$l drops all UDP (no STUN answer)"
			else
				fail "rt-$l (block): UDP got through: $out"
			fi
			;;
		esac
	done
}

# ---- relnet helpers ----

rn() { x ns-natctl "$RELNET" "$@"; } # the root namespace has no address on rn-inet

status_json() { x "ns-$1" "$RELNET" status -state-dir "$WORK/st-$1" -json 2>/dev/null || true; }
path_of() { status_json "$1" | jq -r --arg n "$2" '[.agent.peers[]? | select(.name == $n) | .path][0] // empty'; }
ip_of() { status_json "$1" | jq -r '.agent.ip // empty'; }
has_path() { [ "$(path_of "$1" "$2")" = "$3" ]; }
has_any_path() { case $(path_of "$1" "$2") in direct | relay) return 0 ;; *) return 1 ;; esac; }
wait_path() { eventually "$4" has_path "$1" "$2" "$3"; } # wait_path FROM TO PATH SECS
reach() { x "ns-$1" nc -z -w 3 "$2" "$3" >/dev/null 2>&1; }
noreach() { ! reach "$@"; }

start_node() { # start_node L [BACKEND] [NAME]
	local l=$1 backend=${2:-userspace} name=${3:-$1}
	# ip netns exec directly (not the x function): a backgrounded function
	# runs in a subshell, and $! would be that subshell, not relnet.
	RELNET_AUTH_KEY=$KEY ip netns exec "ns-$l" "$RELNET" up -control "$API" -name "$name" -backend "$backend" \
		-insecure -state-dir "$WORK/st-$name" >"$WORK/$name.log" 2>&1 &
	echo $! >"$WORK/$name.pid"
	disown
	eventually 20 node_up "$l" "$name" || fail "$name did not come up: $(tail -n 5 "$WORK/$name.log")"
}
ip_of_dir() { x "ns-$1" "$RELNET" status -state-dir "$WORK/st-$2" -json 2>/dev/null | jq -r '.agent.ip // empty' || true; }
node_up() { [ -n "$(ip_of_dir "$1" "$2")" ]; }

stop_node() { # stop_node NAME
	local pid
	pid=$(cat "$WORK/$1.pid" 2>/dev/null || true)
	[ -n "$pid" ] || return 0
	kill "$pid" 2>/dev/null || true
	for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
	! kill -0 "$pid" 2>/dev/null || fail "$1 (pid $pid) did not stop"
	rm -f "$WORK/$1.pid"
}

dump_logs() {
	local f
	for f in "$WORK"/*.log; do
		[ -e "$f" ] || continue
		log "---- $f"
		tail -n 30 "$f" >&2 || true
	done
}

# on_exit: dump logs on failure (not on 2 = unavailable), then take the lab
# down and check it left nothing (unless KEEP=1).
on_exit() {
	local rc=$?
	[ "$rc" -ne 1 ] || dump_logs
	if [ "${KEEP:-}" != 1 ]; then
		lab_down
		assert_clean
	fi
	exit "$rc"
}

# ---- run ----

run() {
	need_root
	need_tools ip iptables conntrack jq nc
	if command -v go >/dev/null 2>&1; then
		(cd "$ROOT" && go build -o "$RELNET" ./cmd/relnet && go build -o "$STUNPROBE" ./scripts/stunprobe)
	fi
	[ -x "$RELNET" ] || unavailable "no relnet binary at $RELNET"
	[ -x "$STUNPROBE" ] || unavailable "no stunprobe binary at $STUNPROBE"
	trap on_exit EXIT
	lab_up

	x ns-natctl "$RELNET" control -listen "$CTL:7070" -stun-listen "$CTL:3478" -db "$WORK/ctl.db" \
		-secret-key-file "$WORK/relnet.key" 2>"$WORK/ctl.log" &
	disown
	x ns-natctl "$RELNET" control -listen "$CTL:7071" -stun-listen "$CTL:3479" -relay=false -db "$WORK/stun2.db" \
		-secret-key-file "$WORK/relnet2.key" 2>"$WORK/ctl2.log" &
	disown
	eventually 10 test -s "$WORK/relnet.admin-token" || fail "control server did not start"
	RELNET_API_TOKEN=$(cat "$WORK/relnet.admin-token")
	export RELNET_API=$API RELNET_API_TOKEN

	# relnet with M3? (relay served and STUN answering; streams A and P)
	if ! eventually 10 x ns-natctl "$STUNPROBE" -timeout 1s -local :0 "$CTL:3478" "$CTL:3479" >/dev/null 2>&1; then
		unavailable "relnet control answers no STUN on $CTL:3478/3479 (M3 streams A2/P1 not landed?)"
	fi
	if command -v curl >/dev/null 2>&1; then
		code=$(x ns-natctl curl -s -o /dev/null -w '%{http_code}' "$API/v1/relay" || true)
		[ "$code" != 503 ] || unavailable "GET /v1/relay answers 503: relay not available (M3 stream A2 not landed?)"
	fi

	log "== NAT behaviour (stunprobe, same local port to :3478 and :3479)"
	verify_nat

	rn network create lab >/dev/null
	KEY=$(rn authkey create -network lab -reusable -ttl 1h)
	local l
	for l in $LETTERS; do x "ns-$l" sh -c 'nc -lk 8080 >/dev/null 2>&1 &'; done

	log "== pr<->pr, a first"
	start_node a
	start_node b
	eventually 20 has_any_path a b || fail "a → b: no path (status: $(path_of a b))"
	eventually 20 reach a "$(ip_of b)" 8080 || fail "a → b:8080 over the mesh"
	local first
	first=$(path_of a b)
	pass "pr<->pr (a first): $first, mesh a → b:8080 works"

	if [ "$SYM_OK" = 1 ]; then
		log "== pr<->sym and sym: relay"
		start_node c
		wait_path c a relay 20 || fail "c → a: path $(path_of c a), want relay (pr<->sym)"
		wait_path a c relay 20 || fail "a → c: path $(path_of a c), want relay"
		eventually 20 reach c "$(ip_of a)" 8080 || fail "c → a:8080 over the relay"
		x ns-c "$RELNET" status -state-dir "$WORK/st-c" -json | jq -c '.agent.peers[]? | {name, path, rtt_ms}' >&2 || true
		pass "pr<->sym: relay, mesh c → a:8080 works"
	fi

	log "== block-udp: relay"
	start_node d
	wait_path d a relay 20 || fail "d → a: path $(path_of d a), want relay (all UDP dropped)"
	eventually 20 reach d "$(ip_of b)" 8080 || fail "d → b:8080 over the relay"
	pass "block-udp: relay, mesh d → b:8080 works"

	log "== pr<->pr, b first (conntrack collision, SP2)"
	stop_node a
	stop_node b
	x rt-a conntrack -F >/dev/null 2>&1 || true
	x rt-b conntrack -F >/dev/null 2>&1 || true
	start_node b
	start_node a
	eventually 20 has_any_path a b || fail "a → b: no path after restarting b first"
	eventually 20 reach b "$(ip_of a)" 8080 || fail "b → a:8080 after restarting b first"
	pass "pr<->pr (b first): $(path_of a b); (a first) was $first — §8: direct or relay depending on the router"

	if [ "$SYM_OK" = 1 ]; then
		log "== kernel backend behind sym (P3: direct only, no relay)"
		if x ns-c ip link add rnwgprobe type wireguard 2>/dev/null; then
			x ns-c ip link del rnwgprobe
			stop_node c
			start_node c kernel ck
			eventually 15 grep -Eqi 'nat traversal|relay' "$WORK/ck.log" ||
				fail "kernel agent did not warn that it does no NAT traversal: $(tail -n 5 "$WORK/ck.log")"
			pass "kernel agent warns: $(grep -Ei 'nat traversal|relay' "$WORK/ck.log" | head -n 1)"
			local ckip
			ckip=$(ip_of_dir c ck)
			sleep 5
			noreach a "$ckip" 8080 || fail "a → ck (kernel behind sym) connects, want no path"
			p=$(path_of a ck)
			[ "$p" = legacy ] || fail "a → ck: path $p, want legacy (no probe_key)"
			pass "kernel behind sym: no connection, path legacy"
			stop_node ck
		else
			warn "no kernel WireGuard here: kernel backend check skipped"
		fi
	fi
	log "nat-lab: OK"
}

# ---- selftest (no relnet) ----

selftest() {
	need_root
	need_tools ip iptables conntrack nc
	if command -v go >/dev/null 2>&1; then
		(cd "$ROOT" && go build -o "$STUNPROBE" ./scripts/stunprobe)
	fi
	[ -x "$STUNPROBE" ] || unavailable "no stunprobe binary at $STUNPROBE"
	trap on_exit EXIT
	lab_up
	x ns-natctl "$STUNPROBE" -serve "$CTL:3478" "$CTL:3479" &
	disown
	eventually 5 x ns-natctl "$STUNPROBE" -timeout 1s -local :0 "$CTL:3478" >/dev/null 2>&1 || fail "stunprobe -serve did not start"
	log "== NAT behaviour (stunprobe -serve on :3478 and :3479)"
	verify_nat

	log "== isolation and TCP"
	if x ns-a ping -c 1 -W 1 10.2.0.2 >/dev/null 2>&1; then fail "ns-a reaches 10.2.0.2: LANs must not route to each other"; fi
	if x ns-natctl ping -c 1 -W 1 10.1.0.2 >/dev/null 2>&1; then fail "ns-natctl reaches 10.1.0.2: the internet must not route to a LAN"; fi
	pass "LANs are unreachable from outside and from each other"
	x ns-natctl sh -c "nc -lk $CTL 7070 >/dev/null 2>&1 &"
	eventually 5 reach d "$CTL" 7070 || fail "TCP from ns-d (block) to the control does not pass: the relay would not work"
	pass "TCP passes every router, including rt-d (block): the relay path"

	log "== set-nat"
	set_nat a sym
	out=$(mapping a)
	if printf '%s\n' "$out" | grep -qx 'mapping different'; then pass "set-nat a sym: a port per destination"; else warn "set-nat a sym: kernel does not randomize ($out)"; fi
	set_nat a pr
	mapping a | grep -qx 'mapping same' || fail "set-nat a pr: mapping not endpoint-independent"
	pass "set-nat a pr: back to endpoint-independent"
	log "nat-lab selftest: OK"
}

case ${1:-run} in
up) lab_up ;;
down)
	need_root
	lab_down
	assert_clean
	;;
set-nat)
	need_root
	[ $# -eq 3 ] || { log "usage: $0 set-nat a|b|c|d pr|sym|block"; exit 2; }
	set_nat "$2" "$3"
	;;
run) run ;;
selftest) selftest ;;
status) lab_status ;;
*)
	log "usage: $0 up|down|set-nat R MODE|run|selftest|status"
	exit 2
	;;
esac

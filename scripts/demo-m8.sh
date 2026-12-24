#!/usr/bin/env bash
# M8 demo: agents that update themselves from the
# control with signed releases, under systemd and with a way back, a key
# rotation that keeps the relay connection, two offices joined over IPv6
# (the real source, an IPv6 printer into the mesh) and 4via6: two branches
# with the same 192.168.1.0/24. Real binaries, systemd, network namespaces.
#
#   scripts/dev-linux.sh demo-m8     = scripts/demo-m8.sh docker: a container
#                                    with systemd as PID 1 runs "run" inside
#   scripts/demo-m8.sh run           in a root shell of a throwaway Linux machine with
#                                    systemd: it installs and removes the relnet service
#                                    (it refuses to start if there is one)
#
# Lab:
#   the machine itself       db1, an agent installed with `relnet service install`;
#                            10.99.0.254 on rn-m8br; the CLI runs here too.
#   rn-m8br  10.99.0.0/24    m8-ctl .1 (the control, SQLite, relay), m8-r1 .2 and m8-r2 .3
#                            (offices A and B), m8-s7 .4 and m8-s8 .5 (branches), m8-logs .6,
#                            m8-lap .7 (laptop), m8-hand .8 (byhand: an agent in the
#                            foreground), m8-far .9 (far), m8-old .10 (the agent of v0.7.0)
#   rn-m8a   10.1.0.0/24, fd10:a::/64     office A: r1 .1/::1, m8-a1 ::7, m8-prn ::8
#   rn-m8b   10.2.0.0/24, fd10:b::/64     office B: r2 .1/::1, m8-b1 ::5 (443, 22, 9)
#   rn-m8c, rn-m8d   192.168.1.0/24       branches: s7/s8 .1, m8-nasc/m8-nasd .10 (443, 22)
# No office has an IPv6 default route nor drops "packet too big" by itself:
# the hosts of A and B do (the MSS clamp must be enough). The tunnel is 1280.
#
# Versions, with a throwaway key made here (nothing is put in
# releasekey.go): the control and every agent start from a build of this
# tree called v0.8.0-demo with -X …buildinfo.devKey; the releases are plain
# vX.Y.Z of scripts/build-release.sh, signed with that key. A vX.Y.Z binary
# ignores the dev key, so db1 goes back to v0.8.0-demo between sections, and
# a rollout (its candidates are vX.Y.Z) can only be shown here up to its
# first failure: the canary refuses the key and nobody else is touched. A
# rollout that ends well is in go test ./internal/e2e -run TestM8aRollout.
#
# Sections: release, update, tamper, rollback, rollout, rotate, site6,
# lansrc6, via, sites, compat. One is skipped, named, only when what it
# needs has not landed (or there is no v0.7.0 source). Exit 0 = every
# section ran and held; 1 = an assertion failed; 2 = the demo cannot run
# here or a section was skipped. Rootless twins: go test ./internal/e2e
# -run 'TestDemoM8' -v.
#
# Env: BACKEND (default userspace), BULK_MB (default 100), RELNET_M7_SRC
# (source tree of tag v0.7.0; docker archives the tag), KEEP=1 (run: leave
# the lab up).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

log() { printf '%s\n' "$*" >&2; }
fail() { log "FAIL $*"; exit 1; }
unavailable() { log "demo unavailable: $*"; exit 2; }
pass() { log "ok   $*"; }

if [ "${1:-}" = docker ]; then
	command -v docker >/dev/null 2>&1 || unavailable "missing tool: docker"
	m7=$ROOT/bin/demo-m8-v0.7.0 # under the ignored bin/: a worktree's .git does not resolve in the container
	if git -C "$ROOT" rev-parse -q --verify 'refs/tags/v0.7.0^{commit}' >/dev/null 2>&1; then
		rm -rf "$ROOT/bin/demo-m8-v0.7.0"
		mkdir -p "$m7"
		git -C "$ROOT" archive v0.7.0 | tar -x -C "$m7"
	fi
	img=relnet-demo-m8
	docker build -q -t "$img" - >/dev/null <<-'EOD'
		FROM golang:1.27
		RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
		    systemd systemd-sysv dbus iproute2 iptables iputils-ping netcat-openbsd jq nftables wireguard-tools kmod \
		    procps conntrack curl openssl socat python3 dnsutils >/dev/null \
		 && systemctl mask systemd-networkd-wait-online.service systemd-resolved.service >/dev/null 2>&1 || true
		CMD ["/lib/systemd/systemd"]
	EOD
	cid=$(docker run -d --rm --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
		--tmpfs /run --tmpfs /run/lock --device /dev/net/tun \
		-v "$ROOT":/src:ro -v relnet-gomod:/go/pkg/mod -v relnet-gocache:/root/.cache/go-build "$img")
	trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
	for _ in $(seq 100); do
		case $(docker exec "$cid" systemctl is-system-running 2>/dev/null || true) in running | degraded) break ;; esac
		sleep 0.2
	done
	docker exec -w /src -e BACKEND -e BULK_MB -e RELNET_M7_SRC=/src/bin/demo-m8-v0.7.0 "$cid" bash /src/scripts/demo-m8.sh run
	exit
fi
[ "${1:-}" = run ] || unavailable "usage: demo-m8.sh docker | run"

D=${DEMO_DIR:-/tmp/relnet-demo-m8}
BACKEND=${BACKEND:-userspace}
BULK_MB=${BULK_MB:-100}
BR=rn-m8br
ABR=rn-m8a
BBR=rn-m8b
CBR=rn-m8c
DBR=rn-m8d
BRS="$BR $ABR $BBR $CBR $DBR"
NET=10.99.0
AGENT_NSS="m8-r1 m8-r2 m8-s7 m8-s8 m8-logs m8-lap m8-hand m8-far m8-old"
NSS="m8-ctl $AGENT_NSS m8-a1 m8-prn m8-b1 m8-nasc m8-nasd"
AGENTS="r1 r2 s7 s8 logs laptop byhand far old"
FW_COMMENT=relnet-demo-m8
A1=fd10:a::7
PRINTER=fd10:a::8
B1=fd10:b::5
R2LAN=fd10:b::1
NAS=192.168.1.10
SVC_BIN=/usr/local/libexec/relnet/relnet # relnet service (selfupdate.DefaultPaths)
SVC_STATE=/var/lib/relnet
BASE=$D/relnet-base
RELNET=$BASE
BASEV=v0.8.0-demo
export RELNET_API=http://$NET.1:7070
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
		sleep 0.2
	done
}
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
lt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a < b) }'; }

ns_ip() {
	case $1 in
	m8-ctl) echo "$NET.1" ;; m8-r1) echo "$NET.2" ;; m8-r2) echo "$NET.3" ;; m8-s7) echo "$NET.4" ;; m8-s8) echo "$NET.5" ;;
	m8-logs) echo "$NET.6" ;; m8-lap) echo "$NET.7" ;; m8-hand) echo "$NET.8" ;; m8-far) echo "$NET.9" ;; m8-old) echo "$NET.10" ;;
	*) fail "unknown namespace $1" ;;
	esac
}
node_ns() {
	case $1 in laptop) echo m8-lap ;; byhand) echo m8-hand ;; *) echo "m8-$1" ;; esac
}

# ---- lab ----

service_down() {
	if [ -x "$SVC_BIN" ]; then "$SVC_BIN" service uninstall -purge >/dev/null 2>&1 || true; fi
	systemctl stop relnet 2>/dev/null || true
	systemctl reset-failed relnet 2>/dev/null || true
	rm -rf /etc/systemd/system/relnet.service /usr/local/bin/relnet "$SVC_BIN" "$SVC_BIN".old "$SVC_BIN".new /usr/local/libexec/relnet /etc/relnet "$SVC_STATE"
	systemctl daemon-reload
}

lab_down() {
	local ns pids b
	service_down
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
	for b in $BRS; do
		ip link del "$b" 2>/dev/null || true
		while iptables -D FORWARD -i "$b" -o "$b" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null; do :; done
	done
}

# veth NS BRIDGE IFNAME ADDR/LEN...: a link of NS on BRIDGE (MTU 1500).
veth() {
	local ns=$1 br=$2 ifn=$3 host a
	shift 3
	host=${br#rn-}-${ns#m8-}
	ip link add "$host" type veth peer name "$ifn" netns "$ns"
	ip link set "$host" mtu 1500 master "$br" up
	for a in "$@"; do
		case $a in *:*) ip -n "$ns" addr add "$a" dev "$ifn" nodad ;; *) ip -n "$ns" addr add "$a" dev "$ifn" ;; esac
	done
	ip -n "$ns" link set "$ifn" mtu 1500 up
}

# no_toobig NS: the host drops "packet too big", in a table of its own.
no_toobig() {
	in_ns "$1" nft -f - <<-'EOT'
		table inet m8lab {
			chain in { type filter hook input priority 0; icmpv6 type packet-too-big drop; icmp type destination-unreachable icmp code frag-needed drop; }
		}
	EOT
}

lab_up() {
	local b ns
	for b in $BRS; do
		ip link add "$b" type bridge
		ip link set "$b" up
		iptables -I FORWARD -i "$b" -o "$b" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null || true
	done
	ip addr add "$NET.254/24" dev "$BR"
	for ns in $NSS; do
		ip netns add "$ns"
		ip -n "$ns" link set lo up
	done
	for ns in m8-ctl $AGENT_NSS; do veth "$ns" "$BR" eth0 "$(ns_ip "$ns")/24"; done
	veth m8-r1 "$ABR" eth1 10.1.0.1/24 fd10:a::1/64
	veth m8-a1 "$ABR" eth0 10.1.0.7/24 "$A1/64"
	veth m8-prn "$ABR" eth0 10.1.0.8/24 "$PRINTER/64"
	veth m8-r2 "$BBR" eth1 10.2.0.1/24 "$R2LAN/64"
	veth m8-b1 "$BBR" eth0 10.2.0.5/24 "$B1/64"
	for ns in m8-a1 m8-prn; do ip -n "$ns" -6 route add default via fd10:a::1; done
	ip -n m8-b1 -6 route add default via "$R2LAN"
	veth m8-s7 "$CBR" eth1 192.168.1.1/24
	veth m8-nasc "$CBR" eth0 "$NAS/24"
	veth m8-s8 "$DBR" eth1 192.168.1.1/24
	veth m8-nasd "$DBR" eth0 "$NAS/24"
	for ns in m8-a1 m8-prn m8-b1; do no_toobig "$ns"; done
}

# leftovers lists what the demo must not leave behind (after lab_down).
leftovers() {
	local ns b f
	for ns in $NSS; do
		[ ! -e "/etc/netns/$ns" ] || echo "/etc/netns/$ns"
		! ip netns list 2>/dev/null | grep -qw "$ns" || echo "netns $ns"
	done
	for b in $BRS; do ! ip link show "$b" >/dev/null 2>&1 || echo "bridge $b"; done
	for f in /etc/systemd/system/relnet.service "$SVC_BIN" "$SVC_BIN.old" "$SVC_BIN.new" /usr/local/libexec/relnet /etc/relnet "$SVC_STATE"; do
		[ ! -e "$f" ] || echo "$f"
	done
	! systemctl is-active -q relnet || echo "the relnet service"
	! nft list tables 2>/dev/null | grep -i relnet || true
	! ip link show relnet0 >/dev/null 2>&1 || echo "interface relnet0"
}

cleanup() {
	local rc=$? f left
	trap - EXIT
	if [ "$rc" -eq 1 ]; then
		for f in "$D"/*.log; do
			[ -e "$f" ] || continue
			log "---- $f"
			tail -n 40 "$f" >&2 || true
		done
		log "---- db1 (journal)"
		journalctl -u relnet --no-pager -o cat 2>/dev/null | tail -n 60 >&2 || true
	fi
	if [ "${KEEP:-}" != 1 ]; then
		lab_down
		jobs -p | xargs -r kill 2>/dev/null || true
		wait 2>/dev/null || true
		rm -rf "$D"
		left=$(leftovers)
		if [ -n "$left" ]; then
			log "FAIL leftovers after the demo: $left"
			rc=1
		fi
	fi
	exit "$rc"
}

# ---- helpers ----

# Not for a command in the background whose PID matters: $! would be the
# shell around it, and a kill would leave the command running.
in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

rn() {
	local out rc=0
	out=$("$RELNET" "$@" 2>"$D/rn.err") || rc=$?
	[ "$rc" -eq 0 ] || fail "relnet $*: $(cat "$D/rn.err")"
	printf '%s\n' "$out"
}
api() {
	local args=(-s -o "$D/api.json" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $RELNET_API_TOKEN")
	[ $# -lt 3 ] || args+=(-H 'Content-Type: application/json' --data "$3")
	curl "${args[@]}" "$RELNET_API$2" || true
}
node_json() { rn nodes get -network lab "$1" -json; }
node_is() { "$RELNET" nodes get -network lab "$1" -json 2>/dev/null | jq -e "$2" >/dev/null; }
status_of() { "$RELNET" status -state-dir "$D/st-$1" -json 2>/dev/null || true; }
ip_of() { status_of "$1" | jq -r '.agent.ip // empty'; }
up_node() { [ -n "$(ip_of "$1")" ]; }
netmap() { curl -s -H "Authorization: Bearer $(jq -r .node_key "$D/st-$1/state.json")" "$RELNET_API/v1/self/netmap"; }

# up NAME AUTHKEY [FLAGS...]: relnet up ($BIN, default the base) in its ns.
up() {
	local name=$1 key=$2 ns
	shift 2
	ns=$(node_ns "$name")
	RELNET_AUTH_KEY=$key in_ns "$ns" "${BIN:-$BASE}" up -control "$RELNET_API" -name "$name" -insecure \
		-endpoint "$(ns_ip "$ns"):51820" -state-dir "$D/st-$name" -backend "$BACKEND" "$@" >>"$D/$name.log" 2>&1 &
}
down() { in_ns "$(node_ns "$1")" "$RELNET" down -state-dir "$D/st-$1" >/dev/null 2>&1 || true; }
is_up() { eventually 30 up_node "$1" || fail "$1 did not come up: $(tail -n 5 "$D/$1.log")"; }

# srv NS PORT: answers "ok" and records who it saw in $D/src-NS-PORT.
srv() {
	local f=$D/src-$1-$2
	: >"$f"
	# shellcheck disable=SC2016 # expanded by socat's shell
	in_ns "$1" socat TCP6-LISTEN:"$2",fork,reuseaddr,ipv6only=0 SYSTEM:"echo \$SOCAT_PEERADDR >>$f; echo ok" >/dev/null 2>&1 &
}
# last_src NS PORT: the last source, as its shortest text.
last_src() {
	python3 -I -c 'import ipaddress, sys
l = sys.stdin.read().split()
a = ipaddress.ip_address(l[-1].strip("[]")) if l else ""
print(getattr(a, "ipv4_mapped", None) or a)' <"$D/src-$1-$2"
}
visits() { wc -l <"$D/src-$1-$2" | tr -d ' '; }
tcp() { [ "$(in_ns "$1" nc -w 3 "$2" "$3" </dev/null 2>/dev/null | tr -d '\r\n')" = ok ]; }
no_tcp() { ! in_ns "$1" nc -z -w 3 "$2" "$3" >/dev/null 2>&1; }

# ping_gap FILE: longest stretch without a reply in a ping -D log.
ping_gap() {
	awk '/bytes from/ { t = substr($1, 2, length($1) - 2) + 0; if (p && t - p > m) m = t - p; p = t; n++ }
		END { if (n < 10) print 999; else printf "%.2f", m }' "$1"
}

# ---- preflight ----

[ "$(id -u)" -eq 0 ] || unavailable "run as root"
[ "$(ps -o comm= -p 1)" = systemd ] || unavailable "PID 1 is not systemd (scripts/dev-linux.sh demo-m8)"
for t in ip nc jq curl awk socat nft iptables python3 openssl ping dig systemctl journalctl go; do
	command -v "$t" >/dev/null 2>&1 || unavailable "missing tool: $t"
done
for f in /etc/systemd/system/relnet.service "$SVC_BIN" /etc/relnet "$SVC_STATE"; do
	[ ! -e "$f" ] || unavailable "$f exists: this machine already has a relnet of its own"
done
trap cleanup EXIT
lab_down
rm -rf "$D"
mkdir -p "$D/src"
chmod 700 "$D"
export GOFLAGS=-buildvcs=false
ARCH=$(go env GOARCH)

# ---- releases (§0.1) ----

KEYFILE=$D/release.key
(umask 077 && openssl genpkey -algorithm ed25519 -out "$KEYFILE" 2>/dev/null)
PUB=$(openssl pkey -in "$KEYFILE" -pubout -outform DER | tail -c 32 | base64)
(cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -o "$BASE" \
	-ldflags "-X main.version=$BASEV -X relnet/internal/buildinfo.devKey=$PUB" ./cmd/relnet)
[ "$("$BASE" version | head -n 1)" = "$BASEV" ] || fail "the base says $("$BASE" version)"

# release VERSION: built and signed by scripts/build-release.sh.
release() {
	TARGETS=linux/$ARCH ALLOW_DIRTY=1 SKIP_PANEL=1 "$ROOT/scripts/build-release.sh" -o "$D/rel/$1" -k "$KEYFILE" "$1" >"$D/build-$1.log" 2>&1 ||
		fail "build-release.sh $1: $(tail -n 5 "$D/build-$1.log")"
}
# broken_release VERSION: well signed, but its binary exits at once.
broken_release() {
	local dir=$D/rel/$1 name=relnet_$1_linux_$ARCH
	mkdir -p "$dir"
	printf '#!/bin/sh\necho "demo: this version is broken" >&2\nexit 1\n' >"$dir/$name"
	chmod 755 "$dir/$name"
	(cd "$dir" && sha256sum "$name" >SHA256SUMS)
	jq -n --arg v "$1" --arg a "$ARCH" --arg n "$name" --arg s "$(cut -d' ' -f1 "$dir/SHA256SUMS")" \
		--argjson z "$(wc -c <"$dir/$name")" --arg t "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
		'{format: "relnet-manifest-v1", version: $v, created_at: $t, files: [{goos: "linux", goarch: $a, name: $n, size: $z, sha256: $s}]}' \
		>"$dir/manifest.json"
	"$BASE" release sign -key "$KEYFILE" "$dir" >/dev/null || fail "release sign $1"
}
# publish VERSION: what the control's -update-source offers from now on.
publish() {
	rm -rf "$D/src.new"
	cp -r "$D/rel/$1" "$D/src.new"
	rm -rf "$D/src"
	mv "$D/src.new" "$D/src"
}
log "== building v0.8.1, v0.8.2, v0.8.4 (and v0.8.3, broken) with a throwaway key"
for v in v0.8.1 v0.8.2 v0.8.4; do release "$v"; done
broken_release v0.8.3
"$BASE" release verify "$D/rel/v0.8.1" >"$D/verify.out" 2>&1 || fail "release verify: $(cat "$D/verify.out")"
cp -r "$D/rel/v0.8.1" "$D/rel/changed"
printf 'x' | dd of="$D/rel/changed/relnet_v0.8.1_linux_$ARCH" bs=1 seek=4096 conv=notrunc 2>/dev/null
! "$BASE" release verify "$D/rel/changed" >"$D/verify.out" 2>&1 || fail "release verify accepted a binary with a changed byte"
cp -f "$D/rel/v0.8.1/relnet_v0.8.1_linux_$ARCH" "$D/rel/changed/"
sed -i 's/"created_at": "20/"created_at": "21/' "$D/rel/changed/manifest.json"
! "$BASE" release verify "$D/rel/changed" >"$D/verify.out" 2>&1 || fail "release verify accepted a changed manifest"
pass "release verify takes the signed release and refuses a changed byte, in a binary or in the manifest (release)"

# ---- the control and the network ----

lab_up
publish v0.8.1
CTL_PID=
start_ctl() {
	: >"$D/ctl-ready"
	ip netns exec m8-ctl "$BASE" control -listen "$NET.1:7070" -dns-suffix mesh -db "$D/ctl.db" -secret-key-file "$D/ctl.key" \
		-inactivity 1h -update-source "dir:$D/src" 2>>"$D/ctl.log" &
	CTL_PID=$!
	eventually 20 curl -s -o /dev/null "$RELNET_API/v1/networks" || fail "the control does not answer: $(tail -n 5 "$D/ctl.log")"
}
# restart_ctl: it reads its source when it starts (and then once an hour).
restart_ctl() {
	kill "$CTL_PID"
	wait "$CTL_PID" 2>/dev/null || true
	start_ctl
}
start_ctl
eventually 5 test -s "$D/ctl.admin-token" || fail "the control printed no admin token"
RELNET_API_TOKEN=$(cat "$D/ctl.admin-token")
export RELNET_API_TOKEN
stored() {
	[ "$(api GET /v1/server/release)" = 200 ] &&
		jq -e --arg v "$1" '.latest == $v and .verified and .cached' "$D/api.json" >/dev/null
}
eventually 30 stored v0.8.1 || fail "the control never verified and stored v0.8.1: $(cat "$D/api.json")"

rn network create lab -policy grants >/dev/null
rn network update lab -ipv6 on >/dev/null
cat >"$D/acl.json" <<-'EOT'
	{"hosts": {"host:oficina-a6": "fd10:a::/64", "host:oficina-b6": "fd10:b::/64", "host:printer6": "fd10:a::8/128"},
	 "tag_owners": {"tag:router": [], "tag:syslog": [], "tag:db": [], "tag:laptop": [], "tag:far": []},
	 "auto_approvers": {"routes": {"10.0.0.0/8": ["tag:router"], "fd10::/16": ["tag:router"], "192.168.0.0/16": ["tag:router"]}},
	 "rules": [{"id": "db", "src": ["tag:laptop", "tag:far"], "dst": ["tag:db"], "ports": [5432]},
	           {"id": "site6", "src": ["host:oficina-a6"], "dst": ["host:oficina-b6"], "ports": [443, 9]},
	           {"id": "printer", "src": ["host:printer6"], "dst": ["tag:syslog"], "ports": [514]},
	           {"id": "nas8", "src": ["tag:laptop"], "dst": ["192.168.1.0/24@site:8"], "ports": [443]}]}
EOT
# acl IDS...: the rules with those ids (an ACL with a LAN source needs the
# router that offers it).
acl() {
	local ids
	ids=$(printf '%s\n' "$@" | jq -R . | jq -s .)
	jq --argjson ids "$ids" '.rules |= map(select(.id as $i | $ids | index($i)))' "$D/acl.json" >"$D/acl-now.json"
	rn acl set -network lab -yes -f "$D/acl-now.json" >/dev/null
}
acl db
authkey() { rn authkey create -network lab -reusable -tags "$1" -ttl 1h; }
KR=$(authkey router) KS=$(authkey syslog) KD=$(authkey db) KL=$(authkey laptop) KF=$(authkey far)

# ---- db1 under systemd ----

RELNET_AUTH_KEY=$KD "$BASE" service install -- -control "$RELNET_API" -name db1 -insecure \
	-endpoint "$NET.254:51820" -backend "$BACKEND" -dns off >"$D/install.log" 2>&1 || fail "service install: $(cat "$D/install.log")"
up laptop "$KL" -accept-routes -dns auto
is_up laptop
db1_ip() { "$RELNET" nodes get -network lab db1 -json 2>/dev/null | jq -r '.ip // empty'; }
eventually 30 node_is db1 ".agent_version == \"$BASEV\" and (.capabilities | index(\"self_update\"))" ||
	fail "db1 is not up with self_update: $(node_json db1); $(journalctl -u relnet --no-pager -o cat | tail -n 5)"
DB1=$(db1_ip)
DB1_ID=$(node_json db1 | jq -r .id)
pings_db1() { in_ns m8-lap ping -c 1 -W 1 "$DB1" >/dev/null 2>&1; }
eventually 20 pings_db1 || fail "laptop does not reach db1 $DB1"

bin_version() { "$SVC_BIN" version 2>/dev/null | head -n 1; }
# order VERSION STATE SECONDS: an admin updates db1; waits for how it ends.
order() {
	T0=$(now)
	rn nodes update -network lab db1 -version "$1" >/dev/null
	eventually "$3" node_is db1 ".update.state == \"$2\" and .update.target == \"$1\"" ||
		fail "db1 → $1 never $2 in $3 s: $(node_json db1 | jq -c '{agent_version, update, update_blocked}')"
	TOOK=$(since "$T0")
}
update_error() { node_json db1 | jq -r '.update.error // ""'; }
# back_to_base: db1 on the base again, as whoever installs it by hand.
back_to_base() {
	systemctl stop relnet
	install -m 0755 "$BASE" "$SVC_BIN"
	systemctl start relnet
	eventually 30 node_is db1 ".agent_version == \"$BASEV\"" || fail "db1 did not come back on $BASEV"
	eventually 20 pings_db1 || fail "laptop does not reach db1 on $BASEV"
}

# ---- update (§0.3) ----

sleep 6 # the control takes one visible change every 5 s per node
ip netns exec m8-lap ping -D -i 0.1 -W 1 "$DB1" >"$D/ping-update" 2>&1 &
PING=$!
sleep 2
order v0.8.1 "done" 30
node_is db1 ".agent_version == \"v0.8.1\" and .id == \"$DB1_ID\" and .ip == \"$DB1\"" || fail "db1 after the update: $(node_json db1)"
eventually 10 test ! -e "$SVC_STATE/update.pending" || fail "the new agent never confirmed the update"
sleep 3
kill "$PING"
wait "$PING" 2>/dev/null || true
GAP=$(ping_gap "$D/ping-update")
[ "$(bin_version)" = v0.8.1 ] || fail "$SVC_BIN says $(bin_version)"
lt "$TOOK" 30 || fail "the update took $TOOK s, want < 30"
lt "$GAP" 5 || fail "$GAP s without traffic during the update, want < 5"
pass "relnet nodes update db1: v0.8.1 under systemd in $TOOK s, $GAP s without traffic (update)"

# ---- a tampered binary (§0.3) ----

back_to_base
publish v0.8.2
restart_ctl
eventually 30 stored v0.8.2 || fail "the control never stored v0.8.2: $(cat "$D/api.json")"
# Whoever controls the database sends another binary.
python3 -I - "$D/ctl.db" <<-'EOT' || fail "could not change the stored binary"
	import sqlite3, sys
	db = sqlite3.connect(sys.argv[1], timeout=20)
	rid, data = db.execute("SELECT rowid, data FROM release_blobs WHERE version = 'v0.8.2' ORDER BY chunk LIMIT 1").fetchone()
	b = bytearray(data)
	b[5000] ^= 1
	assert db.execute("UPDATE release_blobs SET data = ? WHERE rowid = ?", (bytes(b), rid)).rowcount == 1
	db.commit()
EOT
sleep 6
PID=$(systemctl show -p MainPID --value relnet)
order v0.8.2 failed 60
case $(update_error) in bad_signature*) ;; *) fail "the tampered binary: '$(update_error)', want bad_signature" ;; esac
[ "$(bin_version)" = "$BASEV" ] && [ "$(systemctl show -p MainPID --value relnet)" = "$PID" ] || fail "db1 changed its binary or restarted"
pings_db1 || fail "db1 unreachable after refusing the binary"
pass "a binary changed in the control: bad_signature, db1 goes on with $BASEV without a restart (tamper)"

# ---- a version that does not start (§0.4) ----

publish v0.8.3
restart_ctl
eventually 30 stored v0.8.3 || fail "the control never stored v0.8.3: $(cat "$D/api.json")"
sleep 6
order v0.8.3 failed 75
case $(update_error) in rolled_back*) ;; *) fail "the broken version: '$(update_error)', want rolled_back" ;; esac
lt "$TOOK" 60 || fail "the way back took $TOOK s, want < 60"
eventually 20 node_is db1 ".agent_version == \"$BASEV\"" || fail "db1 says $(node_json db1 | jq -c .agent_version)"
[ "$(bin_version)" = "$BASEV" ] || fail "$SVC_BIN says $(bin_version)"
eventually 10 pings_db1 || fail "db1 unreachable after the way back"
pass "a signed version that does not start: $(update_error), back in $TOOK s (rollback)"

# ---- rollout (§0.5), up to its first failure: see the header ----

systemctl stop relnet
install -m 0755 "$D/rel/v0.8.1/relnet_v0.8.1_linux_$ARCH" "$SVC_BIN"
systemctl start relnet
BIN=$D/rel/v0.8.1/relnet_v0.8.1_linux_$ARCH up byhand "$KD" -dns off -path relay
is_up byhand
up far "$KF" -dns off -path relay
is_up far
publish v0.8.4
restart_ctl
eventually 30 stored v0.8.4 || fail "the control never stored v0.8.4: $(cat "$D/api.json")"
for n in db1 byhand; do
	eventually 30 node_is "$n" '.agent_version == "v0.8.1" and .update_available' || fail "$n not marked: $(node_json "$n")"
done
rn network update lab -auto-update auto >/dev/null
eventually 60 node_is db1 '.update.state == "failed" and .update.target == "v0.8.4"' || fail "the rollout never ordered db1: $(node_json db1 | jq -c .update)"
case $(update_error) in bad_signature*) ;; *) fail "canary: '$(update_error)', want bad_signature (v0.8.1 does not trust the demo's key)" ;; esac
sleep 15
node_is byhand '.update.state == "none" and .update_blocked == "no_supervisor"' || fail "byhand: $(node_json byhand | jq -c '{update, update_blocked}')"
rn network update lab -auto-update notify >/dev/null
pass "auto: the canary db1 gets the order and refuses it (key unknown to a vX.Y.Z), the rollout stops; byhand: update available, no_supervisor (rollout)"

# ---- key rotation over the relay (§0.6) ----

HAND=$(ip_of byhand)
eventually 30 in_ns m8-far ping -c 1 -W 1 "$HAND" >/dev/null 2>&1 || fail "far does not reach byhand over the relay"
lost() { cat "$D/far.log" "$D/byhand.log" | grep -c 'relay: connection lost' || true; }
LOST=$(lost)
ip netns exec m8-far ping -D -i 0.1 -W 1 "$HAND" >"$D/ping-rotate" 2>&1 &
PING=$!
sleep 2
for n in far byhand; do
	old=$(node_json "$n" | jq -r .public_key)
	rn nodes rotate -network lab "$n" >/dev/null
	eventually 60 node_is "$n" ".public_key != \"$old\"" || fail "$n never rotated its key"
	sleep 4
done
kill "$PING"
wait "$PING" 2>/dev/null || true
GAP=$(ping_gap "$D/ping-rotate")
[ "$(lost)" = "$LOST" ] || fail "the relay connection was cut by a rotation: $(grep 'relay: connection lost' "$D/far.log" "$D/byhand.log" | tail -n 4)"
lt "$GAP" 3 || fail "$GAP s without traffic over the relay during two rotations, want < 3"
pass "two rotations with only the relay: the same relay connections, $GAP s without traffic at most (rotate)"
systemctl stop relnet

# ---- IPv6 offices (§0.7) ----

declare -A FWD0
for ns in $AGENT_NSS; do FWD0[$ns]=$(in_ns "$ns" sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding | tr '\n' ' '); done
srv m8-b1 443
srv m8-b1 22
srv m8-a1 22
in_ns m8-b1 socat TCP6-LISTEN:9,fork,reuseaddr SYSTEM:"wc -c >>$D/bulk-b1" >/dev/null 2>&1 &
R1FLAGS=(-advertise-routes "10.1.0.0/24,fd10:a::/64" -lan-ingress fd10:a::/64 -dns off)
R2FLAGS=(-advertise-routes "10.2.0.0/24,fd10:b::/64" -dns off)
up r1 "$KR" "${R1FLAGS[@]}"
up r2 "$KR" "${R2FLAGS[@]}"
up logs "$KS" -dns off
for n in r1 r2 logs; do is_up "$n"; done
srv m8-logs 514
srv m8-logs 22
route_is() {
	[ "$(api GET /v1/networks/lab/routes)" = 200 ] &&
		jq -e --arg n "$1" --arg p "$2" '.data[] | select(.node == $n and .prefix == $p) | .approved and .primary' "$D/api.json" >/dev/null
}
eventually 20 route_is r1 fd10:a::/64 || fail "r1's fd10:a::/64 not approved: $(cat "$D/api.json")"
eventually 20 route_is r2 fd10:b::/64 || fail "r2's fd10:b::/64 not approved: $(cat "$D/api.json")"
eventually 20 node_is r1 '.routes.lan_ingress | index("fd10:a::/64")' || fail "r1 offers no LAN: $(node_json r1 | jq -c .routes)"
acl db site6 printer
eventually 30 tcp m8-a1 "$B1" 443 || fail "a1 → [$B1]:443"
[ "$(last_src m8-b1 443)" = "$R2LAN" ] || fail "b1 saw $(last_src m8-b1 443), want r2's $R2LAN (masquerade)"
no_tcp m8-a1 "$B1" 22 || fail "a1 → [$B1]:22 open"
no_tcp m8-b1 "$A1" 22 || fail "b1 → [$A1]:22 open: there is no rule in that direction"
for n in r1 r2; do
	down "$n"
	eventually 10 sh -c "! ip netns pids m8-$n | grep -q ." || fail "$n does not go down"
done
up r1 "$KR" "${R1FLAGS[@]}" -snat-subnet-routes=false
up r2 "$KR" "${R2FLAGS[@]}" -snat-subnet-routes=false
is_up r1
is_up r2
real() { tcp m8-a1 "$B1" 443 && [ "$(last_src m8-b1 443)" = "$A1" ]; }
eventually 30 real || fail "with -snat-subnet-routes=false b1 saw $(last_src m8-b1 443), want a1's $A1"
no_tcp m8-a1 "$B1" 22 || fail "a1 → [$B1]:22 open with the real source"
no_tcp m8-b1 "$A1" 22 || fail "b1 → [$A1]:22 open with the real source"
: >"$D/bulk-b1"
in_ns m8-a1 sh -c "head -c $((BULK_MB << 20)) /dev/zero | timeout 180 nc -N -w 10 $B1 9" >/dev/null 2>&1 || true
bulk_done() { [ "$(awk '{s+=$1} END {print s+0}' "$D/bulk-b1")" -ge $((BULK_MB << 20)) ]; }
eventually 10 bulk_done || fail "$BULK_MB MB a1 → b1: b1 got $(awk '{s+=$1} END {print s+0}' "$D/bulk-b1") bytes (MSS clamp)"
pass "a1 → [b1]:443 over IPv6, not :22 nor back; masqueraded and as $A1; $BULK_MB MB without \"packet too big\" (site6)"

# ---- the printer (§0.8) ----

LOGS6=$(netmap logs | jq -r .self.ip6)
printer() { tcp m8-prn "$LOGS6" 514 && [ "$(last_src m8-logs 514)" = "$PRINTER" ]; }
eventually 30 printer || fail "printer → [$LOGS6]:514: logs saw '$(last_src m8-logs 514)', want $PRINTER"
no_tcp m8-prn "$LOGS6" 22 || fail "printer → logs:22 open"
no_tcp m8-a1 "$LOGS6" 514 || fail "a1 → logs:514 open: only the printer has a rule"
pass "logs sees the printer as $PRINTER over IPv6 (lansrc6)"

# ---- 4via6 (§0.9) ----

for ns in m8-nasc m8-nasd; do srv "$ns" 443 && srv "$ns" 22; done
# s7 keeps the source of what it routes; 4via6 masquerades all the same.
up s7 "$KR" -advertise-routes 192.168.1.0/24 -dns off -snat-subnet-routes=false
up s8 "$KR" -advertise-routes 192.168.1.0/24 -dns off
is_up s7
is_up s8
rn routes site -network lab s7 7 >/dev/null
rn routes site -network lab s8 8 >/dev/null
acl db site6 printer nas8
via64() { netmap laptop | jq -r '.dns.via.prefix // empty'; }
VIA=
get_via() { VIA=$(via64); [ -n "$VIA" ]; }
eventually 20 get_via || fail "the laptop's map has no 4via6 prefix: $(netmap laptop | jq -c .dns)"
# The address of $NAS at a site: <via /64>:0:<site>:c0a8:10a.
via_addr() { python3 -I -c 'import ipaddress, sys
n = ipaddress.ip_network(sys.argv[1])
print(ipaddress.ip_address(int(n.network_address) | int(sys.argv[2]) << 32 | int(ipaddress.ip_address(sys.argv[3]))))' "$VIA" "$1" "$NAS"; }
NAS7=$(via_addr 7)
NAS8=$(via_addr 8)
eventually 30 tcp m8-lap "$NAS8" 443 || fail "laptop → $NAS of site 8 ($NAS8)"
[ "$(last_src m8-nasd 443)" = 192.168.1.1 ] || fail "the NAS of site 8 saw $(last_src m8-nasd 443), want s8's LAN IP"
no_tcp m8-lap "$NAS8" 22 || fail "laptop → site 8 :22 open"
no_tcp m8-lap "$NAS7" 443 || fail "laptop → site 7 open without a rule"
[ "$(visits m8-nasc 443)" = 0 ] || fail "site 7 got a connection meant for site 8"
NAME=192-168-1-10-via-8.mesh
SERVER=$(status_of laptop | jq -r '.agent.dns.server // empty')
[ -n "$SERVER" ] || fail "the laptop has no resolver: $(status_of laptop | jq -c .agent.dns)"
PORT=${SERVER##*:}
case $SERVER in *:*) ;; *) PORT=53 ;; esac
answer() { in_ns m8-lap dig +short +time=2 +tries=1 -p "$PORT" @"${SERVER%:*}" "$1" "$2"; }
[ "$(answer "$NAME" AAAA)" = "$NAS8" ] || fail "AAAA $NAME = $(answer "$NAME" AAAA), want $NAS8"
[ -z "$(answer "$NAME" A)" ] || fail "A $NAME = $(answer "$NAME" A), want nothing"
[ -z "$(answer 192-168-1-10-via-7.mesh AAAA)" ] || fail "the laptop resolves a site it cannot reach"
jq '.rules += [{"id": "nas7", "src": ["tag:laptop"], "dst": ["192.168.1.0/24@site:7"], "ports": [443]}]' "$D/acl.json" >"$D/acl.new"
mv "$D/acl.new" "$D/acl.json"
acl db site6 printer nas7 nas8
eventually 30 tcp m8-lap "$NAS7" 443 || fail "laptop → $NAS of site 7 ($NAS7)"
[ "$(last_src m8-nasc 443)" = 192.168.1.1 ] || fail "the NAS of site 7 saw $(last_src m8-nasc 443), want s7's LAN IP (Q12)"
pass "two 192.168.1.0/24: the laptop reaches $NAS of site 8 ($NAME) and of site 7, each by its address, as the ACL says (via)"

# ---- sites are not high availability (§0.10) ----

no_tcp m8-lap "$NAS" 443 || fail "the plain $NAS answers with two offices behind it"
if "$RELNET" routes site -network lab s8 off >"$D/site.out" 2>&1 || ! grep -q site_conflict "$D/site.out"; then
	fail "taking away a site the ACL names: $(cat "$D/site.out"), want site_conflict"
fi
BEFORE=$(visits m8-nasc 443)
ip netns pids m8-s8 | xargs -r kill -9
eventually 60 sh -c "curl -s -H 'Authorization: Bearer $RELNET_API_TOKEN' $RELNET_API/v1/networks/lab/routes | jq -e '.data[] | select(.node == \"s8\") | .online | not' >/dev/null" ||
	fail "the control never saw s8 go"
sleep 3
no_tcp m8-lap "$NAS8" 443 || fail "site 8 answers without its router"
no_tcp m8-lap "$NAS" 443 || fail "the plain $NAS answers: site 7 took over site 8's network"
[ "$(visits m8-nasc 443)" = "$BEFORE" ] || fail "site 7 got connections meant for site 8"
pass "s8 gone: site 7 does not answer for site 8, and its site cannot be taken away while the ACL names it (sites)"

# ---- an M7 agent in the same network (§0.10) ----

if [ -d "${RELNET_M7_SRC:-/nonexistent}/cmd/relnet" ] &&
	(cd "$RELNET_M7_SRC" && CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=v0.7.0" -o "$D/relnet-m7" ./cmd/relnet) >"$D/build-m7.log" 2>&1; then
	BIN=$D/relnet-m7 up old "$KS" -dns off
	is_up old
	srv m8-old 514
	OLD6=$(netmap old | jq -r .self.ip6)
	node_is old '.agent_version == "v0.7.0"' || fail "old: $(node_json old)"
	sleep 3
	netmap old >"$D/old-map.json"
	! jq -e '[.. | objects | keys[]] | any(. == "update" or . == "via" or . == "via_routes")' "$D/old-map.json" >/dev/null ||
		fail "the M7 agent's map has fields of M8"
	! jq -e '[.peers[] | (.return_routes // []) + (.site_routes // []) | .[] | select(contains(":"))] | length > 0' "$D/old-map.json" >/dev/null ||
		fail "the M7 agent's map has IPv6 LANs"
	no_tcp m8-prn "$OLD6" 514 || fail "the printer reaches the M7 agent over IPv6"
	pass "the agent of v0.7.0 works in this network and gets nothing of IPv6 LANs, 4via6 or updates (compat)"
else
	skip compat "no v0.7.0 source (RELNET_M7_SRC): $(tail -n 2 "$D/build-m7.log" 2>/dev/null)"
fi

# ---- relnet down everywhere; what is left in the namespaces ----

for n in $AGENTS; do [ ! -d "$D/st-$n" ] || [ "$n" = s8 ] || down "$n"; done
sleep 2
for ns in $AGENT_NSS; do
	[ "$ns" != m8-s8 ] || continue # killed with -9 above
	[ "$(in_ns "$ns" sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding | tr '\n' ' ')" = "${FWD0[$ns]}" ] || fail "$ns: forwarding not restored after down"
	! in_ns "$ns" nft list tables 2>/dev/null | grep -q relnet || fail "$ns: nft table left after down"
	! in_ns "$ns" ip -o link show | grep -q relnet || fail "$ns: an interface left after down"
	! { in_ns "$ns" ip rule show && in_ns "$ns" ip -6 rule show; } | grep -qv 'lookup \(local\|main\|default\)' || fail "$ns: policy routing left after down"
done
systemctl start relnet
"$SVC_BIN" service uninstall -purge >"$D/uninstall.log" 2>&1 || fail "service uninstall: $(cat "$D/uninstall.log")"
! systemctl is-active -q relnet || fail "the service is still there after uninstall"
pass "relnet down and service uninstall: forwarding, nft, rules, interfaces and files gone"

if [ "${#SKIPPED[@]}" -gt 0 ]; then
	log "demo M8: partial, skipped: ${SKIPPED[*]}"
	exit 2
fi
log "demo M8: OK"

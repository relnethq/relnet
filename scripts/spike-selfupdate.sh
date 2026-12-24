#!/usr/bin/env bash
# M8 SP2: replace and restart the agent under systemd,
# with what stream U ships: `relnet service install` writes the unit and the
# launcher, and the new agent confirms the update itself. The script does the
# old agent's part, to be able to stop after any step:
#
#   1 write relnet.new (temp + fsync + rename)   2 hard link relnet → relnet.old
#   3 update.pending "<deadline> 0"               4 rename relnet.new → relnet
#   5 exit 75 (here: SIGTERM; same teardown)
#
# Real binaries from scripts/build-release.sh (v0.7.0 and v0.8.0-test: this
# tree with two names, -X main.version), a real control and a second agent in
# a netns pinging the updated one through the tunnel. The download, the
# signature and exit 75 are in the privileged Go test:
#
#   scripts/dev-linux.sh selfupdate-spike   (= scripts/spike-selfupdate.sh docker)
#   scripts/spike-selfupdate.sh docker-test the same container, go test -tags privileged ./internal/selfupdate
#   scripts/spike-selfupdate.sh run         inside a root shell with systemd as PID 1
#
# Checks: S1 exit 75 under the unit · S2 rename over a running binary ·
# S3 v0.7.0 → v0.8.0-test (total time, seconds without ping, per backend) ·
# S4 new binary exits 1 → back to .old · S5 new binary hangs → back at the
# deadline · S6 kill -9 after each step → always a binary that starts ·
# S7 the same unit with systemd's restart defaults (why the contract sets them).
#
# Env: BACKENDS (default "userspace kernel"), RESTART_SEC (1), DEADLINE (60),
# KILL_DEADLINE (20, S6), REPEAT (1: S3 runs per backend), ONLY_UPDATE=1 (just S3),
# SETTLE (10, s between the agent being back and the update), KEEP=1 (leave everything up).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

if [ "${1:-}" = docker ] || [ "${1:-}" = docker-test ]; then
	img=relnet-spike-selfupdate
	docker build -q -t "$img" - >/dev/null <<-'EOF'
	FROM golang:1.27
	RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
	    systemd systemd-sysv dbus iproute2 iptables iputils-ping netcat-openbsd jq nftables wireguard-tools kmod procps tcpdump >/dev/null \
	 && systemctl mask systemd-networkd-wait-online.service systemd-resolved.service >/dev/null 2>&1 || true
	CMD ["/lib/systemd/systemd"]
	EOF
	cid=$(docker run -d --rm --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
		--tmpfs /run --tmpfs /run/lock --device /dev/net/tun \
		-v "$ROOT":/src:ro -v relnet-gomod:/go/pkg/mod -v relnet-gocache:/root/.cache/go-build \
		"$img")
	trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
	for _ in $(seq 100); do
		docker exec "$cid" systemctl is-system-running -q 2>/dev/null && break
		st=$(docker exec "$cid" systemctl is-system-running 2>/dev/null || true)
		[ "$st" = degraded ] && break
		sleep 0.2
	done
	if [ "$1" = docker-test ]; then
		docker exec -w /src "$cid" go test -count=1 -v -tags privileged -run Privileged ./internal/selfupdate
		exit
	fi
	docker exec -w /src -e BACKENDS -e REPEAT -e SETTLE -e ONLY_UPDATE -e RESTART_SEC -e DEADLINE -e KILL_DEADLINE -e KEEP \
		"$cid" bash /src/scripts/spike-selfupdate.sh run
	exit
fi

WORK=${RELNET_SPIKE_DIR:-/tmp/relnet-spike-su}
BACKENDS=${BACKENDS:-userspace kernel}
RESTART_SEC=${RESTART_SEC:-1}
DEADLINE=${DEADLINE:-60}
KILL_DEADLINE=${KILL_DEADLINE:-20}
BIN=/usr/local/bin/relnet
LAUNCH=/usr/local/libexec/relnet/launch
ETC=/etc/relnet
STATE=/var/lib/relnet
P=$STATE/update.pending
R=$STATE/update.result
UNIT=relnet
BR=rn-su0
SUBNET=10.98.0
CTL_URL=http://$SUBNET.1:7070
REPEAT=${REPEAT:-1}
SETTLE=${SETTLE:-10}
FAILS=0

log() { printf '%s\n' "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }
pass() { log "PASS $*"; }
fail() { log "FAIL $*"; FAILS=$((FAILS + 1)); }
info() { log "     $*"; }
now() { date +%s.%N; }
sub() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.2f", a - b }'; }
lt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a < b) }'; }

eventually() {
	local end=$((SECONDS + $1))
	shift
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 0.1
	done
}

rn() { "$WORK/relnet-cli" "$@"; }
pings() { ip netns exec su-b ping -c 1 -W 1 "$1" >/dev/null 2>&1; }
agent_version() { rn nodes list -network lab -json 2>/dev/null | jq -r '(. // [])[] | select(.name == "db") | .agent_version // ""'; }
version_is() { [ "$(agent_version)" = "$1" ]; }
bin_version() { "$BIN" version 2>/dev/null || echo "NOT-RUNNABLE"; }
main_pid() { systemctl show -p MainPID --value "$UNIT"; }
active() { systemctl is-active -q "$UNIT"; }

# ---- lab ----

lab_down() {
	systemctl stop "$UNIT" su-e75 su-naive 2>/dev/null || true
	systemctl reset-failed "$UNIT" su-e75 su-naive 2>/dev/null || true
	rm -f /etc/systemd/system/{relnet,su-e75,su-naive}.service
	systemctl daemon-reload
	local ns pids
	for ns in su-ctl su-b; do
		ip netns list 2>/dev/null | grep -qw "$ns" || continue
		pids=$(ip netns pids "$ns" 2>/dev/null || true)
		# shellcheck disable=SC2086 # a list of pids
		[ -z "$pids" ] || kill -9 $pids 2>/dev/null || true
		ip netns del "$ns" 2>/dev/null || true
	done
	ip link del su-ctl 2>/dev/null || true
	ip link del su-b 2>/dev/null || true
	ip link del "$BR" 2>/dev/null || true
	ip link del relnet0 2>/dev/null || true
	rm -rf "$WORK" "$ETC" "$STATE" "$BIN" "$BIN".* /usr/local/libexec/relnet
}

lab_up() {
	lab_down
	mkdir -p "$WORK"
	ip link add "$BR" type bridge
	ip addr add "$SUBNET.254/24" dev "$BR"
	ip link set "$BR" up
	local ns ip
	for ns in su-ctl su-b; do
		ip=$SUBNET.1
		[ "$ns" = su-ctl ] || ip=$SUBNET.2
		ip netns add "$ns"
		ip link add "$ns" type veth peer name eth0 netns "$ns"
		ip link set "$ns" master "$BR" up
		ip -n "$ns" addr add "$ip/24" dev eth0
		ip -n "$ns" link set eth0 up
		ip -n "$ns" link set lo up
	done
	iptables -I FORWARD -i "$BR" -o "$BR" -j ACCEPT 2>/dev/null || true
}

build() {
	log "== building v0.7.0 and v0.8.0-test with scripts/build-release.sh (-X main.version)"
	local arch v
	arch=$(go env GOARCH)
	for v in v0.7.0 v0.8.0-test; do
		TARGETS=linux/$arch ALLOW_DIRTY=1 SKIP_PANEL=1 GOFLAGS=-buildvcs=false \
			"$ROOT/scripts/build-release.sh" -o "$WORK/rel/$v" "$v" 2>&1 | grep -v '^build-release: relnet_' >&2 || true
		[ -x "$WORK/rel/$v/relnet_${v}_linux_$arch" ] || die "build-release.sh $v failed"
		cp "$WORK/rel/$v/relnet_${v}_linux_$arch" "$WORK/$v"
	done
	V07=$WORK/v0.7.0
	V08=$WORK/v0.8.0-test
	cp "$V07" "$WORK/relnet-cli"
	[ "$("$V07" version)" = v0.7.0 ] && [ "$("$V08" version)" = v0.8.0-test ] || die "builds do not carry their version"
	printf '#!/bin/sh\necho "bad build: exiting 1" >&2\nexit 1\n' >"$WORK/bad-exit1"
	# shellcheck disable=SC2016 # for the generated script
	printf '#!/bin/sh\n[ "$1" = version ] && { echo hang; exit 0; }\nexec sleep infinity\n' >"$WORK/bad-hang"
	# shellcheck disable=SC2016 # for the generated script
	printf '#!/bin/sh\nn=$(cat /run/su-e75 2>/dev/null || echo 0)\necho $((n + 1)) >/run/su-e75\n[ "$n" -ge 1 ] && exec sleep infinity\nexit 75\n' >"$WORK/exit75-once"
	chmod 755 "$WORK/bad-exit1" "$WORK/bad-hang" "$WORK/exit75-once"
	info "$(wc -c <"$V07" | tr -d " ") bytes per binary"
}

start_control() {
	ip netns exec su-ctl "$WORK/relnet-cli" control -listen "$SUBNET.1:7070" -db "$WORK/ctl.db" \
		-secret-key-file "$WORK/relnet.key" -sweep 1s 2>"$WORK/ctl.log" &
	eventually 15 test -s "$WORK/relnet.admin-token" || { cat "$WORK/ctl.log" >&2; die "control did not start"; }
	export RELNET_API=$CTL_URL
	RELNET_API_TOKEN=$(cat "$WORK/relnet.admin-token")
	export RELNET_API_TOKEN
	# The token is logged before the listener is up.
	# shellcheck disable=SC2016 # $0 is for the inner bash
	eventually 15 bash -c '"$0" network create lab >/dev/null 2>&1' "$WORK/relnet-cli" || die "network create"
	KEY=$(rn authkey create -network lab -reusable -ttl 1h)
}

# install_service BACKEND
install_service() {
	RELNET_AUTH_KEY=$KEY "$V07" service install -- -control "$CTL_URL" -name db -iface relnet0 \
		-endpoint "$SUBNET.254:51820" -insecure -backend "$1" -dns off >&2
	[ "$RESTART_SEC" = 1 ] || { sed -i "s/^RestartSec=.*/RestartSec=$RESTART_SEC/" /etc/systemd/system/relnet.service && systemctl daemon-reload; }
}

start_peer() {
	ip netns exec su-b env RELNET_AUTH_KEY="$KEY" "$WORK/relnet-cli" up -control "$CTL_URL" -name bot \
		-iface relnet0 -endpoint "$SUBNET.2:51820" -insecure -state-dir "$WORK/b-state" \
		-backend "$1" -dns off >"$WORK/b.log" 2>&1 &
}

# reset: back to v0.7.0 running and pinging, no update in flight.
reset_v07() {
	systemctl stop "$UNIT"
	systemctl reset-failed "$UNIT" 2>/dev/null || true
	install -m 0755 "$V07" "$BIN"
	rm -f "$BIN".new "$BIN".new.tmp "$BIN".old "$BIN".old.tmp "$P" "$P".tmp "$P".claim "$R" "$STATE/update.json"
	systemctl start "$UNIT"
	eventually 30 pings "$DBIP" || die "reset: db not reachable on v0.7.0"
	eventually 15 version_is v0.7.0 || die "reset: control does not see v0.7.0"
}

# ---- the update steps (U2 inside the agent) ----

step1() { # relnet.new: temp file, fsync, rename
	cp "$1" "$BIN.new.tmp"
	sync "$BIN.new.tmp"
	mv -f "$BIN.new.tmp" "$BIN.new"
}
step2() { # relnet.old: hard link to the running binary
	ln -f "$BIN" "$BIN.old.tmp"
	mv -f "$BIN.old.tmp" "$BIN.old"
}
step3() { # update.pending "<deadline> 0"
	printf '%s 0\n' "$(($(date +%s) + $1))" >"$P.tmp"
	mv -f "$P.tmp" "$P"
	printf '{"from":"%s","to":"%s"}\n' v0.7.0 "$2" >"$STATE/update.json"
}
step4() { # the swap
	mv -f "$BIN.new" "$BIN"
	sync "$BIN"
	sync -f "$(dirname "$BIN")"
}
step5() { # exit 75 stand-in: graceful stop of the agent, the unit restarts it
	systemctl kill -s TERM --kill-whom=main "$UNIT"
}

# confirmed VERSION TIMEOUT: the control lists it and the agent took
# update.pending by itself.
confirmed() {
	eventually "$2" version_is "$1" && eventually 10 test ! -e "$P" && [ "$(bin_version)" = "$1" ]
}

# undone SINCE: what the launcher said (the old agent reports update.result
# and forgets it).
undone() { journalctl -u "$UNIT" --since "@${1%.*}" --no-pager -o cat | grep -E 'rolled back|interrupted before' | tail -n 1; }

# ping_gap FILE FROM TO: longest stretch without a reply, between FROM and TO (epoch s).
ping_gap() {
	awk -v a="$2" -v b="$3" '/bytes from/ { t = substr($1, 2, length($1) - 2) + 0; if (t < a || t > b) next;
		if (p) { g = t - p; if (g > m) m = g }; p = t } END { printf "%.2f", m }' "$1"
}

# ---- checks ----

s1_exit75() {
	log "== S1 exit 75 under Restart=always / on-failure + RestartForceExitStatus=75 + SuccessExitStatus=75"
	local r
	for r in always on-failure; do
		rm -f /run/su-e75
		cat >/etc/systemd/system/su-e75.service <<-EOF
		[Service]
		ExecStart=$WORK/exit75-once
		Restart=$r
		RestartSec=1
		RestartForceExitStatus=75
		SuccessExitStatus=75
		EOF
		systemctl daemon-reload
		systemctl start su-e75
		if eventually 5 grep -qx 2 /run/su-e75 && systemctl is-active -q su-e75; then
			pass "S1 Restart=$r: exit 75 → restarted ($(systemctl show -p NRestarts --value su-e75) restart, unit active, not failed)"
		else
			fail "S1 Restart=$r: exit 75 did not restart (starts=$(cat /run/su-e75 2>/dev/null), $(systemctl is-active su-e75))"
		fi
		systemctl stop su-e75
	done
}

s2_txtbsy() {
	log "== S2 writing over the running binary vs rename"
	if cp "$V08" "$BIN" 2>"$WORK/cp.err"; then
		fail "S2 cp over the running binary worked (expected ETXTBSY)"
	else
		pass "S2 cp over the running binary: $(tr -d '\n' <"$WORK/cp.err" | sed 's/.*: //') (in place is impossible: rename only)"
	fi
	[ "$(bin_version)" = v0.7.0 ] || fail "S2 the failed cp damaged the binary"
}

s3_update() {
	local backend=$1
	log "== S3 [$backend] v0.7.0 → v0.8.0-test (RestartSec=$RESTART_SEC)"
	reset_v07
	ip netns exec su-b ping -D -i 0.1 -W 1 "$DBIP" >"$WORK/ping-$backend.log" 2>&1 &
	local pp=$! td old t0 tkill tpid t1 gap
	# Handshakes only: initiation = 148 bytes of UDP payload, response = 92.
	tcpdump -i any -n -tt -l 'udp port 51820 and (udp[4:2] = 156 or udp[4:2] = 100)' >"$WORK/hs-$backend.log" 2>/dev/null &
	td=$!
	# SETTLE: the control allows one visible change every 5 s per node, and
	# the reset above has just restarted the agent.
	sleep "$SETTLE"
	old=$(main_pid)
	t0=$(now)
	step1 "$V08"
	step2
	step3 "$DEADLINE" v0.8.0-test
	step4
	tkill=$(now)
	step5
	eventually 15 bash -c "p=\$(systemctl show -p MainPID --value $UNIT); [ \"\$p\" != 0 ] && [ \"\$p\" != $old ]" || true
	tpid=$(now)
	if ! confirmed v0.8.0-test 30; then
		kill "$pp" "$td" 2>/dev/null || true
		fail "S3 [$backend] the control never listed v0.8.0-test (or did not confirm)"
		return
	fi
	t1=$(now)
	eventually 10 pings "$DBIP" || true
	sleep 2
	kill "$pp" "$td" 2>/dev/null || true
	wait "$pp" "$td" 2>/dev/null || true
	# From 1 s before: the outage needs a reply before it to be measured.
	gap=$(ping_gap "$WORK/ping-$backend.log" "$(sub "$t0" 1)" "$(now)")
	info "steps 1-4 $(sub "$tkill" "$t0") s · TERM → new MainPID $(sub "$tpid" "$tkill") s · TERM → control lists v0.8.0-test $(sub "$t1" "$tkill") s"
	info "handshakes (s after TERM): $(awk -v t="$tkill" '$1 >= t { printf "%.2f %s %s %s>%s %s; ", $1 - t, $2, $3, $5, $7, ($NF == 148 ? "init" : "resp") }' "$WORK/hs-$backend.log")"
	info "429 publishing the probe key: $(journalctl -u "$UNIT" --since "@${tkill%.*}" --no-pager | grep -c 'probe key: rate_limited' || true)"
	if ! lt "$gap" 5; then
		info "slow run, agent log:"
		journalctl -u "$UNIT" -o short-precise --since "@${tkill%.*}" --no-pager | tail -n 30 >&2
		info "slow run, peer log:"
		tail -n 12 "$WORK/b.log" >&2
	fi
	info "binary $(bin_version), .old $("$BIN.old" version), update.json $(cat "$STATE/update.json")"
	if lt "$(sub "$t1" "$t0")" 30; then
		pass "S3 [$backend] update total $(sub "$t1" "$t0") s (< 30 s)"
	else
		fail "S3 [$backend] update total $(sub "$t1" "$t0") s (≥ 30 s)"
	fi
	if lt "$gap" 5; then
		pass "S3 [$backend] longest gap without ping through the tunnel $gap s (< 5 s)"
	else
		fail "S3 [$backend] longest gap without ping through the tunnel $gap s (≥ 5 s)"
	fi
	echo "$backend total=$(sub "$t1" "$t0") gap=$gap proc=$(sub "$tpid" "$tkill")" >>"$WORK/summary"
}

# s_rollback NAME BAD LIMIT
s_rollback() {
	local name=$1 bad=$2 limit=$3
	log "== $name new binary = $(basename "$bad") (deadline $DEADLINE s, max 3 starts)"
	reset_v07
	local t0 t1
	t0=$(now)
	step1 "$bad"
	step2
	step3 "$DEADLINE" v0.8.0-test
	step4
	step5
	if eventually "$limit" bash -c "[ \"\$($BIN version 2>/dev/null)\" = v0.7.0 ] && systemctl is-active -q $UNIT && ip netns exec su-b ping -c 1 -W 1 $DBIP >/dev/null 2>&1"; then
		t1=$(now)
		pass "$name back on v0.7.0 and pinging after $(sub "$t1" "$t0") s (< $limit s); $(undone "$t0"); NRestarts=$(systemctl show -p NRestarts --value "$UNIT")"
		echo "$name rollback=$(sub "$t1" "$t0") $(undone "$t0")" >>"$WORK/summary"
	else
		fail "$name not back on v0.7.0 within $limit s (binary $(bin_version), unit $(systemctl is-active "$UNIT"), $(undone "$t0"))"
	fi
	[ ! -e "$P" ] && [ ! -e "$P.claim" ] || fail "$name update.pending left behind"
}

# s6_kill K: kill -9 the agent right after step K (1a = halfway through
# writing relnet.new). The unit must always find a binary that starts.
s6_kill() {
	local k=$1 want=$2 old t0
	reset_v07
	old=$(main_pid)
	case $k in
	1a) head -c 4000000 "$V08" >"$BIN.new.tmp" ;;
	1) step1 "$V08" ;;
	2) step1 "$V08" && step2 ;;
	3) step1 "$V08" && step2 && step3 "$KILL_DEADLINE" v0.8.0-test ;;
	4) step1 "$V08" && step2 && step3 "$KILL_DEADLINE" v0.8.0-test && step4 ;;
	esac
	t0=$(now)
	kill -9 "$old"
	local got runnable
	runnable=$(bin_version)
	if ! eventually 20 bash -c "p=\$(systemctl show -p MainPID --value $UNIT); [ \"\$p\" != 0 ] && [ \"\$p\" != $old ]"; then
		fail "S6 kill -9 after step $k: the unit did not start again ($(systemctl is-active "$UNIT"))"
		return
	fi
	[ "$want" = v0.8.0-test ] && confirmed v0.8.0-test 30 || true
	eventually 30 pings "$DBIP" || true
	eventually 15 version_is "$want" || true
	got=$(agent_version)
	if [ "$runnable" != NOT-RUNNABLE ] && [ "$got" = "$want" ] && pings "$DBIP" && active; then
		pass "S6 kill -9 after step $k: relnet on disk runnable ($runnable), agent back as $got in $(sub "$(now)" "$t0") s; launcher: $(undone "$t0" || true); left: $(cd /usr/local/bin && echo relnet.*)"
	else
		fail "S6 kill -9 after step $k: on disk $runnable, agent $got (want $want), unit $(systemctl is-active "$UNIT")"
	fi
}

s7_naive() {
	log "== S7 same exit-1 binary, unit with systemd's defaults (RestartSec=100ms, StartLimitBurst=5/10s), no launcher"
	cat >/etc/systemd/system/su-naive.service <<-EOF
	[Service]
	ExecStart=$WORK/bad-exit1
	Restart=always
	EOF
	systemctl daemon-reload
	systemctl start su-naive || true
	sleep 3
	local st res
	st=$(systemctl is-active su-naive || true)
	res=$(systemctl show -p Result --value su-naive)
	# Result keeps the first failure (exit-code); the journal says why it stopped.
	if [ "$st" = failed ] && journalctl -u su-naive --no-pager | grep -q 'Start request repeated too quickly'; then
		pass "S7 defaults: unit $st ($res, \"Start request repeated too quickly\") after 3 s: it would stay down for good → the contract sets StartLimitIntervalSec=0 and RestartSec"
	else
		fail "S7 defaults: unit $st ($res)"
	fi
	systemctl stop su-naive 2>/dev/null || true
	systemctl reset-failed su-naive 2>/dev/null || true
}

s8_uninstall() {
	log "== S8 relnet service uninstall, then -purge"
	local out left
	out=$("$V07" service status -json)
	[ "$(jq -r .running <<<"$out")" = true ] || fail "S8 status before: $out"
	"$V07" service uninstall >&2 || fail "S8 uninstall"
	left=$(ls -d /etc/systemd/system/relnet.service "$LAUNCH" "$ETC" "$BIN.old" "$P" 2>/dev/null || true)
	if [ -z "$left" ] && ! active && ! ip link show relnet0 >/dev/null 2>&1 && [ -x "$BIN" ] && [ -s "$STATE/relnet0/state.json" ]; then
		pass "S8 uninstall: no unit, launcher, arguments, process or interface; binary and node state stay"
	else
		fail "S8 uninstall left: $left; unit $(systemctl is-active "$UNIT"); $(ip -br link show relnet0 2>&1)"
	fi
	"$V07" service uninstall -purge >&2 || fail "S8 purge"
	if [ ! -e "$BIN" ] && [ ! -e "$STATE" ]; then pass "S8 -purge: binary and state gone"; else fail "S8 -purge left $(ls -d "$BIN" "$STATE" 2>/dev/null)"; fi
}

kernel_available() {
	modprobe wireguard 2>/dev/null || true
	ip link add rn-wgprobe type wireguard 2>/dev/null || return 1
	ip link del rn-wgprobe
}

run() {
	[ "$(id -u)" = 0 ] || die "needs root"
	[ "$(cat /proc/1/comm)" = systemd ] || die "needs systemd as PID 1 (scripts/dev-linux.sh selfupdate-spike)"
	trap '[ "${KEEP:-}" = 1 ] || lab_down' EXIT
	log "systemd $(systemctl --version | head -1 | awk '{print $2}'); $(uname -sr); $(go version | awk '{print $3}')"
	lab_up
	build
	s1_exit75
	start_control
	local first=1 b i
	for b in $BACKENDS; do
		if [ "$b" = kernel ] && ! kernel_available; then
			log "SKIP kernel backend: no wireguard link support"
			continue
		fi
		if [ -z "$first" ]; then
			systemctl stop "$UNIT"
			pkill -f "relnet-cli up" || true
			sleep 1
		fi
		install_service "$b"
		start_peer "$b"
		eventually 30 bash -c "[ -n \"\$($WORK/relnet-cli nodes list -network lab -json | jq -r '.[] | select(.name == \"db\") | .ip')\" ]" || die "db did not register"
		DBIP=$(rn nodes list -network lab -json | jq -r '.[] | select(.name == "db") | .ip')
		eventually 30 pings "$DBIP" || die "[$b] bot cannot ping db ($DBIP) through the tunnel"
		info "[$b] db $DBIP on v0.7.0 under $UNIT.service"
		[ -z "$first" ] || s2_txtbsy
		for ((i = 0; i < REPEAT; i++)); do s3_update "$b"; done
		if [ -n "$first" ] && [ "${ONLY_UPDATE:-}" != 1 ]; then
			s_rollback S4 "$WORK/bad-exit1" 90
			s_rollback S5 "$WORK/bad-hang" 90
			log "== S6 kill -9 after each step (deadline $KILL_DEADLINE s)"
			s6_kill 1a v0.7.0
			s6_kill 1 v0.7.0
			s6_kill 2 v0.7.0
			s6_kill 3 v0.7.0
			s6_kill 4 v0.8.0-test
		fi
		first=
	done
	[ "${ONLY_UPDATE:-}" = 1 ] || s7_naive
	s8_uninstall
	log "== summary"
	cat "$WORK/summary" >&2 2>/dev/null || true
	[ "$FAILS" = 0 ] || die "$FAILS checks failed"
	log "spike-selfupdate: all checks PASS"
}

case ${1:-run} in
run) run ;;
*)
	log "usage: $0 [docker|docker-test|run]"
	exit 2
	;;
esac

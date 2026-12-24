#!/usr/bin/env bash
# M8 F0 spike SP3: SP2 under launchd on a real Mac.
# Manual, with sudo:
#
#   sudo scripts/spike-selfupdate-macos.sh
#
# Same sequence as scripts/spike-selfupdate.sh (relnet.new, hard link
# relnet.old, update.pending, rename, exit 75 → here SIGTERM) on what
# `relnet service install` writes (plist, launcher, arguments); the new agent
# confirms the update by itself:
#
#   M1 exit 75 under KeepAlive, and the respawn delay with launchd's default
#      ThrottleInterval (10 s) vs ThrottleInterval=1
#   M3 v0.7.0 → v0.8.0-test: total time, PID gap, seconds without ping (*)
#   M4 new binary exits 1 → back to .old (< 90 s)
#   M5 new binary hangs → back at the deadline (< 90 s)
#   M6 kill -9 after each step → always a binary that starts
#   M7 uninstall: launchctl print clean, no files left
#
# By default it runs its own control on 127.0.0.1 and has no second node,
# so (*) is measured only if you give a real network with a peer to ping:
#   RELNET_API, RELNET_API_TOKEN (admin of that network), SPIKE_NETWORK,
#   SPIKE_AUTHKEY (reusable key of SPIKE_NETWORK), SPIKE_PING (mesh IP of a
#   node of that network that answers ping), and SPIKE_CONTROL (the URL the
#   agent uses; default RELNET_API).
#
# It refuses to run if /usr/local/bin/relnet, the com.relnet.agent daemon or
# anything else of relnet service already exists. The service's paths are the
# real ones (they are what is being tested); the node's state goes to a spike
# directory, /Library/Application Support/relnet-spike-su, so another node's
# state is never touched. Everything the spike made is removed at the end
# (KEEP=1 to leave it), with relnet service uninstall -purge.
# Env: DEADLINE (60), KILL_DEADLINE (20), GO (go binary for the builds).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=/tmp/relnet-spike-su-mac
LABEL=com.relnet.agent
PLIST=/Library/LaunchDaemons/$LABEL.plist
E75=com.relnet.spike-e75
BIN=/usr/local/bin/relnet
LAUNCH=/usr/local/libexec/relnet/launch
ETC=/etc/relnet
STATE="/Library/Application Support/relnet"
NODE_STATE="/Library/Application Support/relnet-spike-su"
P=$STATE/update.pending
R=$STATE/update.result
LOGF=/var/log/relnet.log
DEADLINE=${DEADLINE:-60}
KILL_DEADLINE=${KILL_DEADLINE:-20}
FAILS=0

log() { printf '%s\n' "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }
pass() { log "PASS $*"; echo "PASS $*" >>"$WORK/summary"; }
fail() { log "FAIL $*"; echo "FAIL $*" >>"$WORK/summary"; FAILS=$((FAILS + 1)); }
info() { log "     $*"; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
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
agent_version() { rn nodes list -network "$NET" -json 2>/dev/null | /usr/bin/python3 -c '
import json, sys
for n in json.load(sys.stdin) or []:
    if n.get("name") == sys.argv[1]: print(n.get("agent_version") or "")' "$NAME"; }
version_is() { [ "$(agent_version)" = "$1" ]; }
bin_version() { "$BIN" version 2>/dev/null || echo NOT-RUNNABLE; }
job_pid() { launchctl print "system/$1" 2>/dev/null | awk '$1 == "pid" && $2 == "=" { print $3; exit }'; }
new_pid() { local p; p=$(job_pid "$LABEL"); [ -n "$p" ] && [ "$p" != "$1" ]; }
pings() { [ -z "${SPIKE_PING:-}" ] || ping -c 1 -t 1 "$SPIKE_PING" >/dev/null 2>&1; }

# ---- setup ----

preflight() {
	[ "$(id -u)" = 0 ] || die "run with sudo"
	[ "$(uname -s)" = Darwin ] || die "macOS only (Linux: scripts/dev-linux.sh selfupdate-spike)"
	[ -n "${SUDO_USER:-}" ] || die "run with sudo from your user (the builds run as \$SUDO_USER)"
	[ ! -e "$BIN" ] || die "$BIN exists: move it away first (this spike installs its own)"
	! launchctl print "system/$LABEL" >/dev/null 2>&1 || die "daemon $LABEL already loaded"
	local f
	for f in "$PLIST" "$LAUNCH" "$ETC/up.args" "$ETC/authkey" "$P" "$R" "$STATE/update.json" "$NODE_STATE" "$LOGF"; do
		[ ! -e "$f" ] || die "$f exists: this spike only runs on a Mac without relnet service"
	done
	if [ -z "${GO:-}" ]; then
		for GO in "$(command -v go || true)" /usr/local/go/bin/go /opt/homebrew/bin/go; do
			[ -x "$GO" ] && break
		done
	fi
	[ -x "$GO" ] || die "no go binary (GO=/path/to/go)"
	if [ -n "${SPIKE_PING:-}" ]; then
		: "${RELNET_API:?}" "${RELNET_API_TOKEN:?}" "${SPIKE_NETWORK:?}" "${SPIKE_AUTHKEY:?}"
	fi
}

build() {
	log "== building v0.7.0 and v0.8.0-test (scripts/build-release.sh, as $SUDO_USER)"
	rm -rf "$WORK"
	mkdir -p "$WORK/rel"
	chown "$SUDO_USER" "$WORK/rel"
	local arch v
	arch=$(uname -m)
	[ "$arch" = x86_64 ] && arch=amd64
	for v in v0.7.0 v0.8.0-test; do
		sudo -H -u "$SUDO_USER" env GO="$GO" TARGETS="darwin/$arch" ALLOW_DIRTY=1 SKIP_PANEL=1 \
			bash "$ROOT/scripts/build-release.sh" -o "$WORK/rel/$v" "$v" 2>/dev/null ||
			die "build-release.sh $v failed"
		cp "$WORK/rel/$v/relnet_${v}_darwin_$arch" "$WORK/$v"
	done
	V07=$WORK/v0.7.0
	V08=$WORK/v0.8.0-test
	cp "$V07" "$WORK/relnet-cli"
	[ "$("$V07" version)" = v0.7.0 ] && [ "$("$V08" version)" = v0.8.0-test ] || die "builds do not carry their version"
	printf '#!/bin/sh\necho "bad build: exiting 1" >&2\nexit 1\n' >"$WORK/bad-exit1"
	# shellcheck disable=SC2016 # for the generated script
	printf '#!/bin/sh\n[ "$1" = version ] && { echo hang; exit 0; }\nexec sleep 100000\n' >"$WORK/bad-hang"
	# shellcheck disable=SC2016 # for the generated script
	printf '#!/bin/sh\nn=$(cat %s/e75 2>/dev/null || echo 0)\necho $((n + 1)) >%s/e75\ndate +%%s >>%s/e75.times\n[ "$n" -ge 2 ] && exec sleep 100000\nexit 75\n' \
		"$WORK" "$WORK" "$WORK" >"$WORK/exit75"
	chmod 755 "$WORK/bad-exit1" "$WORK/bad-hang" "$WORK/exit75"
}

start_control() {
	if [ -n "${SPIKE_PING:-}" ]; then
		NET=$SPIKE_NETWORK KEY=$SPIKE_AUTHKEY CONTROL=${SPIKE_CONTROL:-$RELNET_API}
		return
	fi
	"$WORK/relnet-cli" control -listen 127.0.0.1:7179 -db "$WORK/ctl.db" \
		-secret-key-file "$WORK/relnet.key" -sweep 1s 2>"$WORK/ctl.log" &
	CTL_PID=$!
	eventually 15 test -s "$WORK/relnet.admin-token" || die "control did not start"
	export RELNET_API=http://127.0.0.1:7179
	RELNET_API_TOKEN=$(cat "$WORK/relnet.admin-token")
	export RELNET_API_TOKEN
	NET=spike CONTROL=$RELNET_API
	rn network create "$NET" >/dev/null
	KEY=$(rn authkey create -network "$NET" -reusable -ttl 1h)
}

plist() { # plist LABEL THROTTLE PROGRAM...
	local label=$1 throttle=$2 a
	shift 2
	{
		printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
		printf '<plist version="1.0"><dict>\n<key>Label</key><string>%s</string>\n<key>ProgramArguments</key><array>\n' "$label"
		for a; do printf '  <string>%s</string>\n' "$a"; done
		printf '</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n'
		[ -z "$throttle" ] || printf '<key>ThrottleInterval</key><integer>%s</integer>\n' "$throttle"
		printf '<key>ExitTimeOut</key><integer>15</integer>\n'
		printf '<key>StandardOutPath</key><string>%s</string>\n<key>StandardErrorPath</key><string>%s</string>\n</dict></plist>\n' "$WORK/e75.log" "$WORK/e75.log"
	}
}

install_service() {
	local extra=()
	case $CONTROL in http://127.0.0.1* | https://*) ;; *) extra=(-insecure) ;; esac
	INSTALLED=1
	RELNET_AUTH_KEY=$KEY "$V07" service install -- -control "$CONTROL" -name "$NAME" -dns off \
		-state-dir "$NODE_STATE" ${extra[@]+"${extra[@]}"}
}

reset_v07() {
	launchctl bootout "system/$LABEL" 2>/dev/null || true
	eventually 20 bash -c "! launchctl print system/$LABEL >/dev/null 2>&1" || true
	install -m 0755 "$V07" "$BIN"
	rm -f "$BIN".new "$BIN".new.tmp "$BIN".old "$BIN".old.tmp "$P" "$P".tmp "$P".claim "$R" "$STATE/update.json"
	launchctl bootstrap system "$PLIST"
	eventually 30 version_is v0.7.0 || die "reset: the control does not list $NAME on v0.7.0"
	eventually 30 pings || die "reset: no ping to $SPIKE_PING"
}

step1() { cp "$1" "$BIN.new.tmp" && sync && mv -f "$BIN.new.tmp" "$BIN.new"; }
step2() { ln -f "$BIN" "$BIN.old.tmp" && mv -f "$BIN.old.tmp" "$BIN.old"; }
step3() {
	printf '%s 0\n' "$(($(date +%s) + $1))" >"$P.tmp" && mv -f "$P.tmp" "$P"
	printf '{"from":"v0.7.0","to":"%s"}\n' "$2" >"$STATE/update.json"
}
step4() { mv -f "$BIN.new" "$BIN" && sync; }
step5() { kill -TERM "$(job_pid "$LABEL")"; }
# confirmed VERSION TIMEOUT: the control lists it and the agent took
# update.pending by itself.
confirmed() { eventually "$2" version_is "$1" && eventually 10 test ! -e "$P" && [ "$(bin_version)" = "$1" ]; }
# undone: what the launcher said last (the old agent reports update.result
# and forgets it).
undone() { grep -E 'rolled back|interrupted before' "$LOGF" | tail -n 1; }

# ping_gap FILE: longest stretch without a reply (ping --apple-time lines).
ping_gap() {
	awk '/bytes from/ { split($1, h, ":"); t = h[1] * 3600 + h[2] * 60 + h[3];
		if (p) { g = t - p; if (g > m) m = g }; p = t } END { printf "%.2f", m }' "$1"
}

# ---- checks ----

m1_exit75() {
	log "== M1 exit 75 under KeepAlive: default ThrottleInterval vs 1"
	local th times
	for th in "" 1; do
		rm -f "$WORK/e75" "$WORK/e75.times"
		plist "$E75" "$th" "$WORK/exit75" >"/Library/LaunchDaemons/$E75.plist"
		launchctl bootstrap system "/Library/LaunchDaemons/$E75.plist"
		if eventually 40 grep -qx 3 "$WORK/e75"; then
			times=$(tr '\n' ' ' <"$WORK/e75.times")
			pass "M1 ThrottleInterval=${th:-default}: exit 75 → respawned twice; start times $times(gaps $(awk 'NR > 1 { printf "%d s ", $1 - p } { p = $1 }' "$WORK/e75.times"))"
		else
			fail "M1 ThrottleInterval=${th:-default}: not respawned (starts $(cat "$WORK/e75" 2>/dev/null))"
		fi
		launchctl bootout "system/$E75" 2>/dev/null || true
		rm -f "/Library/LaunchDaemons/$E75.plist"
	done
}

m3_update() {
	log "== M3 v0.7.0 → v0.8.0-test"
	reset_v07
	local pp="" old t0 tkill tpid t1 gap=n/a
	if [ -n "${SPIKE_PING:-}" ]; then
		ping --apple-time -i 0.1 "$SPIKE_PING" >"$WORK/ping.log" 2>&1 &
		pp=$!
		sleep 2
	fi
	old=$(job_pid "$LABEL")
	t0=$(now)
	step1 "$V08" && step2 && step3 "$DEADLINE" v0.8.0-test && step4
	tkill=$(now)
	step5
	eventually 30 new_pid "$old" || true
	tpid=$(now)
	if ! confirmed v0.8.0-test 30; then
		[ -z "$pp" ] || kill "$pp"
		fail "M3 the control never listed v0.8.0-test"
		return
	fi
	t1=$(now)
	if [ -n "$pp" ]; then
		eventually 10 pings || true
		sleep 2
		kill "$pp" 2>/dev/null || true
		gap=$(ping_gap "$WORK/ping.log")
	fi
	info "steps 1-4 $(sub "$tkill" "$t0") s · TERM → new PID $(sub "$tpid" "$tkill") s · TERM → control lists v0.8.0-test $(sub "$t1" "$tkill") s · ping gap $gap s"
	if [ -z "$(xattr "$BIN" 2>/dev/null)" ]; then pass "M3 no extended attributes (no quarantine) on the new binary"; else fail "M3 xattrs on $BIN: $(xattr "$BIN" | tr '\n' ' ')"; fi
	if lt "$(sub "$t1" "$t0")" 30; then pass "M3 update total $(sub "$t1" "$t0") s (< 30 s)"; else fail "M3 update total $(sub "$t1" "$t0") s"; fi
	if [ "$gap" = n/a ]; then
		info "M3 no SPIKE_PING: tunnel gap not measured (PID gap $(sub "$tpid" "$tkill") s)"
	elif lt "$gap" 5; then pass "M3 longest gap without ping $gap s (< 5 s)"; else fail "M3 longest gap without ping $gap s"; fi
}

m_rollback() { # NAME BAD
	log "== $1 new binary = $(basename "$2") (deadline $DEADLINE s)"
	reset_v07
	local t0
	t0=$(now)
	step1 "$2" && step2 && step3 "$DEADLINE" v0.8.0-test && step4 && step5
	if eventually 90 bash -c "[ \"\$($BIN version 2>/dev/null)\" = v0.7.0 ] && [ -n \"\$(launchctl print system/$LABEL | awk '\$1 == \"pid\"')\" ]" &&
		eventually 30 version_is v0.7.0 && eventually 20 pings; then
		pass "$1 back on v0.7.0 after $(sub "$(now)" "$t0") s (< 90 s); $(undone)"
	else
		fail "$1 not back on v0.7.0 (binary $(bin_version), $(undone))"
	fi
}

m6_kill() { # STEP WANT
	local k=$1 want=$2 old t0 runnable
	reset_v07
	old=$(job_pid "$LABEL")
	case $k in
	1a) head -c 4000000 "$V08" >"$BIN.new.tmp" ;;
	1) step1 "$V08" ;;
	2) step1 "$V08" && step2 ;;
	3) step1 "$V08" && step2 && step3 "$KILL_DEADLINE" v0.8.0-test ;;
	4) step1 "$V08" && step2 && step3 "$KILL_DEADLINE" v0.8.0-test && step4 ;;
	esac
	t0=$(now)
	kill -9 "$old"
	runnable=$(bin_version)
	eventually 30 new_pid "$old" || { fail "M6 kill -9 after step $k: launchd did not respawn"; return; }
	[ "$want" = v0.8.0-test ] && confirmed v0.8.0-test 30 || true
	eventually 30 version_is "$want" || true
	if [ "$runnable" != NOT-RUNNABLE ] && version_is "$want" && pings; then
		pass "M6 kill -9 after step $k: on disk $runnable, agent back as $want in $(sub "$(now)" "$t0") s; launcher: $(undone || true)"
	else
		fail "M6 kill -9 after step $k: on disk $runnable, agent $(agent_version) (want $want)"
	fi
}

cleanup() {
	# Only what this run installed (preflight found none of it).
	if [ -n "${INSTALLED:-}" ]; then
		"$V07" service uninstall -purge || fail "relnet service uninstall -purge"
		rm -rf "$NODE_STATE" "$LOGF"
		INSTALLED=
	fi
	launchctl bootout "system/$E75" 2>/dev/null || true
	rm -f "/Library/LaunchDaemons/$E75.plist"
	[ -z "${CTL_PID:-}" ] || kill "$CTL_PID" 2>/dev/null || true
}

m7_uninstall() {
	log "== M7 relnet service uninstall -purge"
	cleanup
	local left=""
	launchctl print "system/$LABEL" >/dev/null 2>&1 && left="$left launchctl:$LABEL"
	for f in "$PLIST" "$BIN" "$BIN.old" "$LAUNCH" "$ETC/up.args" "$ETC/authkey" "$P" "$NODE_STATE"; do
		[ ! -e "$f" ] || left="$left $f"
	done
	pgrep -f "$LAUNCH" >/dev/null && left="$left process:launcher"
	if [ -z "$left" ]; then pass "M7 uninstall: launchctl print system/$LABEL → not found, no files, no processes"; else fail "M7 left:$left"; fi
}

main() {
	preflight
	trap '[ "${KEEP:-}" = 1 ] || cleanup' EXIT
	build
	log "$(sw_vers -productName) $(sw_vers -productVersion) $(uname -m); $("$GO" version | awk '{print $3}')"
	NAME=spike-su-$(hostname -s | tr -c 'a-zA-Z0-9\n' - | tr '[:upper:]' '[:lower:]')
	m1_exit75
	start_control
	install_service
	eventually 30 version_is v0.7.0 || die "the agent did not register as v0.7.0 (log: $LOGF)"
	info "$NAME on v0.7.0 under launchd ($LABEL), control $CONTROL"
	m3_update
	m_rollback M4 "$WORK/bad-exit1"
	m_rollback M5 "$WORK/bad-hang"
	log "== M6 kill -9 after each step (deadline $KILL_DEADLINE s)"
	m6_kill 1a v0.7.0
	m6_kill 1 v0.7.0
	m6_kill 2 v0.7.0
	m6_kill 3 v0.7.0
	m6_kill 4 v0.8.0-test
	m7_uninstall
	log "== summary"
	cat "$WORK/summary" >&2
	[ "$FAILS" = 0 ] || die "$FAILS checks failed"
	log "spike-selfupdate-macos: all checks PASS"
}

main "$@"

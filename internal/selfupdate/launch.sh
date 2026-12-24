#!/bin/sh
# The launcher `relnet service install` puts in front of `relnet up`: the
# same POSIX sh under systemd (ExecStart=) and launchd (ProgramArguments),
# embedded in the binary (internal/selfupdate, stream U) and installed as
# /usr/local/libexec/relnet/launch. Contract: docs/PROTOCOL-M8.md
# "Cambio de binario y vuelta atrás".
#
# It is the only piece that does not depend on the binary being updated:
# a new binary that crashes at start cannot also break its own rollback.
#
#   1. Prestart. With an update pending (update.pending = "<deadline> <starts>",
#      written by the old agent before the swap):
#      - relnet and relnet.old are still the same file: the swap never
#        happened (the old agent died before it) → forget the update;
#      - start number MAX+1, or past the deadline → roll back now;
#      - else count this start and arm the guard.
#   2. Guard (background, same process group / cgroup as the agent): at the
#      deadline, if the update is still pending, roll back and SIGTERM the
#      agent; the supervisor starts the old binary. It dies with the agent.
#   3. exec relnet up <one argument per line of up.args>.
#
# The agent confirms ("healthy" = map received + PATCH with the new version)
# by removing update.pending. Rolling back first renames it to .claim: one
# rename and one unlink of the same name, so exactly one of the two wins. A
# .claim found at start is a rollback cut short: it is finished first.
# Every write is a temp file + rename, and relnet.old is a hard link made
# before the swap: at any instant relnet is a whole binary, old or new.
#
# Env (the unit sets the first three; the defaults are Linux's):
# RELNET_SVC_BIN, RELNET_SVC_ARGS, RELNET_SVC_STATE, RELNET_SVC_MAX_STARTS.
set -u
BIN=${RELNET_SVC_BIN:-/usr/local/libexec/relnet/relnet}
ARGS=${RELNET_SVC_ARGS:-/etc/relnet/up.args}
DIR=${RELNET_SVC_STATE:-/var/lib/relnet}
MAX=${RELNET_SVC_MAX_STARTS:-3}
P=$DIR/update.pending
R=$DIR/update.result

log() { echo "relnet-launch: $*" >&2; }

# result STATE REASON: what the next agent reports (update_status).
result() {
	printf '%s %s %s\n' "$1" "$2" "$(date +%s)" >"$R.tmp" && mv -f "$R.tmp" "$R"
}

# rollback REASON: claim the pending update, then undo it.
rollback() {
	mv "$P" "$P.claim" 2>/dev/null || return 1
	undo "$1"
}

# undo REASON: put relnet.old back. The claim goes last, so a launcher
# killed anywhere in here is finished by the next one.
undo() {
	if [ -x "$BIN.old" ] && ! [ "$BIN" -ef "$BIN.old" ]; then
		mv -f "$BIN.old" "$BIN"
	fi
	result rolled_back "$1"
	rm -f "$P.claim"
	log "rolled back to the previous binary ($1)"
}

# pending FILE: sets deadline and starts; garbage = 0 (late: fails closed).
pending() {
	deadline="" starts=""
	read -r deadline starts <"$1" || true
	case "$deadline" in '' | *[!0-9]*) deadline=0 ;; esac
	case "$starts" in '' | *[!0-9]*) starts=0 ;; esac
	now=$(date +%s)
}

# A rollback cut short: at the deadline the agent's own watchdog may end it
# while the guard is at work, and the supervisor then kills the guard.
if [ -f "$P.claim" ]; then
	pending "$P.claim"
	if [ "$now" -lt "$deadline" ] && [ "$starts" -ge "$MAX" ]; then
		undo crash_loop
	else
		undo deadline
	fi
fi

guard=
if [ -f "$P" ]; then
	if [ "$BIN" -ef "$BIN.old" ]; then
		rm -f "$P"
		result interrupted no_swap
		log "update interrupted before the swap; keeping this binary"
	else
		pending "$P"
		starts=$((starts + 1))
		if [ "$starts" -gt "$MAX" ]; then
			rollback crash_loop || true
		elif [ "$now" -ge "$deadline" ]; then
			rollback deadline || true
		else
			printf '%s %s\n' "$deadline" "$starts" >"$P.tmp" && mv -f "$P.tmp" "$P"
			guard=$((deadline - now))
			# The clock went back: never wait more than HealthyWithin.
			[ "$guard" -le 60 ] || guard=60
			log "update pending: start $starts of $MAX, $guard s to confirm"
		fi
	fi
fi

if [ -n "$guard" ]; then
	me=$$
	(
		# Only a sleep that ran to the end acts: a killed sleep (the agent
		# stopped, the supervisor cleaning up) must not roll back early.
		sleep "$guard" || exit 0
		if rollback deadline; then kill -TERM "$me"; fi
	) &
fi

set --
if [ -f "$ARGS" ]; then
	while IFS= read -r a || [ -n "$a" ]; do
		[ -z "$a" ] || set -- "$@" "$a"
	done <"$ARGS"
fi
exec "$BIN" up "$@"

#!/usr/bin/env bash
# Shared helpers for the manual M7 checklists (SP9, SP10): each step prints
# what to do, waits, and records PASS/FAIL/SKIP plus an optional note
# (a measured number). The summary goes to stdout and to $CHECKLIST_OUT
# (default ./checklist-<name>-<date>.txt) to paste into the integration commit.
set -euo pipefail

results=()
step() { # step <id> <what to do and how to tell it worked>
	local id=$1 ans note
	shift
	printf '\n== %s\n%s\n' "$id" "$*"
	while :; do
		read -r -p "[p]ass / [f]ail / [s]kip: " ans </dev/tty
		case $ans in p | f | s) break ;; esac
	done
	read -r -p "note (figure, error; empty = none): " note </dev/tty
	case $ans in p) ans=PASS ;; f) ans=FAIL ;; s) ans=SKIP ;; esac
	results+=("$ans  $id${note:+  — $note}")
}
summary() { # summary <name>
	local out=${CHECKLIST_OUT:-./checklist-$1-$(date +%Y%m%d-%H%M).txt}
	{
		echo "# $1 $(date -u +%Y-%m-%dT%H:%MZ) $(uname -srm)"
		printf '%s\n' "${results[@]}"
	} | tee "$out"
	echo "saved: $out"
	! printf '%s\n' "${results[@]}" | grep -q '^FAIL'
}

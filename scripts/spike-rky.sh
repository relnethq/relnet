#!/usr/bin/env bash
# M8 SP5 (spike): measure the relay gap of a key rotation.
#
#   scripts/spike-rky.sh [N] [TEST]
#   scripts/spike-rky.sh analyze RUN.JSON [TEST]   (only the summary of a run)
#   scripts/spike-rky.sh ab DIR_A DIR_B [N] [TEST]  (two trees, alternating)
#
# ab is the fair comparison on a machine other work also loads: the two
# trees' -race test binaries run in turns next to the same load loop.
#
# Runs TEST (default TestM4bRotateRelay) N times (default 20) with -race
# while a load loop runs other e2e and control tests under -race next to it
# (the "suite in parallel"), then prints one line
# per run (pass/fail, longest gap of each echo stream, relay closes of the
# rotating node) and a summary: passes, gaps p50/p99/max, CloseDenied and
# relay reconnections.
#
# Env: LOAD=0 turns the load off; OUT (default a temp dir) keeps the JSON.
# Needs jq. No root.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

analyze() { # analyze RUN.JSON TEST OUTDIR

# One line per run: run# result gap(b→a) gap(c→a) denied reconnects.
jq -r --arg t "$2" 'select(.Test==$t) |
	if .Action=="run" then "RUN"
	elif .Action=="pass" or .Action=="fail" then "END " + .Action
	elif .Action=="output" then "OUT " + .Output else empty end' "$1" |
	awk '
	function gapms(s,   v) {
		if (s ~ /ms$/) { sub(/ms$/, "", s); return s + 0 }
		if (s ~ /µs$/) { return 0 }
		if (s ~ /m[0-9.]+s$/) { split(s, p, "m"); sub(/s$/, "", p[2]); return p[1] * 60000 + p[2] * 1000 }
		sub(/s$/, "", s); return s * 1000
	}
	/^RUN/ { n++; gb[n] = gc[n] = -1; den[n] = rec[n] = 0 }
	/^OUT/ && /b → a: .*longest gap/ { for (i = 1; i <= NF; i++) if ($i == "gap") gb[n] = gapms($(i + 1)) }
	/^OUT/ && /c → a: .*longest gap/ { for (i = 1; i <= NF; i++) if ($i == "gap") gc[n] = gapms($(i + 1)) }
	/^OUT/ && /control: relay: peers of node .*\(closing\)/ { den[n]++ }
	/^OUT/ && / a: relay: connection lost/ { rec[n]++ }
	/^END/ { res[n] = $2 }
	END {
		for (i = 1; i <= n; i++) printf "run %d %s gap_b=%dms gap_c=%dms close_denied=%d a_reconnects=%d\n", i, (res[i] == "" ? "running" : res[i]), gb[i], gc[i], den[i], rec[i]
	}' | tee "$3/runs.txt"

awk '
	{ n++; if ($3 == "pass") ok++; if ($3 == "fail") ko++
	  for (f = 4; f <= 5; f++) { split($f, kv, "="); v = kv[2]; sub(/ms$/, "", v); if (v + 0 >= 0) g[++m] = v + 0 }
	  split($6, d, "="); den += d[2]; split($7, r, "="); rec += r[2] }
	END {
		for (i = 1; i <= m; i++) for (j = i + 1; j <= m; j++) if (g[j] < g[i]) { t = g[i]; g[i] = g[j]; g[j] = t }
		p50 = g[int(m * 0.50 + 0.999)]; p99 = g[int(m * 0.99 + 0.999)] # nearest rank
		printf "SUMMARY runs=%d pass=%d fail=%d gaps=%d p50=%.0fms p99=%.0fms max=%.0fms close_denied=%d a_reconnects=%d\n", n, ok, ko, m, p50, p99, g[m], den, rec
	}' "$3/runs.txt"
}

if [ "${1:-}" = analyze ]; then
	d=$(mktemp -d)
	analyze "$2" "${3:-TestM4bRotateRelay}" "$d"
	exit 0
fi

AB=0
if [ "${1:-}" = ab ]; then
	AB=1
	DIR_A=$(cd "$2" && pwd)
	DIR_B=$(cd "$3" && pwd)
	shift 3
fi
N=${1:-20}
TEST=${2:-TestM4bRotateRelay}
OUT=${OUT:-$(mktemp -d)}
cd "$ROOT"
if [ $AB = 1 ]; then
	(cd "$DIR_A" && go test -race -c -o "$OUT/a.test" ./internal/e2e)
	(cd "$DIR_B" && go test -race -c -o "$OUT/b.test" ./internal/e2e)
fi
load_pid=
if [ "${LOAD:-1}" != 0 ]; then
	(
		while :; do
			go test -race -count=1 -run 'TestM4a|TestM4bRotateDirect|TestM3|TestM6' ./internal/e2e >/dev/null 2>&1 || true
			go test -race -count=1 ./internal/pathbind ./internal/relay >/dev/null 2>&1 || true
		done
	) &
	load_pid=$!
	trap 'kill $load_pid 2>/dev/null; pkill -P $load_pid 2>/dev/null || true' EXIT
fi

start=$(date +%s)
if [ $AB = 1 ]; then
	: >"$OUT/a.json"
	: >"$OUT/b.json"
	for ((i = 1; i <= N; i++)); do
		for v in a b; do
			d=$DIR_A
			[ $v = b ] && d=$DIR_B
			uptime >>"$OUT/load.txt"
			(cd "$d/internal/e2e" && go tool test2json -t "$OUT/$v.test" -test.v=test2json \
				-test.timeout 10m -test.run "^${TEST}\$") >>"$OUT/$v.json" 2>&1 || true
		done
	done
	for v in a b; do
		echo "== $v"
		analyze "$OUT/$v.json" "$TEST" "$OUT"
	done
	echo "elapsed $(($(date +%s) - start))s, load=${LOAD:-1}, json in $OUT"
	exit 0
fi
go test -race -count="$N" -timeout 2h -run "^${TEST}\$" -json ./internal/e2e >"$OUT/run.json" 2>&1 || true
end=$(date +%s)

analyze "$OUT/run.json" "$TEST" "$OUT"
echo "elapsed $((end - start))s, load=${LOAD:-1}, json in $OUT/run.json"

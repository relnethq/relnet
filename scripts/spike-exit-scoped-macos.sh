#!/usr/bin/env bash
# M6 close-out (check-exit-macos.sh failed on macOS 26): with 0/1 + 128/1
# through another interface, sockets bound to the physical interface
# (IP_BOUND_IF, relnet's Bypass) get "network is unreachable". Hypothesis:
# macOS only has the UNSCOPED default route for en0; a bound socket needs a
# scoped one (flag I), which macOS only creates with several interfaces.
# Adding `route add -ifscope <if> default <gw>` should fix it.
#
#   sudo scripts/spike-exit-scoped-macos.sh
#
# 0/1 and 128/1 go to lo0 for a few seconds (Internet is cut meanwhile);
# everything is removed on exit, also on Ctrl-C.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
IF=$(route -n get default | awk '/interface:/ {print $2}')
GW=$(route -n get default | awk '/gateway:/ {print $2}')
[ -n "$IF" ] && [ -n "$GW" ] || { echo "no default route" >&2; exit 2; }
added_scoped=0
added_half=0
swapped=0
cleanup() {
	if [ "$swapped" = 1 ]; then
		route -n change -inet default "$GW" >/dev/null 2>&1
		route -n delete -inet default "$GW" -ifscope "$IF" >/dev/null 2>&1
	fi
	if [ "$added_half" = 1 ]; then
		route -n delete -net 0.0.0.0/1 "$GW" -ifscope "$IF" >/dev/null 2>&1
		route -n delete -net 128.0.0.0/1 "$GW" -ifscope "$IF" >/dev/null 2>&1
	fi
	route -n delete -net 0.0.0.0/1 -interface lo0 >/dev/null 2>&1
	route -n delete -net 128.0.0.0/1 -interface lo0 >/dev/null 2>&1
	[ "$added_scoped" = 1 ] && route -n delete -inet default "$GW" -ifscope "$IF" >/dev/null 2>&1
	echo "cleanup: route get 1.1.1.1 -> $(route -n get 1.1.1.1 | awk '/interface:/ {print $2}')"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
row() { printf '%-60s %s\n' "$1" "$2"; }
# bound: a real socket bound to the interface (ping -b = IP_BOUND_IF)
bound() { ping -b "$IF" -c 1 -t 2 1.1.1.1 >/dev/null 2>&1 && echo "ok (reaches 1.1.1.1)" || echo "FAIL"; }
plain() { ping -c 1 -t 2 1.1.1.1 >/dev/null 2>&1 && echo "reaches 1.1.1.1 (LEAK)" || echo "no (ok: goes to lo0)"; }
scoped() { route -n get -ifscope "$IF" 1.1.1.1 2>&1 | awk '/interface:/ {print $2} /not in table|unreachable/ {print "FAIL: " $0}'; }

row "default route" "$IF via $GW"
row "scoped default routes before (flag I)" "$(netstat -rn -f inet | awk '$1=="default" && $3 ~ /I/ {print $4}' | tr '\n' ' ')"
row "1. no exit: route get -ifscope $IF 1.1.1.1" "$(scoped)"
row "1. no exit: ping -b $IF 1.1.1.1" "$(bound)"
route -n add -net 0.0.0.0/1 -interface lo0 >/dev/null
route -n add -net 128.0.0.0/1 -interface lo0 >/dev/null
row "2. exit-like 0/1+128/1 -> lo0: route get 1.1.1.1" "$(route -n get 1.1.1.1 | awk '/interface:/ {print $2}')"
row "2. exit-like: route get -ifscope $IF 1.1.1.1" "$(scoped)"
row "2. exit-like: ping -b $IF 1.1.1.1 (bound socket)" "$(bound)"
if out=$(route -n add -inet default "$GW" -ifscope "$IF" 2>&1); then
	added_scoped=1
	row "3. route add -ifscope $IF default $GW" "ok"
else
	row "3. route add -ifscope $IF default $GW" "$out"
fi
row "3. + scoped default: route get -ifscope $IF 1.1.1.1" "$(scoped)"
row "3. + scoped default: route get 1.1.1.1 (must stay lo0)" "$(route -n get 1.1.1.1 | awk '/interface:/ {print $2}')"
row "3. + scoped default: route get $GW (LAN gateway)" "$(route -n get "$GW" | awk '/interface:/ {print $2}')"
row "3. + scoped default: ping -b $IF 1.1.1.1" "$(bound)"
[ "$added_scoped" = 1 ] && route -n delete -inet default "$GW" -ifscope "$IF" >/dev/null 2>&1 && added_scoped=0
added_half=1 # cleanup deletes both even if only one was added
if route -n add -net 0.0.0.0/1 "$GW" -ifscope "$IF" >/dev/null 2>&1 &&
	route -n add -net 128.0.0.0/1 "$GW" -ifscope "$IF" >/dev/null 2>&1; then
	row "4. route add -ifscope $IF 0/1 + 128/1 via $GW" "ok"
else
	row "4. route add -ifscope $IF 0/1 + 128/1 via $GW" "FAIL"
fi
row "4. + scoped halves: route get -ifscope $IF 1.1.1.1" "$(scoped)"
row "4. + scoped halves: ping -b $IF 1.1.1.1 (want ok)" "$(bound)"
row "4. + scoped halves: route get 1.1.1.1 (want lo0)" "$(route -n get 1.1.1.1 | awk '/interface:/ {print $2}')"
row "4. + scoped halves: plain ping 1.1.1.1 (want no)" "$(plain)"
netstat -rn -f inet | awk 'NR<=4 || $1=="default" || $1=="0/1" || $1=="128.0/1"'

# 5. Hypothesis: a scoped lookup on the PRIMARY interface is treated as
# unscoped, so IP_BOUND_IF en0 cannot skip 0/1. Make lo0 (standing for the
# utun) the primary: the unscoped default goes to it, en0 keeps a scoped
# default via the gateway.
route -n delete -net 0.0.0.0/1 "$GW" -ifscope "$IF" >/dev/null 2>&1
route -n delete -net 128.0.0.0/1 "$GW" -ifscope "$IF" >/dev/null 2>&1
route -n delete -net 0.0.0.0/1 -interface lo0 >/dev/null 2>&1
route -n delete -net 128.0.0.0/1 -interface lo0 >/dev/null 2>&1
added_half=0
swapped=1
row "5. route add -ifscope $IF default $GW" "$(route -n add -inet default "$GW" -ifscope "$IF" 2>&1 | tail -1)"
row "5. route change default -interface lo0" "$(route -n change -inet default -interface lo0 2>&1 | tail -1)"
row "5. primary swapped: route get 1.1.1.1 (want lo0)" "$(route -n get 1.1.1.1 | awk '/interface:/ {print $2}')"
row "5. primary swapped: route get -ifscope $IF 1.1.1.1" "$(scoped)"
row "5. primary swapped: ping -b $IF 1.1.1.1 (want ok)" "$(bound)"
row "5. primary swapped: plain ping 1.1.1.1 (want no)" "$(plain)"
row "5. primary swapped: route get $GW (LAN, want $IF)" "$(route -n get "$GW" | awk '/interface:/ {print $2}')"
sleep 10
row "5. after 10 s: unscoped default still lo0? (configd)" "$(route -n get 1.1.1.1 | awk '/interface:/ {print $2}')"
row "5. after 10 s: ping -b $IF 1.1.1.1" "$(bound)"
netstat -rn -f inet | awk 'NR<=4 || $1=="default"'

#!/usr/bin/env bash
# M5 F0 spike SP9, Linux half: short names ("ssh db"
# instead of "ssh db.mesh") with systemd-resolved. Does
#
#   resolvectl dns relnet0 <ip>; resolvectl domain relnet0 '~mesh' mesh
#
# (a routing domain plus the same name as a search domain, without '~') make
# `getent hosts db` resolve through the relnet DNS server, while '~mesh' alone
# does not? Does the search domain reach /etc/resolv.conf in stub mode, and do
# Go binaries resolve the short name with the pure-Go resolver (netgo,
# CGO_ENABLED=0) and with cgo? With two links searching (two networks), which
# one wins for a name both answer?
#
#   scripts/spike-dns-search.sh docker   throwaway systemd container (Debian 13)
#   sudo scripts/spike-dns-search.sh     on a VM with systemd-resolved; touches
#                                        only relnet-ss0/1 and, while it runs,
#                                        /etc/resolv.conf (restored on exit)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

if [ "${1:-}" = docker ]; then
	img=relnet-spike-dns-search
	docker build -q -t "$img" - >/dev/null <<-'EOF'
	FROM golang:1.27
	RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
	    systemd systemd-sysv systemd-resolved dbus dnsmasq-base iproute2 wireguard-tools libnss-resolve >/dev/null \
	 && systemctl mask systemd-networkd-wait-online.service >/dev/null 2>&1 || true
	CMD ["/lib/systemd/systemd"]
	EOF
	cid=$(docker run -d --rm --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
		--tmpfs /run --tmpfs /run/lock --device /dev/net/tun \
		-v "$ROOT":/src:ro -v relnet-gomod:/go/pkg/mod -v relnet-gocache:/root/.cache/go-build \
		"$img")
	trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
	for _ in $(seq 50); do
		docker exec "$cid" systemctl is-active -q systemd-resolved 2>/dev/null && break
		sleep 0.2
	done
	docker exec -w /src "$cid" bash /src/scripts/spike-dns-search.sh
	exit
fi

[ "$(id -u)" = 0 ] || { echo "spike-dns-search: needs root" >&2; exit 2; }
systemctl is-active -q systemd-resolved || { echo "spike-dns-search: systemd-resolved is not running" >&2; exit 2; }

IP0=100.64.0.1
IP1=100.64.1.1
pass=0
failn=0
ok() { echo "  ok   $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL $*"; failn=$((failn + 1)); }
note() { echo "  note $*"; }

work=$(mktemp -d)
cp -P /etc/resolv.conf "$work/resolv.conf.orig"
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	pids=()
	ip link del relnet-ss0 2>/dev/null || true
	ip link del relnet-ss1 2>/dev/null || true
}
trap 'cleanup; rm -f /etc/resolv.conf; cp -P "$work/resolv.conf.orig" /etc/resolv.conf; rm -rf "$work"' EXIT

echo "systemd $(systemctl --version | head -1 | awk '{print $2}'); $(uname -sr)"

# The Go probe: net.DefaultResolver.LookupHost(name), built twice.
mkdir -p "$work/probe"
cat >"$work/probe/main.go" <<'EOF'
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := net.DefaultResolver.LookupHost(ctx, os.Args[1])
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(1)
	}
	fmt.Println(strings.Join(a, ","))
}
EOF
(cd "$work/probe" && cat >go.mod <<<'module probe' &&
	CGO_ENABLED=0 go build -tags netgo -o "$work/lookup-netgo" . &&
	{ CGO_ENABLED=1 go build -o "$work/lookup-cgo" . 2>/dev/null || echo "  note no cgo toolchain: cgo probe skipped"; })
gol() { # gol KIND NAME -> address list or ERR
	[ -x "$work/lookup-$1" ] || { echo SKIP; return; }
	if [ "$1" = cgo ]; then GODEBUG=netdns=cgo "$work/lookup-cgo" "$2" 2>&1 || true
	else GODEBUG=netdns=go "$work/lookup-netgo" "$2" 2>&1 || true; fi
}

mkif() { # mkif NAME IP (kernel WireGuard link)
	ip link add "$1" type wireguard
	ip addr add "$2/32" dev "$1"
	ip link set "$1" up
}
dnsd() { # dnsd IP ZONE NAME=ADDR...: authoritative for ZONE on IP:53
	local ip=$1 zone=$2
	shift 2
	local args=()
	for kv in "$@"; do args+=(--address="/${kv%%=*}/${kv#*=}"); done
	dnsmasq --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces \
		--listen-address="$ip" --port=53 "${args[@]}" --local="/$zone/" \
		--log-facility=/dev/null >/dev/null 2>&1 &
	pids+=($!)
	sleep 0.3
}
link() { # link IF SERVER DOMAIN...
	local ifc=$1 srv=$2
	shift 2
	resolvectl dns "$ifc" "$srv"
	resolvectl domain "$ifc" "$@"
	resolvectl default-route "$ifc" false
	resolvectl flush-caches
	sleep 1 # resolved rewrites stub-resolv.conf asynchronously
}
getent1() { getent hosts "$1" | awk '{print $1}' | head -1 || true; }
expect() { # expect WHAT GOT WANT ("" = must not resolve)
	if [ "$2" = "$3" ]; then ok "$1 = '${2}'"; else ko "$1 = '${2}' (want '${3}')"; fi
}
# Stub mode = /etc/resolv.conf is a symlink to resolved's stub-resolv.conf
# (Debian/Ubuntu default). Docker bind-mounts /etc/resolv.conf; a copy would
# make resolved read it back as "foreign" and import its search line as a
# global domain (a feedback loop that fooled the first run), so unmount it.
stub() {
	mountpoint -q /etc/resolv.conf && umount /etc/resolv.conf
	ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
}
static() { rm -f /etc/resolv.conf; printf 'nameserver 127.0.0.53\noptions edns0 trust-ad\n' >/etc/resolv.conf; }
allgo() { # allgo NAME WANT ("" = must fail): netgo + cgo probes
	local k g good
	for k in netgo cgo; do
		g=$(gol "$k" "$1")
		if [ "$g" = SKIP ]; then note "$k skipped"; continue; fi
		good=0
		if [ -z "$2" ]; then [[ "$g" == ERR* ]] && good=1; else [ "$g" = "$2" ] && good=1; fi
		if [ "$good" = 1 ]; then ok "$k $1 -> $g"; else ko "$k $1 -> $g (want ${2:-error})"; fi
	done
}

mkif relnet-ss0 "$IP0"
dnsd "$IP0" mesh db.mesh=100.64.0.5 web.mesh=100.64.0.6
stub
NSS_DNS='hosts: files dns'
NSS_RESOLVE='hosts: files resolve [!UNAVAIL=return] dns'
nss() { sed -i "s/^hosts:.*/$1/" /etc/nsswitch.conf; }
short() { # short WANT ("" = must not resolve): getent via stub (dns) and nss-resolve, netgo, cgo
	nss "$NSS_DNS"
	expect "getent db [nss dns -> 127.0.0.53 + resolv.conf search]" "$(getent1 db)" "$1"
	nss "$NSS_RESOLVE"
	expect "getent db [nss-resolve]" "$(getent1 db)" "$1"
	nss "$NSS_DNS"
	allgo db "$1"
}
searchline() { grep '^search' /etc/resolv.conf || echo '(no search line)'; }

# apply IF SERVER DOMAIN...: what N2 would run. revert first: see F.
apply() {
	local ifc=$1 srv=$2
	shift 2
	resolvectl revert "$ifc"
	resolvectl dns "$ifc" "$srv"
	resolvectl domain "$ifc" "$@"
	resolvectl default-route "$ifc" false
	resolvectl flush-caches
	sleep 1
}

echo "== A. routing domain only: ~mesh (M4 behaviour)"
resolvectl status | grep "resolv.conf mode" | sed "s/^ */  info /"
apply relnet-ss0 "$IP0" '~mesh'
expect "getent db.mesh" "$(getent1 db.mesh)" 100.64.0.5
note "stub resolv.conf: $(searchline)"
short ""

echo "== B. routing + search: ~mesh mesh"
apply relnet-ss0 "$IP0" '~mesh' mesh
expect "getent db.mesh" "$(getent1 db.mesh)" 100.64.0.5
if resolvectl query --cache=no db 2>/dev/null | grep -q 100.64.0.5; then ok "resolvectl query db"; else ko "resolvectl query db"; fi
if grep -q '^search.* mesh' /etc/resolv.conf; then ok "stub resolv.conf: $(searchline)"; else ko "stub resolv.conf: $(searchline)"; fi
short 100.64.0.5
expect "getent nope (NXDOMAIN under mesh)" "$(getent1 nope)" ""

echo "== B2. /etc/resolv.conf a static file (not resolved's stub): only nss-resolve sees the search domain"
static
nss "$NSS_DNS"; note "getent db [nss dns, static] -> '$(getent1 db)'"
nss "$NSS_RESOLVE"; note "getent db [nss-resolve, static] -> '$(getent1 db)'"
nss "$NSS_DNS"
note "netgo db [static] -> $(gol netgo db)"
note "cgo db [static] -> $(gol cgo db)"
stub

echo "== B3. search domain only, no '~mesh' (a search domain also routes)"
apply relnet-ss0 "$IP0" mesh
expect "getent db.mesh" "$(getent1 db.mesh)" 100.64.0.5
short 100.64.0.5

echo "== C. two networks: relnet-ss0 searches mesh, relnet-ss1 searches lab.mesh"
mkif relnet-ss1 "$IP1"
dnsd "$IP1" lab.mesh db.lab.mesh=100.64.1.5 only.lab.mesh=100.64.1.7
apply relnet-ss0 "$IP0" '~mesh' mesh
apply relnet-ss1 "$IP1" '~lab.mesh' lab.mesh
note "stub resolv.conf: $(searchline)"
nss "$NSS_DNS"; note "getent db (both answer) [nss dns] -> $(getent1 db)"
nss "$NSS_RESOLVE"; note "getent db (both answer) [nss-resolve] -> $(getent1 db)"
nss "$NSS_DNS"
note "netgo db (both answer) -> $(gol netgo db)"
expect "getent only (only lab answers)" "$(getent1 only)" 100.64.1.7
expect "getent web (only mesh answers)" "$(getent1 web)" 100.64.0.6
echo "== C2. same, configured in the other order"
apply relnet-ss1 "$IP1" '~lab.mesh' lab.mesh
apply relnet-ss0 "$IP0" '~mesh' mesh
note "stub resolv.conf: $(searchline)"
note "getent db (both answer) -> $(getent1 db)"
echo "== C3. the second network only routes (search only on the first network)"
apply relnet-ss1 "$IP1" '~lab.mesh'
note "stub resolv.conf: $(searchline)"
expect "getent db" "$(getent1 db)" 100.64.0.5
expect "getent only (lab not searched)" "$(getent1 only)" ""

echo "== D. search off again (apply with revert)"
apply relnet-ss0 "$IP0" '~mesh'
short ""
expect "getent db.mesh" "$(getent1 db.mesh)" 100.64.0.5
if grep -q '^search.*mesh' /etc/resolv.conf; then ko "stub resolv.conf: $(searchline)"; else ok "stub resolv.conf: $(searchline)"; fi

echo "== F. domains changed WITHOUT revert (resolvectl domain only): stub resolv.conf"
apply relnet-ss0 "$IP0" '~mesh' mesh
resolvectl domain relnet-ss0 '~mesh'
sleep 3
note "after 'resolvectl domain ~mesh' (search removed, no revert): $(searchline)"
nss "$NSS_RESOLVE"; note "  getent db [nss-resolve] -> '$(getent1 db)'"
nss "$NSS_DNS"; note "  getent db [nss dns] -> '$(getent1 db)'; netgo -> $(gol netgo db)"
resolvectl domain relnet-ss0 '~mesh' mesh
sleep 3
note "after 'resolvectl domain ~mesh mesh' (search added, no revert): $(searchline)"

echo "== E. link deleted -> search domain gone"
apply relnet-ss0 "$IP0" '~mesh' mesh
cleanup
sleep 1
if grep -q '^search.*mesh' /etc/resolv.conf; then ko "stub resolv.conf: $(searchline)"; else ok "stub resolv.conf: $(searchline)"; fi
short ""

echo "spike-dns-search: $pass ok, $failn failed"
[ "$failn" = 0 ]

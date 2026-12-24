#!/usr/bin/env bash
# M4 F0 spike SP2: systemd-resolved split DNS for a
# relnet interface. Does
#
#   resolvectl dns <if> <ip>[:port]; resolvectl domain <if> '~mesh';
#   resolvectl default-route <if> false
#
# make `getent hosts x.mesh` and `resolvectl query x.mesh` reach a DNS server
# listening on the interface's own IP (resolved sends per-link queries with
# SO_BINDTODEVICE), on :53 and on an alternate port, for a kernel WireGuard
# interface and for a TUN held by wireguard-go? Is the per-link config gone
# once the interface is deleted? With two links routing ~mesh, does resolved
# ask both?
#
# Needs a Linux host where systemd (PID 1) runs systemd-resolved, as root,
# with one relnet-like interface at a time (not in a netns: resolved is per
# host). Two ways to run it:
#
#   scripts/spike-dns.sh docker   from any Docker host: builds a throwaway
#                                 systemd container (Debian 13) and runs the
#                                 spike inside it
#   sudo scripts/spike-dns.sh     on a VM with systemd-resolved;
#                                 needs dnsmasq, wireguard-tools, iproute2,
#                                 Go (for wireguard-go) — it touches only
#                                 the interfaces relnet-sp0/1
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

if [ "${1:-}" = docker ]; then
	img=relnet-spike-dns
	docker build -q -t "$img" - >/dev/null <<-'EOF'
	FROM golang:1.27
	RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
	    systemd systemd-sysv systemd-resolved dbus dnsmasq-base iproute2 wireguard-tools >/dev/null \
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
	docker exec -w /src "$cid" bash /src/scripts/spike-dns.sh
	exit
fi

[ "$(id -u)" = 0 ] || { echo "spike-dns: needs root" >&2; exit 2; }
systemctl is-active -q systemd-resolved || { echo "spike-dns: systemd-resolved is not running" >&2; exit 2; }

IP0=100.64.0.1
IP1=100.64.0.2
pass=0
failn=0
ok() { echo "  ok   $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL $*"; failn=$((failn + 1)); }

pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	ip link del relnet-sp0 2>/dev/null || true
	ip link del relnet-sp1 2>/dev/null || true
	pids=()
}
trap cleanup EXIT

echo "systemd $(systemctl --version | head -1 | awk '{print $2}'); $(uname -sr)"
# Stub mode: programs that read /etc/resolv.conf go through resolved.
if ! grep -q '^nameserver 127.0.0.53' /etc/resolv.conf; then
	printf 'nameserver 127.0.0.53\noptions edns0 trust-ad\n' >/etc/resolv.conf
fi

# mkif MODE NAME IP: a kernel WireGuard link, or a TUN held open by
# wireguard-go (the userspace backend's kind of interface).
mkif() {
	local mode=$1 name=$2 ip=$3
	if [ "$mode" = kernel ]; then
		ip link add "$name" type wireguard
	else
		WG_PROCESS_FOREGROUND=1 go run golang.zx2c4.com/wireguard -f "$name" >/dev/null 2>&1 &
		pids+=($!)
		for _ in $(seq 100); do ip link show "$name" >/dev/null 2>&1 && break; sleep 0.1; done
	fi
	ip addr add "$ip/32" dev "$name"
	ip link set "$name" up
}

# dnsd IP PORT NAME ANSWER: dnsmasq answering NAME (and nothing else
# under mesh: NXDOMAIN) on IP:PORT only.
dnsd() {
	dnsmasq --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces \
		--listen-address="$1" --port="$2" --address="/$3/$4" --local=/mesh/ \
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
}

check() { # check NAME WANT
	local got
	got=$(getent hosts "$1" | awk '{print $1}' | head -1 || true)
	if [ "$got" = "$2" ]; then ok "getent hosts $1 = $got"; else ko "getent hosts $1 = '${got}' (want $2)"; fi
	if resolvectl query --cache=no "$1" 2>/dev/null | grep -q "$2"; then ok "resolvectl query $1"; else ko "resolvectl query $1"; fi
}

for mode in kernel tun; do
	for port in 53 5353; do
		echo "== $mode interface, server on $IP0:$port"
		mkif "$mode" relnet-sp0 "$IP0"
		dnsd "$IP0" "$port" x.mesh 100.64.0.9
		srv=$IP0
		[ "$port" = 53 ] || srv="$IP0:$port"
		link relnet-sp0 "$srv" '~mesh'
		resolvectl flush-caches
		check x.mesh 100.64.0.9
		if resolvectl query --cache=no nope.mesh >/dev/null 2>&1; then ko "nope.mesh resolved"; else ok "nope.mesh is not found"; fi
		if resolvectl dns relnet-sp0 | grep -q "$IP0"; then ok "link config present"; else ko "link config missing"; fi
		cleanup
		sleep 0.5
		if resolvectl dns relnet-sp0 >/dev/null 2>&1; then ko "link config still there after deleting the interface"; else ok "link config gone with the interface"; fi
	done
done

echo "== two links routing ~mesh (two agents with the same suffix)"
mkif kernel relnet-sp0 "$IP0"
mkif kernel relnet-sp1 "$IP1"
dnsd "$IP0" 53 a.mesh 100.64.0.10
dnsd "$IP1" 53 b.mesh 100.64.0.11
link relnet-sp0 "$IP0" '~mesh'
link relnet-sp1 "$IP1" '~mesh'
resolvectl flush-caches
check a.mesh 100.64.0.10
check b.mesh 100.64.0.11
echo "== same, the second agent only routes ~lab.mesh (PROTOCOL-M4 rule)"
link relnet-sp1 "$IP1" '~lab.mesh'
resolvectl flush-caches
check a.mesh 100.64.0.10
if getent hosts b.mesh >/dev/null; then ko "b.mesh still resolves through the first link"; else ok "b.mesh is not found (only relnet-sp0 routes ~mesh)"; fi
cleanup

echo "spike-dns: $pass ok, $failn failed"
[ "$failn" = 0 ]

#!/usr/bin/env bash
# M6 F0 spikes SP5 (Linux) and SP6 (container half):
# DNS through the mesh as the default resolver, without leaks, with
# systemd-resolved; and where an exit's DNS forwarder can take its upstreams
# from without looping through the stub (127.0.0.53).
#
#   scripts/dev-linux.sh dns-exit-spike   throwaway systemd container (Debian)
#   sudo scripts/spike-dns-exit.sh        on a VM with systemd-resolved
#
# Setup: phys0 (a veth to netns "isp" with dnsmasq on 192.0.2.53, given to
# resolved as the link's DNS with default-route yes, like DHCP would) and
# relnet0 (kernel WireGuard, 100.64.0.1, a dnsmasq on 100.64.0.1:53 standing
# for the agent's resolver: it answers everything with 198.18.0.1 and counts).
# tcpdump counts port 53 on phys0 and on eth0 (the container's own uplink:
# global DNS from Docker's resolv.conf).
#
# SP5: (0) control: relnet0 with default-route yes but no '~.': queries leak
# to phys0. (1) relnet0: dns 100.64.0.1, domain '~mesh ~corp.example.com ~.',
# default-route yes: 100 random names → 0 packets on phys0/eth0, 100 reach the
# relnet resolver; .mesh and the split domain still go there; a second link
# (relnet1, '~mesh2') still wins for its own suffix (longest match). (2)
# revert: resolvectl status back to what it was.
# SP6: what /run/systemd/resolve/resolv.conf (the "real upstreams" file)
# lists while relnet0 is the default: if it includes 100.64.0.1, a forwarder
# reading it (or 127.0.0.53) would loop; the per-link list without relnet
# links does not.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

if [ "${1:-}" = docker ]; then
	img=relnet-spike-dns-exit
	docker build -q -t "$img" - >/dev/null <<-'EOF'
	FROM golang:1.27
	RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
	    systemd systemd-sysv systemd-resolved dbus dnsmasq-base iproute2 wireguard-tools libnss-resolve tcpdump >/dev/null \
	 && systemctl mask systemd-networkd-wait-online.service >/dev/null 2>&1 || true
	CMD ["/lib/systemd/systemd"]
	EOF
	cid=$(docker run -d --rm --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
		--tmpfs /run --tmpfs /run/lock --device /dev/net/tun \
		-v "$ROOT":/src:ro "$img")
	trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
	for _ in $(seq 50); do
		docker exec "$cid" systemctl is-active -q systemd-resolved 2>/dev/null && break
		sleep 0.2
	done
	docker exec -w /src "$cid" bash /src/scripts/spike-dns-exit.sh
	exit
fi

[ "$(id -u)" = 0 ] || { echo "spike-dns-exit: needs root" >&2; exit 2; }
systemctl is-active -q systemd-resolved || { echo "spike-dns-exit: systemd-resolved is not running" >&2; exit 2; }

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
	ip link del relnet0 2>/dev/null || true
	ip link del relnet1 2>/dev/null || true
	ip link del phys0 2>/dev/null || true
	ip netns del sde-isp 2>/dev/null || true
}
trap 'cleanup; rm -f /etc/resolv.conf; cp -P "$work/resolv.conf.orig" /etc/resolv.conf; rm -rf "$work"' EXIT

echo "systemd $(systemctl --version | head -1 | awk '{print $2}'); $(uname -sr)"
# Stub mode (Debian/Ubuntu default): resolv.conf → stub-resolv.conf.
mountpoint -q /etc/resolv.conf && umount /etc/resolv.conf
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf

# phys0: the "physical" uplink with a DHCP-like DNS server.
ip netns add sde-isp
ip link add phys0 type veth peer name isp0 netns sde-isp
ip addr add 192.0.2.1/24 dev phys0
ip link set phys0 up
ip netns exec sde-isp ip addr add 192.0.2.53/24 dev isp0
ip netns exec sde-isp ip link set isp0 up
ip netns exec sde-isp ip link set lo up
ip netns exec sde-isp dnsmasq --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces \
	--listen-address=192.0.2.53 --address=/#/203.0.113.99 --log-queries --log-facility="$work/isp.log" >/dev/null 2>&1 &
pids+=($!)
resolvectl dns phys0 192.0.2.53
resolvectl default-route phys0 true

# relnet0/relnet1: the agent's resolvers (one per network).
mkres() { # mkres IF IP LOG
	ip link add "$1" type wireguard
	ip addr add "$2/32" dev "$1"
	ip link set "$1" up
	dnsmasq --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces \
		--listen-address="$2" --address=/#/198.18.0.1 --log-queries --log-facility="$3" >/dev/null 2>&1 &
	pids+=($!)
}
mkres relnet0 100.64.0.1 "$work/r0.log"
mkres relnet1 100.64.1.1 "$work/r1.log"
resolvectl dns relnet1 100.64.1.1
resolvectl domain relnet1 '~mesh2'
resolvectl default-route relnet1 false
sleep 1

queries() { grep -c 'query\[' "$1" 2>/dev/null || true; }
cap_start() {
	for i in phys0 eth0; do
		tcpdump -lnni "$i" 'port 53' >"$work/cap-$i" 2>/dev/null &
		pids+=($!)
		eval "cap_$i=$!"
	done
	sleep 1
}
cap_stop() { # prints "phys0 eth0" packet counts
	sleep 1
	# shellcheck disable=SC2154
	kill "$cap_phys0" "$cap_eth0" 2>/dev/null || true
	sleep 0.3
	echo "$(grep -c ' IP6\? ' "$work/cap-phys0" || true) $(grep -c ' IP6\? ' "$work/cap-eth0" || true)"
}
burst() { # 100 random names through the stub (getent: the libc path)
	local i
	for i in $(seq 100); do getent hosts "x$RANDOM$RANDOM$i.example.org" >/dev/null || true; done
}

# resolvectl status, without what is runtime state rather than
# configuration (the server in use, scopes LLMNR adds as links come up).
rstatus() { resolvectl status | grep -vE 'Current DNS Server|Current Scopes'; }
rstatus >"$work/status.before"

# (0) control: default-route yes without '~.' leaks.
resolvectl dns relnet0 100.64.0.1
resolvectl domain relnet0 '~mesh'
resolvectl default-route relnet0 true
resolvectl flush-caches
cap_start
burst
read -r p0 e0 < <(cap_stop)
if [ "$p0" -gt 0 ]; then ok "control: sin '~.' (solo default-route yes) hay fuga: $p0 paquetes por phys0, $e0 por eth0"
else note "control: sin '~.' no se vio fuga ($p0/$e0)"; fi
resolvectl revert relnet0

# (1) '~.' + default-route yes on relnet0.
r0a=$(queries "$work/r0.log")
resolvectl dns relnet0 100.64.0.1
resolvectl domain relnet0 '~mesh' '~corp.example.com' '~.'
resolvectl default-route relnet0 true
resolvectl flush-caches
sleep 0.5
cap_start
burst
read -r p1 e1 < <(cap_stop)
r0b=$(queries "$work/r0.log")
if [ "$p1" = 0 ] && [ "$e1" = 0 ]; then ok "'~.': 0 paquetes DNS por phys0 y eth0 en 100 nombres aleatorios"
else ko "'~.': fuga: $p1 por phys0, $e1 por eth0"; head -5 "$work/cap-phys0" "$work/cap-eth0"; fi
if [ $((r0b - r0a)) -ge 100 ]; then ok "'~.': el resolver de relnet0 recibió $((r0b - r0a)) consultas"
else ko "'~.': el resolver de relnet0 recibió solo $((r0b - r0a))"; fi
got=$(resolvectl query --legend=no -t A db.mesh 2>&1 | head -1)
if [[ "$got" == *198.18.0.1*relnet0* ]]; then ok ".mesh sigue por relnet0 ($got)"; else ko ".mesh: $got"; fi
got=$(resolvectl query --legend=no -t A git.corp.example.com 2>&1 | head -1)
if [[ "$got" == *198.18.0.1*relnet0* ]]; then ok "split corp.example.com por relnet0 ($got)"; else ko "split: $got"; fi
r1a=$(queries "$work/r1.log")
got=$(resolvectl query --legend=no -t A db.mesh2 2>&1 | head -1)
r1b=$(queries "$work/r1.log")
if [[ "$got" == *relnet1* ]] && [ "$r1b" -gt "$r1a" ]; then ok "otra red (~mesh2) sigue por relnet1: gana el dominio más largo ($got)"
else ko "~mesh2 con '~.' en relnet0: $got"; fi

# SP6: the upstream files while relnet0 is the default.
echo "  --- /run/systemd/resolve/resolv.conf con relnet0 por defecto:"
grep nameserver /run/systemd/resolve/resolv.conf | sed 's/^/      /'
if grep -q '100.64.0.1' /run/systemd/resolve/resolv.conf; then
	ok "SP6: /run/systemd/resolve/resolv.conf incluye 100.64.0.1: un reenviador que lo lea sin filtrar la malla haría bucle"
else note "SP6: /run/systemd/resolve/resolv.conf no incluye 100.64.0.1"; fi
grep -q '127.0.0.53' /etc/resolv.conf && ok "SP6: /etc/resolv.conf apunta al stub 127.0.0.53 (que manda todo a relnet0 con '~.': bucle si se usa de upstream)"
ups=$(resolvectl dns | grep -v -E '^Link [0-9]+ \(relnet' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f:]+:[0-9a-f:]+' | grep -v -E '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.' | sort -u | tr '\n' ' ')
echo "  --- resolvectl dns sin enlaces relnet*:"; resolvectl dns | sed 's/^/      /'
if [[ " $ups " == *" 192.0.2.53 "* ]]; then ok "SP6: upstreams del sistema sin la malla: $ups"; else ko "SP6: upstreams: '$ups'"; fi

# (2) revert
resolvectl revert relnet0
rstatus >"$work/status.after"
if diff -q "$work/status.before" "$work/status.after" >/dev/null; then ok "revert: resolvectl status igual que antes"
else ko "revert: resolvectl status cambia"; diff "$work/status.before" "$work/status.after" | head -20; fi
cap_start
getent hosts "after$RANDOM.example.org" >/dev/null || true
read -r p2 _ < <(cap_stop)
if [ "$p2" -gt 0 ]; then ok "tras revert vuelve el DNS del sistema (phys0: $p2 paquetes)"; else ko "tras revert phys0 no recibe ($p2)"; fi

echo "spike-dns-exit: $pass ok, $failn FAIL"
[ "$failn" = 0 ]

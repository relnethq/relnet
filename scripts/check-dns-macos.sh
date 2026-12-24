#!/usr/bin/env bash
# M4 stream O: manual macOS check of relnet's OS DNS configuration
# (internal/dnscfg, /etc/resolver). Needs sudo; nothing here runs in CI.
#
#   scripts/check-dns-macos.sh             root tests of internal/dnscfg against
#                                          the real /etc/resolver (test domain
#                                          "relnettest", loopback alias 127.77.0.2)
#   scripts/check-dns-macos.sh NAME.mesh   with `relnet up` running: show the
#                                          files relnet wrote, scutil --dns, and
#                                          resolve NAME the ways macOS can; then,
#                                          after you stop relnet, re-run with
#                                          -after to check that nothing is left
#   scripts/check-dns-macos.sh -after      no marked file left in /etc/resolver
#                                          and no relnet scutil key
#
# dig and nslookup ignore /etc/resolver (they read /etc/resolv.conf): that
# is expected, PROTOCOL-M4 §1.3. curl, browsers, ping, dscacheutil and Go
# with cgo go through it.
#
# M5 (stream N): short names (`relnet dns set -network NET -search on`) are a
# scutil key State:/Network/Service/relnet-<utun>/DNS with SearchDomains
# (SP9 case B, pending on a real Mac). The root tests include
# TestPrivilegedResolverDirSearch ("dbshort" → 100.64.0.9 only while on);
# NAME mode also shows the key and resolves NAME's first label alone.
#
# M6 (stream D, SP5 on a real Mac, PENDING): DNS through the exit node is a
# scutil key State:/Network/Service/relnetexit-<utun>/DNS with
# ServerAddresses and no SupplementalMatchDomains. The root tests include
# TestPrivilegedResolverDirDefault (random names reach a loopback resolver).
#   scripts/check-dns-macos.sh -exit [IF]  with `relnet up -exit-node X`
#                                          running (X resolves): resolves 100
#                                          random names and counts DNS packets
#                                          on the physical interface IF (default:
#                                          the default route's; tcpdump, sudo).
#                                          Expected: 0 packets, and relnet status
#                                          says "every other name through exit
#                                          node X". Checklist:
#                                          1. scripts/check-dns-macos.sh (root tests)
#                                          2. relnet up ... -exit-node X, then
#                                             scripts/check-dns-macos.sh -exit en0
#                                          3. relnet down; scripts/check-dns-macos.sh -after
#                                          4. scutil --dns identical to before up
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "check-dns-macos: macOS only" >&2; exit 2; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
MARK='# managed by relnet iface='

marked() { # list /etc/resolver files carrying relnet's mark
	local f
	for f in /etc/resolver/*; do
		[ -f "$f" ] && [ ! -L "$f" ] || continue
		head -1 "$f" | grep -q "^$MARK" && echo "$f"
	done
	return 0
}

keys() { # list relnet's scutil keys (M5 short names: State:/Network/Service/relnet-<if>/DNS)
	printf 'list State:/Network/Service/relnet-[^/]+/DNS\nlist State:/Network/Service/relnetexit-[^/]+/DNS\n' | scutil |
		awk '/State:\/Network\/Service\/relnet(exit)?-/{print $NF}'
}

case ${1:-} in
"")
	cd "$ROOT"
	go test -c -tags privileged -o "${TMPDIR:-/tmp}/dnscfg.test" ./internal/dnscfg/
	exec sudo "${TMPDIR:-/tmp}/dnscfg.test" -test.run Privileged -test.v
	;;
-after)
	left=$(marked)
	if [ -n "$left" ]; then
		echo "FAIL: relnet files left in /etc/resolver:"
		echo "$left"
		exit 1
	fi
	echo "ok: no relnet file in /etc/resolver"
	left=$(keys)
	if [ -n "$left" ]; then
		echo "FAIL: relnet scutil keys left (short names):"
		echo "$left"
		exit 1
	fi
	echo "ok: no relnet scutil key"
	;;
-exit)
	phys=${2:-$(route -n get default | awk '/interface:/ {print $2}')}
	case $phys in utun*)
		echo "check-dns-macos: the default route is $phys (exit node in use): pass the physical interface (en0)" >&2
		exit 2
		;;
	esac
	echo "== relnet default resolver key"
	keys | grep relnetexit || { echo "FAIL: no relnetexit key (relnet up -exit-node with an exit that resolves?)"; exit 1; }
	pcap=$(mktemp)
	sudo tcpdump -n -i "$phys" -w "$pcap" 'udp port 53 or tcp port 53 or tcp port 853' 2>/dev/null &
	tp=$!
	sleep 1
	sudo dscacheutil -flushcache
	for i in $(seq 100); do
		n="relnet-leak-$RANDOM$RANDOM-$i.example.com"
		dscacheutil -q host -a name "$n" >/dev/null 2>&1 || true
	done
	sleep 1
	sudo kill "$tp" 2>/dev/null || true
	wait "$tp" 2>/dev/null || true
	leaks=$(tcpdump -n -r "$pcap" 2>/dev/null | wc -l | tr -d ' ')
	rm -f "$pcap"
	echo "packets to port 53/853 on $phys: $leaks (expected 0)"
	[ "$leaks" = 0 ] || { echo "FAIL: DNS left through $phys"; exit 1; }
	echo "ok: no DNS through $phys"
	;;
-*)
	sed -n '2,42p' "$0"
	exit 2
	;;
*)
	name=$1
	echo "== relnet files in /etc/resolver"
	for f in $(marked); do
		echo "-- $f"
		sed 's/^/   /' "$f"
	done
	echo "== scutil --dns (relnet resolvers)"
	scutil --dns | grep -B1 -A6 "domain *: ${name#*.}" | sed 's/^/   /' || true
	echo "== $name"
	sudo dscacheutil -flushcache
	sudo killall -HUP mDNSResponder 2>/dev/null || true
	sleep 1
	echo "  dscacheutil: $(dscacheutil -q host -a name "$name" | awk '/ip_address/{print $2}' | head -1)"
	echo "  ping:        $(ping -c1 -t2 "$name" 2>/dev/null | head -1 | sed -E 's/.*\(([0-9.]+)\).*/\1/')"
	echo "  curl:        $(curl -s -o /dev/null -m 2 -w '%{remote_ip}' "http://$name:9/" || true)"
	echo "  dig:         $(dig +short +time=1 +tries=1 "$name" 2>/dev/null | head -1) (expected empty: dig ignores /etc/resolver)"
	echo "Expected: dscacheutil, ping and curl show the node's mesh IP."
	# M5 short names (relnet dns set -network NET -search on): the scutil key
	# and the bare first label of NAME.
	short=${name%%.*}
	echo "== relnet scutil keys (short names)"
	keys
	for k in $(keys); do
		printf 'show %s\n' "$k" | scutil | sed 's/^/   /'
	done
	echo "== $short (short name)"
	echo "  dscacheutil: $(dscacheutil -q host -a name "$short" | awk '/ip_address/{print $2}' | head -1)"
	echo "  curl:        $(curl -s -o /dev/null -m 2 -w '%{remote_ip}' "http://$short:9/" || true)"
	echo "Expected with short names on (first relnet network only): the same mesh IP; with them off: empty."
	;;
esac

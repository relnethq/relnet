#!/usr/bin/env bash
# M5 stream C: check the exit-node client on a real Mac.
# Needs sudo; uses relnet's own code (scripts/exitcheck): a utun with no
# peer, netcfg.SetExit (0/1 + 128/1, ::/1 + 8000::/1) and sockopt.Bypass
# (IP_BOUND_IF / IPV6_BOUND_IF). Nothing behind the utun answers, so
# "lost in the utun" means "would go through the exit node".
#
#   sudo scripts/check-exit-macos.sh [control-ip:port] [-wifi]
#
# control-ip:port: an IP reachable over TCP, ideally your relnet
# control (default 1.1.1.1:443). -wifi pauses so you can change Wi-Fi
# network (or Wi-Fi <-> Ethernet) half way and checks again.
#
# Checks: Internet goes to the utun; the LAN gateway does not; TCP and
# dual-stack UDP sockets with Bypass go out directly and without it are
# lost; global IPv6 is blocked and IPv6 with Bypass works (only with
# global IPv6); off restores the default route; Down with the exit on
# leaves the routing table as before.
set -euo pipefail

[ "$(uname)" = Darwin ] || { echo "check-exit-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "check-exit-macos: run with sudo" >&2; exit 2; }
command -v go >/dev/null || { echo "check-exit-macos: needs go in PATH (sudo env PATH=\"\$PATH\" ...)" >&2; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CONTROL=1.1.1.1:443
WIFI=()
for a in "$@"; do
	case $a in
	-wifi) WIFI=(-wifi) ;;
	*) CONTROL=$a ;;
	esac
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Build as the invoking user's toolchain would; the binary runs as root.
(cd "$ROOT" && GOFLAGS='' go build -o "$work/exitcheck" ./scripts/exitcheck)

echo "macOS $(sw_vers -productVersion), $(uname -m); control $CONTROL"
"$work/exitcheck" -control "$CONTROL" ${WIFI[@]+"${WIFI[@]}"}

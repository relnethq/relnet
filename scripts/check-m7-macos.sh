#!/usr/bin/env bash
# M7 F0 spike SP9: what is left from M6 on a real
# Mac. The M6 checks (router, DNS through the exit, IPv6, Wi-Fi change) were
# done at the M6 close; this checklist adds the
# client -> LAN throughput through a Mac router (target >= 200 Mbit/s; below
# that it is documented as a beta limit, it does not block M7) and the M7
# macOS refusal of -snat-subnet-routes=false (Q14). Manual, with sudo.
#
#   scripts/check-m7-macos.sh
set -euo pipefail
# shellcheck source=scripts/checklist-lib.sh
. "$(dirname "$0")/checklist-lib.sh"

step router-up "sudo scripts/check-router-macos.sh <relnet> <control> <key> <lan-cidr> <lan-host:port> (M6 checks, still green with the M7 binary)."
step iperf "With the Mac routing <lan-cidr>: run 'iperf3 -s' on a LAN host; from a Linux client node with -accept-routes: 'iperf3 -c <lan-host> -t 20' and '-R'. Note both Mbit/s (target >= 200)."
step iperf-direct "Same iperf3 from the Mac itself to the LAN host (baseline without relnet). Note Mbit/s."
step snat-refused "sudo relnet up ... -advertise-routes <lan-cidr> -snat-subnet-routes=false -> PASS if it refuses with a clear error and changes nothing (pfctl -sn -a com.apple/relnet empty)."
step version "relnet version prints the binary version (vX.Y.Z or dev+<commit>); relnet nodes list shows this Mac with OS 'darwin/arm64 · macOS <x.y> · <kernel>'."
summary sp9-macos

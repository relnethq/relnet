#!/usr/bin/env bash
# M7 F0 spike SP10: site-to-site for real, over the
# Internet, on two VPS. Manual checklist; nothing here runs in the tests. Gate of M7b integration.
#
#   scripts/spike-site-vps.sh
#
# Setup expected before starting (each VPS = one "office"):
#   vpsA: relnet router r1, private bridge br-office 10.1.0.1/24, VM a1 = 10.1.0.7 behind it (no relnet)
#   vpsB: relnet router r2, private bridge br-office 10.2.0.1/24, VM b1 = 10.2.0.5 behind it (no relnet),
#         b1 serves :443 and :22
#   a control reachable by both (with an admin token), a1/b1 default route = their router.
# The same checks as SP1 (scripts/spike-site.sh site), now through real NAT
# and the Internet, direct and with the relay forced; plus SP4 on the real
# kernels of the VPS (uname -r, nft --version).
set -euo pipefail
# shellcheck source=scripts/checklist-lib.sh
. "$(dirname "$0")/checklist-lib.sh"

step versions "On vpsA and vpsB: note 'uname -r' and 'nft --version' (SP4 on real kernels; need >= 5.6)."
step sp4-real "On both VPS as root: run the SP4 test binary (GOOS=linux go test -c -tags privileged ./internal/filter; ./filter.test -test.run Site -test.v). PASS = all green."
step acl "rn acl set with hosts oficina-a=10.1.0.0/24, oficina-b=10.2.0.0/24, rule oficina-a -> oficina-b :443; r1 up -advertise-routes 10.1.0.0/24 -lan-ingress 10.1.0.0/24, r2 up -advertise-routes 10.2.0.0/24; routes approved. PASS = relnet routes list shows both primary."
step direct "relnet status on r1 shows r2 'direct' (not relay). Note the RTT r1->r2 (ping mesh IP)."
step site-443 "On a1: curl -sk https://10.2.0.5 -> PASS if it answers."
step site-22 "On a1: nc -zw3 10.2.0.5 22 -> PASS if it FAILS (blocked)."
step site-reverse "On b1: nc -zw3 10.1.0.7 22 (and :443) -> PASS if it FAILS (one direction only)."
step masq "On b1: the last connection on :443 comes from 10.2.0.1 (r2's LAN IP, disguise). Note what you see."
step latency "ping a1 -> b1 (p50 of 50) vs ping r1 -> r2 mesh IP: added latency <= 1 ms. Note both."
step realip "Restart r1 and r2 with -snat-subnet-routes=false; on vpsB route 10.1.0.0/24 and 100.64.0.0/10 via 10.2.0.1 for b1. On b1 the source is now 10.1.0.7. relnet routes check-return 10.2.0.5 on r2 says OK."
step revoke "With a1 holding an open TCP flow to b1:443, remove the rule (rn acl set). PASS = the flow is cut within a few seconds and a new one fails."
step transit "From another mesh node: try to reach 10.1.0.7 via r1 without a rule and send mesh->mesh through r1. PASS = nothing passes (tcpdump on r1's LAN)."
step relay "Force the relay (block UDP between the VPS, e.g. nft drop udp to the other VPS's public IP). relnet status shows 'relay'. Repeat site-443 and site-22: PASS if 443 works and 22 is blocked."
step mss "scp 200 MB a1 -> b1 with ICMP frag-needed filtered on both bridges: completes without stalling. Note MB/s."
step cleanup "relnet down on r1/r2: nft list tables, ip route, ip rule and sysctl net.ipv4.ip_forward as before."
summary sp10-site-vps

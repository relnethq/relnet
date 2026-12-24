#!/usr/bin/env bash
# M6 F0 spike SP5, macOS half — manual
# (sudo on a real Mac). "DNS por el exit" without leaks: can relnet make its
# own resolver the system's DEFAULT resolver (not only for its domains) via
# the dynamic store, so that 0 DNS queries leave through the physical
# interface, while /etc/resolver/<dom> split domains keep going to their
# own server?
#
#   sudo scripts/spike-dns-exit-macos.sh [physical-if]   (default: the default route's)
#
# Two tiny Go DNS servers on loopback aliases: DEFAULT 127.77.0.3 answers
# every A query with 192.0.2.53 and counts them (stands for relnet's
# resolver forwarding to the exit), SPLIT 127.77.0.4 answers *.relnetsplit
# with 10.0.0.80 (stands for /etc/resolver/mesh and split domains). Cases:
#   A. State:/Network/Service/relnet-spike/DNS {ServerAddresses} only, no
#      SupplementalMatchDomains;
#   B. A + SearchOrder 1 (lower wins) in the same dict;
#   C. A + State:/Network/Service/relnet-spike/IPv4 {Addresses, InterfaceName
#      lo0, OverridePrimary 1} (what VPN clients do to become primary);
#      WARNING: this may change the primary service for a few seconds; it is
#      removed at the end of the case and on exit.
# For each: resolver #1 in `scutil --dns`, 100 random names resolved through
# the system (dscacheutil and a Go cgo program = getaddrinfo), DNS packets
# (udp/tcp 53 and tcp 853) on the physical interface counted by tcpdump
# (criterion: 0), queries the DEFAULT server got (≈100), and a split name.
# Everything is removed on exit; `scutil --dns` before/after is diffed.
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "spike-dns-exit-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "spike-dns-exit-macos: run with sudo" >&2; exit 2; }
command -v go >/dev/null || { echo "spike-dns-exit-macos: needs Go in PATH (sudo env PATH=\$PATH ...)" >&2; exit 2; }
PHYS=${1:-$(route -n get default | awk '/interface:/ {print $2}')}
ifconfig "$PHYS" >/dev/null || { echo "no interface $PHYS" >&2; exit 2; }

DEF=127.77.0.3
SPL=127.77.0.4
DOM=relnetsplit
SVC=relnet-spike
work=$(mktemp -d)
pids=()
flush() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true; sleep 1; }
dnsstate() { scutil --dns | grep -v -E '^\s*(reach|flags)' ; }
cleanup() {
	set +e
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
	printf 'remove State:/Network/Service/%s/DNS\nremove State:/Network/Service/%s/IPv4\n' "$SVC" "$SVC" | scutil
	undoD
	undoE
	undoF
	rm -f "/etc/resolver/$DOM"
	ifconfig lo0 -alias "$DEF" 2>/dev/null
	ifconfig lo0 -alias "$SPL" 2>/dev/null
	flush
	dnsstate >"$work/after"
	echo
	echo "== scutil --dns before/after"
	diff "$work/before" "$work/after" && echo "(identical)"
	rm -rf "$work"
}

cat >"$work/main.go" <<'GO'
// srv <ip> <suffix|*> <answer> <countfile>: UDP+TCP DNS on ip:53 answering A
// queries (suffix "*" = any name) with answer; writes the query count to
// countfile after each query. res <n> <suffix>: resolve n random names under
// suffix with the system resolver (cgo), print how many resolved.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var n atomic.Int64

func answer(q []byte, suffix string, ip netip.Addr) []byte {
	if len(q) < 12 {
		return nil
	}
	off, labels := 12, []string{}
	for off < len(q) && q[off] != 0 {
		l := int(q[off])
		if off+1+l > len(q) {
			return nil
		}
		labels = append(labels, string(q[off+1:off+1+l]))
		off += 1 + l
	}
	if off+5 > len(q) {
		return nil
	}
	name := strings.ToLower(strings.Join(labels, "."))
	qtype := binary.BigEndian.Uint16(q[off+1:])
	end := off + 5
	r := append([]byte{}, q[:end]...)
	r[2] = 0x84 | (q[2] & 0x01) // QR, AA, keep RD
	r[3] = 0x80                 // RA, NOERROR
	binary.BigEndian.PutUint16(r[6:], 0)
	binary.BigEndian.PutUint16(r[8:], 0)
	binary.BigEndian.PutUint16(r[10:], 0)
	if suffix != "*" && name != suffix && !strings.HasSuffix(name, "."+suffix) {
		r[3] = 0x83 // NXDOMAIN
		return r
	}
	if qtype == 1 {
		binary.BigEndian.PutUint16(r[6:], 1)
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4)
		r = append(r, ip.AsSlice()...)
	}
	return r
}

func main() {
	switch os.Args[1] {
	case "srv":
		ip, suffix, ans, cf := os.Args[2], os.Args[3], netip.MustParseAddr(os.Args[4]), os.Args[5]
		count := func() { os.WriteFile(cf, []byte(strconv.FormatInt(n.Add(1), 10)), 0o644) }
		pc, err := net.ListenPacket("udp4", ip+":53")
		if err != nil {
			panic(err)
		}
		ln, err := net.Listen("tcp4", ip+":53")
		if err != nil {
			panic(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					count()
					r := answer(q, suffix, ans)
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
				}()
			}
		}()
		buf := make([]byte, 1500)
		for {
			k, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			count()
			if r := answer(buf[:k], suffix, ans); r != nil {
				pc.WriteTo(r, a)
			}
		}
	case "res":
		total, _ := strconv.Atoi(os.Args[2])
		ok := 0
		for range total {
			b := make([]byte, 6)
			rand.Read(b)
			name := "rn" + hex.EncodeToString(b) + "." + os.Args[3]
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if a, err := net.DefaultResolver.LookupHost(ctx, name); err == nil && len(a) > 0 {
				ok++
			}
			cancel()
		}
		fmt.Println(ok)
	}
}
GO
(cd "$work" && go mod init spk >/dev/null 2>&1 && CGO_ENABLED=1 go build -o spk .)

dnsstate >"$work/before"
trap cleanup EXIT
trap 'exit 130' INT TERM
ifconfig lo0 alias "$DEF" up
ifconfig lo0 alias "$SPL" up
"$work/spk" srv "$DEF" '*' 192.0.2.53 "$work/def.count" &
pids+=($!)
"$work/spk" srv "$SPL" "$DOM" 10.0.0.80 "$work/spl.count" &
pids+=($!)
mkdir -p /etc/resolver
printf '# relnet spike\nnameserver %s\n' "$SPL" >"/etc/resolver/$DOM"
sleep 1

# Cases D and E (added after A-C failed on macOS 26): the primary service.
PRIMARY=$(printf 'show State:/Network/Global/IPv4\n' | scutil | awk '/PrimaryService/ {print $3}')
PSVCNAME=$(networksetup -listnetworkserviceorder | awk -v d="$PHYS" '
	/^\([0-9]+\)/ {sub(/^\([0-9]+\) /, ""); name=$0}
	$0 ~ "Device: " d "\\)" {print name; exit}')
BACKUP=State:/Network/relnet-spike-backup
dState=""   # "saved" | "none" once case D touched the primary's State DNS
fState=""   # "saved" | "none" once case F touched the primary's Setup DNS
eState=""   # the servers networksetup had ("" = untouched)
undoD() {
	case "$dState" in
	saved) printf 'get %s\nset State:/Network/Service/%s/DNS\nremove %s\n' "$BACKUP" "$PRIMARY" "$BACKUP" | scutil ;;
	none) printf 'remove State:/Network/Service/%s/DNS\n' "$PRIMARY" | scutil ;;
	esac
	dState=""
}
BACKUPF=State:/Network/relnet-spike-backup-setup
undoF() {
	case "$fState" in
	saved) printf 'get %s\nset Setup:/Network/Service/%s/DNS\nremove %s\n' "$BACKUPF" "$PRIMARY" "$BACKUPF" | scutil ;;
	none) printf 'remove Setup:/Network/Service/%s/DNS\n' "$PRIMARY" | scutil ;;
	esac
	fState=""
}
undoE() {
	[ -n "$eState" ] || return 0
	# shellcheck disable=SC2086 # one argument per server, or the word Empty
	networksetup -setdnsservers "$PSVCNAME" $eState
	eState=""
}
row() { printf '%-58s %s\n' "$1" "$2"; }
setkeys() { # setkeys CASE
	{
		echo "d.init"
		echo "d.add ServerAddresses * $DEF"
		[ "$1" = B ] && echo "d.add SearchOrder # 1"
		echo "set State:/Network/Service/$SVC/DNS"
		if [ "$1" = C ]; then
			echo "d.init"
			echo "d.add Addresses * $DEF"
			echo "d.add SubnetMasks * 255.255.255.255"
			echo "d.add InterfaceName lo0"
			echo "d.add OverridePrimary # 1"
			echo "set State:/Network/Service/$SVC/IPv4"
		fi
	} | scutil
}
runcase() { # runcase CASE
	echo
	echo "== case $1"
	printf 'remove State:/Network/Service/%s/DNS\nremove State:/Network/Service/%s/IPv4\n' "$SVC" "$SVC" | scutil
	undoD
	undoE
	undoF
	case "$1" in
	A | B | C) setkeys "$1" ;;
	D) # Tunnelblick style: override the primary service's State DNS
		if printf 'show State:/Network/Service/%s/DNS\n' "$PRIMARY" | scutil | grep -q 'No such key'; then
			dState=none
		else
			printf 'get State:/Network/Service/%s/DNS\nset %s\n' "$PRIMARY" "$BACKUP" | scutil
			dState=saved
		fi
		row "primary service" "$PRIMARY"
		{ echo "d.init"; [ "$dState" = saved ] && echo "get State:/Network/Service/$PRIMARY/DNS"
		  echo "d.add ServerAddresses * $DEF"; echo "set State:/Network/Service/$PRIMARY/DNS"; } | scutil
		;;
	F) # like E, but only in configd's dynamic store (gone on reboot; nothing saved to disk)
		if printf 'show Setup:/Network/Service/%s/DNS\n' "$PRIMARY" | scutil | grep -q 'No such key'; then
			fState=none
		else
			printf 'get Setup:/Network/Service/%s/DNS\nset %s\n' "$PRIMARY" "$BACKUPF" | scutil
			fState=saved
		fi
		row "Setup DNS of the primary service (dynamic store)" "$fState"
		{ echo "d.init"; [ "$fState" = saved ] && echo "get Setup:/Network/Service/$PRIMARY/DNS"
		  echo "d.add ServerAddresses * $DEF"; echo "set Setup:/Network/Service/$PRIMARY/DNS"; } | scutil
		;;
	E)
		if networksetup -getdnsservers "$PSVCNAME" | grep -q "aren't any"; then
			eState=Empty
		else
			eState=$(networksetup -getdnsservers "$PSVCNAME" | tr '\n' ' ')
		fi
		row "networksetup service (was: $eState)" "$PSVCNAME"
		networksetup -setdnsservers "$PSVCNAME" "$DEF"
		;;
	esac
	flush
	row "resolver #1 nameserver" "$(scutil --dns | awk '/^resolver #1/ {f=1} f && /nameserver\[0\]/ {print $3; exit}')"
	row "default IPv4 route interface" "$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')"
	[ -s "$work/def.count" ] || echo 0 >"$work/def.count"
	before=$(cat "$work/def.count")
	tcpdump -n -i "$PHYS" -w "$work/case$1.pcap" 'port 53 or tcp port 853' >/dev/null 2>&1 &
	tp=$!
	sleep 1
	okc=$("$work/spk" res 100 example.com)
	okd=0
	for _ in $(seq 1 20); do
		nm="rd$RANDOM$RANDOM.example.org"
		dscacheutil -q host -a name "$nm" | grep -q '192.0.2.53' && okd=$((okd + 1))
	done
	sp=$(dscacheutil -q host -a name "git.$DOM" | awk '/ip_address/ {print $2}')
	sleep 1
	kill "$tp" 2>/dev/null
	wait "$tp" 2>/dev/null || true
	leaks=$(tcpdump -n -r "$work/case$1.pcap" 2>/dev/null | wc -l | tr -d ' ')
	row "100 random names (Go cgo) resolved by DEFAULT" "$okc/100"
	row "20 random names (dscacheutil) answered 192.0.2.53" "$okd/20"
	row "queries seen by DEFAULT 127.77.0.3" "$(($(cat "$work/def.count") - before))"
	row "split git.$DOM (want 10.0.0.80)" "${sp:-none}"
	row "DNS packets on $PHYS (want 0)" "$leaks"
	[ "$leaks" = 0 ] || tcpdump -n -r "$work/case$1.pcap" 2>/dev/null | head -5
}
for c in ${CASES:-A B C D E F}; do
	runcase "$c"
	undoD
	undoE
	undoF
done

cat <<'EOF'

Checklist SP5 macOS (note which case works):
 [ ] some case gives resolver #1 = 127.77.0.3 and 100/100 names through it
 [ ] 0 DNS packets on the physical interface in that case (100 names)
 [ ] split domain (/etc/resolver) still answered by its own server (10.0.0.80)
 [ ] scutil --dns identical before/after (diff below)
 [ ] case C: default route interface unchanged (OverridePrimary must not move it)
 D = the primary service's State:/.../DNS overridden (Tunnelblick style), E = networksetup -setdnsservers,
 F = the primary service's Setup:/.../DNS in the dynamic store only. CASES="E F" runs only those.
EOF

#!/usr/bin/env bash
# M4 F0 spike SP1, macOS: can a root process listen
# on a specific address :53 (is *:53 free of mDNSResponder?), and does an
# /etc/resolver/<domain> file (with and without a `port` line) reach
# dscacheutil, curl, Go with cgo, Go without cgo and Go -tags netgo? dig and
# nslookup ignore /etc/resolver (documented, not tested).
#
#   sudo scripts/spike-dns-macos.sh
#
# Uses a loopback alias 127.77.0.1 (as relnet uses the utun address) and the
# test domain "relnetspike"; removes both on exit. Prints `scutil --dns`
# for the domain.
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "spike-dns-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "spike-dns-macos: run with sudo" >&2; exit 2; }

IP=127.77.0.1
DOM=relnetspike
work=$(mktemp -d)
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	rm -f "/etc/resolver/$DOM"
	ifconfig lo0 -alias "$IP" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

cat >"$work/main.go" <<'GO'
package main

import (
	"context"
	"fmt"
	"net"
	"os"
)

// serve answers every A query with 100.64.0.9 (UDP only).
func serve(addr string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		fmt.Println("FAIL listen", addr, err)
		os.Exit(1)
	}
	fmt.Println("listening on", addr)
	buf := make([]byte, 512)
	for {
		n, src, err := pc.ReadFrom(buf)
		if err != nil || n < 12 {
			continue
		}
		q := buf[:n]
		end := 12
		for end < n && q[end] != 0 {
			end += int(q[end]) + 1
		}
		end += 5 // root label + type + class
		if end > n {
			continue
		}
		resp := append([]byte{}, q[:end]...)
		resp[2], resp[3] = 0x84, 0x00 // response, authoritative, NOERROR
		resp[6], resp[7], resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0, 0, 0
		if q[end-4] == 0 && q[end-3] == 1 { // type A
			resp[7] = 1
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 100, 64, 0, 9)
		}
		pc.WriteTo(resp, src)
	}
}

func main() {
	if os.Args[1] == "serve" {
		serve(os.Args[2])
		return
	}
	addrs, err := net.DefaultResolver.LookupHost(context.Background(), os.Args[2])
	fmt.Println(addrs, err)
}
GO
(cd "$work" && go mod init spk >/dev/null 2>&1 &&
	go build -o srv . && CGO_ENABLED=1 go build -o look-cgo . &&
	CGO_ENABLED=0 go build -o look-nocgo . && CGO_ENABLED=0 go build -tags netgo -o look-netgo .)

ifconfig lo0 alias "$IP" up
echo "== who holds *:53"
lsof -nP -iUDP:53 || echo "  (nobody)"
"$work/srv" serve "$IP:53" & pids+=($!)
"$work/srv" serve "$IP:5353" & pids+=($!)
sleep 0.5

check() { # check PORT
	mkdir -p /etc/resolver
	if [ "$1" = 53 ]; then
		printf '# managed by relnet (spike)\nnameserver %s\n' "$IP" >"/etc/resolver/$DOM"
	else
		printf '# managed by relnet (spike)\nnameserver %s\nport %s\n' "$IP" "$1" >"/etc/resolver/$DOM"
	fi
	dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true; sleep 1
	echo "== /etc/resolver/$DOM, port $1"
	scutil --dns | grep -B1 -A6 "domain   : $DOM" | sed 's/^/  /' || true
	local name="x$1.$DOM"
	echo "  dscacheutil: $(dscacheutil -q host -a name "$name" | grep ip_address || echo none)"
	echo "  curl:        $(curl -s -o /dev/null -m 2 -w '%{remote_ip}' "http://$name:9/" || true)"
	echo "  go cgo:      $("$work/look-cgo" look "$name")"
	echo "  go nocgo:    $("$work/look-nocgo" look "$name")"
	echo "  go netgo:    $("$work/look-netgo" look "$name")"
}
check 53
check 5353
echo "Expected: every line but 'go netgo' shows 100.64.0.9 (netgo reads only /etc/resolv.conf)."

#!/usr/bin/env bash
# M5 F0 spike SP9, macOS half — manual
# (needs sudo on a real Mac). Short names: can relnet make `db` resolve as
# `db.<suffix>` on macOS?
#
#   A. /etc/resolver/<dom> with a `search <dom>` line (what M4 writes, plus
#      search): expected NOT to affect short names (/etc/resolver files are
#      scoped resolvers; their search line only applies inside the scope).
#   B. A dynamic store key State:/Network/Service/relnet-spike/DNS with
#      ServerAddresses + SupplementalMatchDomains + SearchDomains (what VPN
#      clients such as Tailscale do; `scutil --dns` on this Mac already shows
#      Tailscale's resolver #1 with "search domain" + Supplemental).
#   C. Same key with SupplementalMatchDomains only (no SearchDomains): does
#      the match domain leak into the search list by itself?
#   D. Same as B plus SupplementalMatchDomainsNoSearch = 1.
#
# Each case checks the short name and the FQDN with dscacheutil, curl, Go with
# cgo (the default on darwin) and Go -tags netgo (reads only /etc/resolv.conf,
# so expected to fail for short names in every case), and a name outside the
# domain (must not be answered by the spike server). Everything is removed on
# exit (trap), also on Ctrl-C.
#
#   sudo scripts/spike-dns-search-macos.sh
#
# Uses the loopback alias 127.77.0.2 and the test domain "relnetspike" (never
# "mesh", so a running relnet is not disturbed). Paste the whole output into
# the M5 notes.
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "spike-dns-search-macos: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "spike-dns-search-macos: run with sudo" >&2; exit 2; }
command -v go >/dev/null || { echo "spike-dns-search-macos: needs Go in PATH (sudo -E or full path)" >&2; exit 2; }

IP=127.77.0.2
DOM=relnetspike
KEY=State:/Network/Service/relnet-spike/DNS
work=$(mktemp -d)
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	rm -f "/etc/resolver/$DOM"
	printf 'remove %s\n' "$KEY" | scutil 2>/dev/null || true
	ifconfig lo0 -alias "$IP" 2>/dev/null || true
	dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

cat >"$work/main.go" <<'GO'
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// serve answers A queries for names under the test domain with 100.64.0.9,
// and NXDOMAIN (rcode 3) for anything else, so a hit proves the query
// reached this server with the domain appended.
func serve(addr, dom string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		fmt.Println("FAIL listen", addr, err)
		os.Exit(1)
	}
	buf := make([]byte, 512)
	for {
		n, src, err := pc.ReadFrom(buf)
		if err != nil || n < 12 {
			continue
		}
		q := buf[:n]
		end := 12
		var labels []string
		for end < n && q[end] != 0 {
			l := int(q[end])
			if end+1+l > n {
				break
			}
			labels = append(labels, string(q[end+1:end+1+l]))
			end += l + 1
		}
		end += 5
		if end > n {
			continue
		}
		name := strings.ToLower(strings.Join(labels, "."))
		fmt.Fprintln(os.Stderr, "  [server] query", name)
		resp := append([]byte{}, q[:end]...)
		resp[2], resp[3] = 0x84, 0x00
		resp[6], resp[7], resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0, 0, 0
		switch {
		case !strings.HasSuffix(name, "."+dom) && name != dom:
			resp[3] = 0x03 // NXDOMAIN
		case q[end-4] == 0 && q[end-3] == 1: // type A
			resp[7] = 1
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 100, 64, 0, 9)
		}
		pc.WriteTo(resp, src)
	}
}

func main() {
	if os.Args[1] == "serve" {
		serve(os.Args[2], os.Args[3])
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, os.Args[2])
	if err != nil {
		fmt.Println("ERR", err)
		return
	}
	fmt.Println(strings.Join(addrs, ","))
}
GO
(cd "$work" && go mod init spk >/dev/null 2>&1 &&
	go build -o srv . && CGO_ENABLED=1 go build -o look-cgo . &&
	CGO_ENABLED=0 go build -tags netgo -o look-netgo .)

ifconfig lo0 alias "$IP" up
"$work/srv" serve "$IP:53" "$DOM" & pids+=($!)
sleep 0.5

flush() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true; sleep 1; }
look() { # look NAME
	local name=$1
	echo "  $name"
	echo "    dscacheutil: $(dscacheutil -q host -a name "$name" | awk '/ip_address/{print $2}' | head -1 || true)"
	echo "    curl:        $(curl -s -o /dev/null -m 2 -w '%{remote_ip}' "http://$name:9/" 2>/dev/null || true)"
	echo "    go cgo:      $(GODEBUG=netdns=cgo "$work/look-cgo" look "$name")"
	echo "    go netgo:    $("$work/look-netgo" look "$name")"
}
show() {
	echo "  scutil --dns (resolvers mentioning $DOM or $IP):"
	scutil --dns | awk -v d="$DOM" -v ip="$IP" '
		/^resolver #/ { if (blk ~ d || blk ~ ip) printf "%s", blk; blk = "" }
		{ blk = blk "    " $0 "\n" }
		END { if (blk ~ d || blk ~ ip) printf "%s", blk }'
}
setkey() { # setkey LINES... (d.add statements)
	{
		echo "d.init"
		for l in "$@"; do echo "$l"; done
		echo "set $KEY"
	} | scutil
	flush
}
cases() {
	look dbshort
	look "dbshort.$DOM"
	look "outside.example" # must not get 100.64.0.9
}

echo "== A. /etc/resolver/$DOM with a search line"
mkdir -p /etc/resolver
printf '# managed by relnet (spike)\nnameserver %s\nsearch %s\n' "$IP" "$DOM" >"/etc/resolver/$DOM"
flush
show
cases
rm -f "/etc/resolver/$DOM"

echo "== B. $KEY: ServerAddresses + SupplementalMatchDomains + SearchDomains"
setkey "d.add ServerAddresses * $IP" "d.add SupplementalMatchDomains * $DOM" "d.add SearchDomains * $DOM"
show
cases

echo "== C. $KEY: SupplementalMatchDomains only (no SearchDomains)"
setkey "d.add ServerAddresses * $IP" "d.add SupplementalMatchDomains * $DOM"
show
cases

echo "== D. $KEY: as B plus SupplementalMatchDomainsNoSearch = 1"
setkey "d.add ServerAddresses * $IP" "d.add SupplementalMatchDomains * $DOM" "d.add SearchDomains * $DOM" "d.add SupplementalMatchDomainsNoSearch # 1"
show
cases

echo "== E. key removed: short name must stop resolving"
printf 'remove %s\n' "$KEY" | scutil
flush
show
look dbshort

cat <<'EOF'

Expected (to confirm): A short name not resolved; B dbshort -> 100.64.0.9 in
dscacheutil, curl and go cgo, never in go netgo; C tells whether a match
domain alone also searches (if yes, M4's /etc/resolver approach is still the
right one when search is off); D tells whether NoSearch suppresses an
explicit SearchDomains; E leaves nothing behind. outside.example must never
be 100.64.0.9.
EOF

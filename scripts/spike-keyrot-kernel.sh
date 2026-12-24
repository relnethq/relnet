#!/usr/bin/env bash
# M4 F0 spike SP3, kernel half: does replacing a
# node's WireGuard key with `wg set` (private key on the node, public key on
# its peers, the peers 0 or 300 ms later) keep TCP connections to two peers
# alive, and how long is the gap? The userspace half is
# internal/agent/keyrot_spike_test.go.
#
#   scripts/dev-linux.sh scripts/spike-keyrot-kernel.sh   (needs the wireguard module)
#
# Three netns (a, b, c) on a bridge; a TCP echo a→b and a→c, one message
# every 50 ms; a rotates 3 s in.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "spike-keyrot-kernel: needs root" >&2; exit 2; }
if ! ip link add spk-probe type wireguard 2>/dev/null; then
	echo "spike-keyrot-kernel: no wireguard module" >&2
	exit 2
fi
ip link del spk-probe

work=$(mktemp -d)
netns_down() { for n in a b c hub; do ip netns del "spk-$n" 2>/dev/null || true; done; }
trap 'netns_down; rm -rf "$work"' EXIT

cat >"$work/echo.go" <<'GO'
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	if os.Args[1] == "server" {
		ln, err := net.Listen("tcp", os.Args[2])
		if err != nil {
			panic(err)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}
	d, _ := time.ParseDuration(os.Args[3])
	c, err := net.DialTimeout("tcp", os.Args[2], 5*time.Second)
	if err != nil {
		fmt.Println("FAIL dial", err)
		os.Exit(1)
	}
	end, last, gap, n, buf := time.Now().Add(d), time.Now(), time.Duration(0), 0, make([]byte, 9)
	for i := 0; time.Now().Before(end); i++ {
		time.Sleep(50 * time.Millisecond)
		c.SetDeadline(time.Now().Add(30 * time.Second))
		msg := fmt.Sprintf("m%08d", i)
		if _, err := c.Write([]byte(msg)); err != nil {
			fmt.Println("FAIL write", err)
			os.Exit(1)
		}
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
			fmt.Println("FAIL read", err)
			os.Exit(1)
		}
		now := time.Now()
		gap, n, last = max(gap, now.Sub(last)), n+1, now
	}
	fmt.Printf("ok %d echoes, max gap %s\n", n, gap.Round(time.Millisecond))
}
GO
(cd "$work" && go mod init spk >/dev/null 2>&1 && go build -o echo .)

key() { wg genkey; }
pub() { echo "$1" | wg pubkey; }

run() { # run PEER_DELAY
	local delay=$1
	netns_down
	ip netns add spk-hub
	ip -n spk-hub link add br0 type bridge
	ip -n spk-hub link set br0 up
	declare -A priv
	local i=1
	for n in a b c; do
		ip netns add "spk-$n"
		ip link add "v-$n" netns "spk-$n" type veth peer name "h-$n" netns spk-hub
		ip -n spk-hub link set "h-$n" master br0 up
		ip -n "spk-$n" addr add "10.9.0.$i/24" dev "v-$n"
		ip -n "spk-$n" link set "v-$n" up
		ip -n "spk-$n" link set lo up
		ip -n "spk-$n" link add wg0 type wireguard
		ip -n "spk-$n" addr add "100.64.0.$i/32" dev wg0
		priv[$n]=$(key)
		echo "${priv[$n]}" >"$work/$n.key"
		ip netns exec "spk-$n" wg set wg0 private-key "$work/$n.key" listen-port 51820
		ip -n "spk-$n" link set wg0 up
		i=$((i + 1))
	done
	peer() { # peer NODE OTHER OTHER_INDEX
		ip netns exec "spk-$1" wg set wg0 peer "$(pub "${priv[$2]}")" endpoint "10.9.0.$3:51820" \
			allowed-ips "100.64.0.$3/32" persistent-keepalive 25
		ip -n "spk-$1" route add "100.64.0.$3/32" dev wg0
	}
	peer a b 2; peer a c 3; peer b a 1; peer b c 3; peer c a 1; peer c b 2
	ip netns exec spk-b "$work/echo" server 100.64.0.2:7001 & local sb=$!
	ip netns exec spk-c "$work/echo" server 100.64.0.3:7002 & local sc=$!
	sleep 0.5
	ip netns exec spk-a "$work/echo" client 100.64.0.2:7001 10s >"$work/ab" & local ab=$!
	ip netns exec spk-a "$work/echo" client 100.64.0.3:7002 10s >"$work/ac" & local ac=$!
	sleep 3
	local old new
	old=$(pub "${priv[a]}")
	priv[a]=$(key)
	echo "${priv[a]}" >"$work/a.key"
	new=$(pub "${priv[a]}")
	ip netns exec spk-a wg set wg0 private-key "$work/a.key"
	sleep "$delay"
	for n in b c; do
		ip netns exec "spk-$n" wg set wg0 peer "$old" remove peer "$new" endpoint 10.9.0.1:51820 \
			allowed-ips 100.64.0.1/32 persistent-keepalive 25
	done
	wait "$ab" "$ac" || true
	kill "$sb" "$sc" 2>/dev/null || true
	echo "  peers +${delay}s: a→b $(cat "$work/ab"); a→c $(cat "$work/ac")"
	grep -q '^ok' "$work/ab" && grep -q '^ok' "$work/ac"
}

echo "spike-keyrot-kernel: $(uname -sr)"
fail=0
run 0 || fail=1
run 0.3 || fail=1
exit "$fail"

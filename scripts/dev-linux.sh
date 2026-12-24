#!/usr/bin/env bash
# Run relnet's root-only Linux checks from a Mac (or any Docker host) in a
# privileged container with /dev/net/tun.
#
#   scripts/dev-linux.sh            privileged Go tests + netns e2e (both backends)
#   scripts/dev-linux.sh demo       scripts/demo-m2.sh
#   scripts/dev-linux.sh nat        scripts/nat-lab.sh run (M3 root NAT lab)
#   scripts/dev-linux.sh demo-m3    scripts/demo-m3.sh
#   scripts/dev-linux.sh demo-m4    scripts/demo-m4.sh (DNS, ACL, rotation, SSO on netns)
#   scripts/dev-linux.sh dns-spike  scripts/spike-dns.sh docker (systemd-resolved, its own container)
#   scripts/dev-linux.sh dns-search-spike  scripts/spike-dns-search.sh docker (M5 SP9: short names, systemd-resolved)
#   scripts/dev-linux.sh routes-spike  scripts/spike-routes.sh (M5 SP5/SP6: subnet router and exit node on netns)
#   scripts/dev-linux.sh lan-spike  scripts/spike-lan-ingress.sh (M6 SP4: LAN → mesh on a Linux router, netns)
#   scripts/dev-linux.sh site-spike scripts/spike-site.sh site mss (M7 SP1/SP3: site-to-site and MSS clamp on netns)
#   scripts/dev-linux.sh realip-spike scripts/spike-site.sh realip (M7 SP2: real source IP, split masquerade, return routes)
#   scripts/dev-linux.sh via-spike  scripts/spike-via.sh (M8 SP7/SP8: SIIT 4via6 on a TUN, two equal 192.168.1.0/24, DNS)
#   scripts/dev-linux.sh site6-spike scripts/spike-site6.sh (M8 SP6: site-to-site, real IP and LAN → mesh with IPv6, ULA-only offices, NAT66 split)
#   scripts/dev-linux.sh ipv6-spike scripts/spike-ipv6.sh (M6 SP7/SP8: IPv6 in the mesh, PMTU, NAT66, accept_ra, Happy Eyeballs)
#   scripts/dev-linux.sh dns-exit-spike  scripts/spike-dns-exit.sh docker (M6 SP5/SP6: DNS through the mesh without leaks, systemd-resolved)
#   scripts/dev-linux.sh demo-m5    scripts/demo-m5.sh (PostgreSQL + 2 controls behind haproxy, routers, exit node, IdP groups)
#   scripts/dev-linux.sh demo-m6    scripts/demo-m6.sh (PostgreSQL + 3 controls with the relay mesh, LAN → mesh, split/exit DNS, IPv6, group refresh, CLI)
#   scripts/dev-linux.sh demo-m7    scripts/demo-m7.sh (inventory against a fake GitHub, managed by, site-to-site, real source IP, MSS)
#   scripts/dev-linux.sh selfupdate-spike scripts/spike-selfupdate.sh docker (M8 SP2: replace + restart under systemd, rollback; its own container)
#   scripts/dev-linux.sh selfupdate-test scripts/spike-selfupdate.sh docker-test (M8 U: the privileged tests of internal/selfupdate, in that container)
#   scripts/dev-linux.sh demo-m8    scripts/demo-m8.sh docker (signed updates under systemd, IPv6 offices, 4via6; its own container)
#   scripts/dev-linux.sh pg [CMD...]  CMD (default: go test -race of control, cmd/relnet and e2e) with
#                                   RELNET_TEST_PG on a PostgreSQL started inside the container
#   scripts/dev-linux.sh shell      interactive shell in the container
#   scripts/dev-linux.sh CMD...     any command, from the repo root
#
# The repo is mounted at /src; Go's module and build caches persist in the
# Docker volumes relnet-gomod and relnet-gocache. The kernel backend uses the
# Docker VM's kernel (Docker Desktop ships the wireguard module); without it
# that backend is skipped. The Linux binary goes to /usr/local/bin/relnet in
# the container (RELNET_BIN), never over the Mac's bin/relnet; the NAT lab's
# stunprobe next to it (STUNPROBE_BIN).
# Env: GO_IMAGE (default golang:1.27), BACKENDS, KEEP, NAT_A..NAT_D.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${GO_IMAGE:-golang:1.27}

# shellcheck disable=SC2016 # expanded by bash inside the container
setup='apt-get update -qq >/dev/null &&
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  iproute2 iptables iputils-ping netcat-openbsd jq nftables wireguard-tools kmod conntrack curl >/dev/null &&
go build -o "$RELNET_BIN" ./cmd/relnet && go build -o "$STUNPROBE_BIN" ./scripts/stunprobe'

# M5: PostgreSQL (and haproxy, socat for demo-m5) inside the container.
m5pkgs='DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends postgresql haproxy socat >/dev/null'
# shellcheck disable=SC2016 # expanded by bash inside the container
pgstart='pgbin=$(find /usr/lib/postgresql -maxdepth 2 -name bin -type d | sort -V | tail -n 1) &&
mkdir -p /tmp/relnet-pg && chown postgres /tmp/relnet-pg &&
runuser -u postgres -- "$pgbin/initdb" -D /tmp/relnet-pg/data -U relnet -A trust >/dev/null &&
runuser -u postgres -- "$pgbin/pg_ctl" -D /tmp/relnet-pg/data -l /tmp/relnet-pg/log -w \
  -o "-c listen_addresses=127.0.0.1 -c port=5432 -c max_connections=400 -c fsync=off -c synchronous_commit=off -k /tmp/relnet-pg" start >/dev/null &&
export RELNET_TEST_PG="postgres://relnet@127.0.0.1:5432/postgres?sslmode=disable" && echo "RELNET_TEST_PG=$RELNET_TEST_PG" >&2'

case ${1:-test} in
test)
	cmd="$setup && go test -tags privileged ./... && scripts/netns-e2e.sh"
	tty=()
	;;
demo)
	cmd="$setup && scripts/demo-m2.sh"
	tty=()
	;;
nat)
	cmd="$setup && scripts/nat-lab.sh run"
	tty=()
	;;
demo-m3)
	cmd="$setup && scripts/demo-m3.sh"
	tty=()
	;;
demo-m4)
	cmd="$setup && scripts/demo-m4.sh" # builds oidctest next to RELNET_BIN
	tty=()
	;;
routes-spike)
	cmd="$setup && scripts/spike-routes.sh"
	tty=()
	;;
demo-m5)
	cmd="$setup && $m5pkgs && scripts/demo-m5.sh" # builds oidctest next to RELNET_BIN
	tty=()
	;;
demo-m6)
	m6pkgs='DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends dnsmasq tcpdump dnsutils >/dev/null'
	cmd="$setup && $m5pkgs && $m6pkgs && scripts/demo-m6.sh" # builds oidctest next to RELNET_BIN
	tty=()
	;;
demo-m7)
	m7pkgs='DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends socat python3 >/dev/null'
	# The M6 agent of the compat section, from tag v0.6.0: archived here
	# (a git worktree's .git does not resolve inside the container), under
	# the ignored bin/.
	if git -C "$ROOT" rev-parse -q --verify 'refs/tags/v0.6.0^{commit}' >/dev/null 2>&1; then
		rm -rf "$ROOT/bin/demo-m7-v0.6.0"
		mkdir -p "$ROOT/bin/demo-m7-v0.6.0"
		git -C "$ROOT" archive v0.6.0 | tar -x -C "$ROOT/bin/demo-m7-v0.6.0"
		export RELNET_M6_SRC=/src/bin/demo-m7-v0.6.0
	fi
	cmd="$setup && $m7pkgs && scripts/demo-m7.sh" # builds oidctest next to RELNET_BIN
	tty=()
	;;
pg)
	shift
	run="go test -race ./internal/control ./cmd/relnet ./internal/e2e"
	[ $# -eq 0 ] || run=$(printf '%q ' "$@")
	cmd="$setup && $m5pkgs && $pgstart && $run"
	tty=()
	;;
lan-spike)
	cmd="$setup && apt-get install -y -qq --no-install-recommends tcpdump >/dev/null && scripts/spike-lan-ingress.sh"
	tty=()
	;;
site-spike | realip-spike)
	mode="site mss"
	[ "$1" = site-spike ] || mode=realip
	cmd="$setup && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends tcpdump iperf3 procps >/dev/null && scripts/spike-site.sh $mode"
	tty=()
	;;
via-spike)
	cmd="$setup && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends tcpdump >/dev/null && scripts/spike-via.sh"
	tty=()
	;;
site6-spike)
	shift
	cmd="$setup && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends tcpdump procps >/dev/null && scripts/spike-site6.sh $*"
	tty=()
	;;
ipv6-spike)
	cmd="$setup && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends tcpdump radvd >/dev/null && scripts/spike-ipv6.sh"
	tty=()
	;;
dns-exit-spike)
	exec "$ROOT/scripts/spike-dns-exit.sh" docker
	;;
dns-spike)
	# resolved needs systemd as PID 1: spike-dns.sh builds that container.
	exec "$ROOT/scripts/spike-dns.sh" docker
	;;
dns-search-spike)
	exec "$ROOT/scripts/spike-dns-search.sh" docker
	;;
selfupdate-spike)
	# systemd as PID 1: spike-selfupdate.sh builds that container.
	exec "$ROOT/scripts/spike-selfupdate.sh" docker
	;;
selfupdate-test)
	exec "$ROOT/scripts/spike-selfupdate.sh" docker-test
	;;
demo-m8)
	# systemd as PID 1: demo-m8.sh builds that container.
	exec "$ROOT/scripts/demo-m8.sh" docker
	;;
shell)
	cmd="$setup && exec bash"
	tty=(-it)
	;;
*)
	cmd="$setup && $(printf '%q ' "$@")"
	tty=()
	;;
esac

exec docker run --rm ${tty[@]+"${tty[@]}"} --privileged --device /dev/net/tun \
	-v "$ROOT":/src -w /src \
	-v relnet-gomod:/go/pkg/mod -v relnet-gocache:/root/.cache/go-build \
	-e RELNET_BIN=/usr/local/bin/relnet -e STUNPROBE_BIN=/usr/local/bin/stunprobe -e BACKENDS -e VIA_TUN -e KEEP -e RELNET_M6_SRC \
	-e NAT_A -e NAT_B -e NAT_C -e NAT_D \
	"$IMAGE" bash -c "$cmd"

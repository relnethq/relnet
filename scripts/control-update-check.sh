#!/usr/bin/env bash
# The update of the control ordered from the panel, for real: systemd in a
# throwaway container, the installer, and signed releases served over https.
#   0. a server installed before the panel offered updates gets them by running
#      the installer again
#   1. v0.1.0 -> v0.2.0 with POST /v1/server/update; the data is kept
#   2. v0.3.0, which does not start: back to v0.2.0 with its database
#   3. v0.4.0 signed with another key: refused, the server is not touched
# Needs Docker.
#
#   scripts/control-update-check.sh          behind a proxy (--tls proxy)
#   scripts/control-update-check.sh none     without a domain (--tls none)
set -euo pipefail

case ${1:-proxy} in
proxy) MODE='--domain relnet.example.com --tls proxy' URL=http://127.0.0.1:7070 ;;
none) MODE='--domain 203.0.113.10 --port 8080 --tls none' URL=http://127.0.0.1:8080 ;;
*) echo "usage: $0 [proxy|none]" >&2; exit 2 ;;
esac

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
cid=
trap '[ -z "$cid" ] || docker rm -f "$cid" >/dev/null 2>&1; rm -rf "$WORK"' EXIT
die() {
	echo "control-update-check: $*" >&2
	[ -z "$cid" ] || docker exec "$cid" journalctl --no-pager -n 60 -u relnet-control -u relnet-control-update >&2 || true
	exit 1
}
arch=$(docker version --format '{{.Server.Arch}}')

# A copy of the source with a key of this test as its release key.
mkdir -p "$WORK/src" "$WORK/www/relnet" "$WORK/www/latest"
(cd "$ROOT" && git ls-files -co --exclude-standard | tar -c -f - -T -) | tar -x -f - -C "$WORK/src"
OSSL=openssl
"$OSSL" version | grep -q '^OpenSSL [3-9]' || OSSL=$(brew --prefix openssl@3)/bin/openssl
for k in good bad; do
	"$OSSL" genpkey -algorithm ed25519 -out "$WORK/$k.pem"
	chmod 600 "$WORK/$k.pem"
done
pub=$("$OSSL" pkey -in "$WORK/good.pem" -pubout -outform DER | tail -c 32 | base64)
cd "$WORK/src"
python3 - "$pub" <<'END'
import re, sys
p = 'internal/buildinfo/releasekey.go'
s, n = re.subn(r'"[^"]*", // current', '"%s", // current' % sys.argv[1], open(p).read())
assert n == 1
open(p, 'w').write(s)
END
mkdir -p internal/panel/dist
go build -o "$WORK/host" ./cmd/relnet
pids=()
for v in v0.1.0 v0.2.0; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -ldflags "-s -w -X main.version=$v" -o "$WORK/$v" ./cmd/relnet &
	pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
# v0.3.0 says its version and writes its units, but its control never starts.
# shellcheck disable=SC2016 # expanded by the script it writes
printf '#!/bin/sh\ncase $1 in\nversion) echo v0.3.0 ;;\ncontrol) echo broken >&2; exit 1 ;;\n*) exec /old/v0.2.0 "$@" ;;\nesac\n' >"$WORK/v0.3.0"
cp "$WORK/v0.2.0" "$WORK/v0.4.0"
release() { # release VERSION KEY
	local d=$WORK/www/relnet/$1 f=relnet_$1_linux_$arch
	mkdir -p "$d"
	cp "$WORK/$1" "$d/$f"
	chmod 755 "$d/$f"
	python3 - "$d" "$1" "$arch" "$f" <<'END'
import hashlib, json, sys
d, v, arch, f = sys.argv[1:]
b = open(f'{d}/{f}', 'rb').read()
json.dump({'format': 'relnet-manifest-v1', 'version': v, 'created_at': '2026-01-01T00:00:00Z', 'files': [
    {'goos': 'linux', 'goarch': arch, 'name': f, 'size': len(b), 'sha256': hashlib.sha256(b).hexdigest()}]},
    open(f'{d}/manifest.json', 'w'))
END
	"$WORK/host" release sign -key "$WORK/$2.pem" "$d" >/dev/null
}
release v0.1.0 good
release v0.2.0 good
release v0.3.0 good
release v0.4.0 bad

docker build -q -t relnet-update-check - >/dev/null <<'END'
FROM debian:13
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    systemd systemd-sysv dbus curl ca-certificates openssl iproute2 procps python3 >/dev/null
CMD ["/lib/systemd/systemd"]
END
cid=$(docker run -d --rm --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock relnet-update-check)
box() { docker exec -i "$cid" "$@"; }
"$WORK/host" release install-script >"$WORK/install.sh"
docker cp -q "$WORK/www" "$cid:/www"
docker cp -q "$WORK/install.sh" "$cid:/install.sh"
box mkdir /old
docker cp -q "$WORK/v0.2.0" "$cid:/old/v0.2.0"
for _ in $(seq 60); do
	! box systemctl is-system-running 2>/dev/null | grep -Eq 'running|degraded' || break
	sleep 0.5
done
box bash -s <<'END'
set -e
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /srv.key -out /srv.crt -days 2 \
	-subj /CN=rel.test -addext subjectAltName=DNS:rel.test 2>/dev/null
cp /srv.crt /usr/local/share/ca-certificates/rel.crt
update-ca-certificates >/dev/null 2>&1
echo 127.0.0.1 rel.test >>/etc/hosts
cat >/srv.py <<'PY'
import functools, http.server, ssl
h = http.server.ThreadingHTTPServer(('127.0.0.1', 443), functools.partial(http.server.SimpleHTTPRequestHandler, directory='/www'))
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain('/srv.crt', '/srv.key')
h.socket = c.wrap_socket(h.socket, server_side=True)
h.serve_forever()
PY
systemd-run -q --unit=releases python3 /srv.py
sleep 1
END
offer() { box sh -c "cp /www/relnet/$1/* /www/latest/"; }
offer v0.1.0
installer() {
	# shellcheck disable=SC2086 # several words
	box env RELNET_BASE_URL=https://rel.test RELNET_UPDATE_SOURCE=https://rel.test/latest/manifest.json \
		sh /install.sh --version v0.1.0 $MODE --yes >"$WORK/install.log" 2>&1 ||
		{ cat "$WORK/install.log"; die "install"; }
}
installer
grep -q 'asks GitHub' "$WORK/install.log" || die "the installer does not say that it checks for versions"
token=$(box cat /var/lib/relnet-control/relnet.admin-token)
api() { box curl -sS --max-time 5 -H "Authorization: Bearer $token" -H "Idempotency-Key: $RANDOM$RANDOM" "$@"; }
rel() { api $URL/v1/server/release 2>/dev/null || true; }
get() {
	python3 -c 'import json, sys
try: d = json.load(sys.stdin)
except ValueError: d = {}
for k in sys.argv[1].split("."): d = (d or {}).get(k)
print(d)' "$1"
}
wait_for() { # wait_for KEY VALUE SECONDS
	for _ in $(seq "$3"); do
		[ "$(rel | get "$1")" != "$2" ] || return 0
		sleep 1
	done
	rel >&2
	die "$1 is not $2 after $3 s"
}
order() { # offers VERSION, and orders it as soon as the control has seen it
	offer "$1"
	box systemctl restart relnet-control
	wait_for latest "$1" 30
	local got
	got=$(api -X POST $URL/v1/server/update)
	[ "$(printf '%s' "$got" | get self_update.state)" = pending ] || die "$1 was not ordered: $got"
}
version() { box /usr/local/libexec/relnet/relnet version; }
has_network() { api $URL/v1/networks | grep -q '"lab"' || die "the network is gone"; }
api -X POST -H 'Content-Type: application/json' -d '{"name":"lab"}' $URL/v1/networks >/dev/null
has_network

echo "==> a server from before, and the installer again"
box sh -c 'systemctl disable -q --now relnet-control-update.path; rm /etc/systemd/system/relnet-control-update.*
	sed -i "s# -update-source [^ \"]*##" /etc/relnet/control.env; systemctl daemon-reload; systemctl restart relnet-control'
wait_for enabled False 20
installer
wait_for enabled True 20
box systemctl is-active --quiet relnet-control-update.path || die "the updater is not on"
has_network

echo "==> v0.2.0"
order v0.2.0
wait_for self_update.state "done" 60
{ [ "$(rel | get current)" = v0.2.0 ] && [ "$(version)" = v0.2.0 ]; } || die "not v0.2.0"
has_network

echo "==> v0.3.0, which does not start"
order v0.3.0
wait_for self_update.state failed 90
rel | get self_update.error | grep -q 'did not answer' || die "another error: $(rel)"
{ [ "$(rel | get current)" = v0.2.0 ] && [ "$(version)" = v0.2.0 ]; } || die "it did not go back"
has_network

echo "==> v0.4.0, signed with another key"
pid=$(box systemctl show -p MainPID --value relnet-control)
box sh -c 'echo v0.4.0 >/tmp/r && chown relnet /tmp/r && mv /tmp/r /var/lib/relnet-control/update.request'
wait_for self_update.version v0.4.0 20
wait_for self_update.state failed 30
rel | get self_update.error | grep -q 'signature' || die "another error: $(rel)"
{ [ "$(version)" = v0.2.0 ] && [ "$(box systemctl show -p MainPID --value relnet-control)" = "$pid" ]; } || die "it touched the server"

box sh /install.sh --uninstall --purge --yes >/dev/null 2>&1
left=$(box sh -c 'ls -d /var/lib/relnet* /etc/systemd/system/relnet* /usr/local/libexec/relnet 2>/dev/null' || true)
[ -z "$left" ] || die "--purge left $left"
echo "control-update-check: OK"

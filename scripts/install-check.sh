#!/usr/bin/env bash
# The installer for real on this machine, a throwaway Linux VM with systemd
# (a CI runner): install the control server, run the installer again, and
# uninstall it.
#
#   scripts/install-check.sh INSTALL_SH BINARY
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 INSTALL_SH BINARY" >&2; exit 2; }
[ "${CI:-}" = true ] || { echo "install-check: only in CI: it installs relnet and deletes its data" >&2; exit 2; }
die() { echo "install-check: $*" >&2; exit 1; }
installer() { sudo sh "$1" --binary "$2" --domain relnet.example.com --tls proxy --yes; }
up() {
	systemctl is-active --quiet relnet-control || die "$1: the service is not running"
	curl -fsS --max-time 5 http://127.0.0.1:7070/healthz >/dev/null || die "$1: /healthz does not answer"
}

installer "$1" "$2" | tee /tmp/install-check.log
up "after installing"
grep -q 'Create your admin account' /tmp/install-check.log || die "no setup link"
installer "$1" "$2"
up "after running it again"
sudo sh "$1" --uninstall --purge --yes
! systemctl is-active --quiet relnet-control || die "still running after --uninstall"
for p in /usr/local/bin/relnet /usr/local/libexec/relnet /etc/relnet /var/lib/relnet-control; do
	[ ! -e "$p" ] || die "$p is still there after --purge"
done
echo "install-check: OK"

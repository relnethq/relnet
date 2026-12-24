#!/usr/bin/env bash
# M6 close-out: on macOS 26, removing a file from /etc/resolver does not
# update scutil --dns (TestPrivilegedResolverDirSearch: still listed 15 s
# later; a NEW file does trigger a reload). Which nudge makes configd drop
# a removed domain?
#
#   sudo scripts/spike-resolver-delete-macos.sh
#
# Each method: write /etc/resolver/<dom>, wait until scutil lists it,
# apply the method, then poll scutil --dns for up to 10 s.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
mkdir -p /etc/resolver
listed() { scutil --dns | grep -q "domain   : $1\$"; }
cleanup() { rm -f /etc/resolver/relnetdel-*; }
trap cleanup EXIT
trap 'exit 130' INT TERM
row() { printf '%-62s %s\n' "$1" "$2"; }

try() { # try NAME: the method is the function m_NAME <dom>
	local dom="relnetdel-$1" i
	printf '# relnet spike\nnameserver 127.77.0.9\n' >"/etc/resolver/$dom"
	for i in $(seq 1 40); do listed "$dom" && break; sleep 0.25; done
	listed "$dom" || { row "$1" "never listed after writing it (skip)"; rm -f "/etc/resolver/$dom"; return; }
	"m_$1" "$dom"
	for i in $(seq 1 40); do
		listed "$dom" || { row "$1" "gone after $((i * 250)) ms"; return; }
		sleep 0.25
	done
	row "$1" "STILL LISTED after 10 s"
	rm -f "/etc/resolver/$dom"
}
# plain rm (what relnet does today)
m_rm() { rm -f "/etc/resolver/$1"; }
# empty the file first (configd sees a change, the domain has no
# nameserver any more), then remove it
m_truncate_rm() { : >"/etc/resolver/$1"; sleep 1; rm -f "/etc/resolver/$1"; }
# remove, then touch the directory
m_rm_touchdir() { rm -f "/etc/resolver/$1"; touch /etc/resolver; }
# remove, then write and remove a dummy file
m_rm_dummy() { rm -f "/etc/resolver/$1"; printf '# relnet\n' >/etc/resolver/relnetdel-dummy; sleep 1; rm -f /etc/resolver/relnetdel-dummy; }
# remove, then post the network-change notification
m_rm_notify() { rm -f "/etc/resolver/$1"; notifyutil -p com.apple.system.config.network_change; }
# remove, then set and remove a throwaway dynamic-store DNS key
m_rm_scutil() {
	rm -f "/etc/resolver/$1"
	printf 'd.init\nd.add ServerAddresses * 127.77.0.9\nd.add SupplementalMatchDomains * relnetdel-nudge\nset State:/Network/Service/relnetdel-nudge/DNS\nremove State:/Network/Service/relnetdel-nudge/DNS\n' | scutil
}
for m in rm truncate_rm rm_touchdir rm_dummy rm_notify rm_scutil; do try "$m"; done

# What TestPrivilegedResolverDirSearch does (rm alone fails there): two
# files with a port line, a scutil key with SupplementalMatchDomains +
# SearchDomains for both, the key removed, then the files removed.
seq_test() { # seq_test NAME WITHKEY
	local a="relnetdel-$1" b="lab.relnetdel-$1" k=State:/Network/Service/relnetdel-lo0/DNS i
	for d in "$a" "$b"; do printf '# relnet lo0\nnameserver 127.77.0.9\nport 53\n' >"/etc/resolver/$d"; done
	sleep 1
	if [ "$2" = 1 ]; then
		printf 'd.init\nd.add ServerAddresses * 127.77.0.9\nd.add SupplementalMatchDomains * %s %s\nd.add SearchDomains * %s %s\nset %s\n' "$a" "$b" "$a" "$b" "$k" | scutil
		sleep 2
		printf 'remove %s\n' "$k" | scutil
		sleep 2
	fi
	rm -f "/etc/resolver/$a" "/etc/resolver/$b"
	for i in $(seq 1 40); do
		listed "$a" || listed "$b" || { row "$1" "gone after $((i * 250)) ms"; return; }
		sleep 0.25
	done
	row "$1" "STILL LISTED after 10 s ($(scutil --dns | grep -c "relnetdel-$1") entries)"
}
seq_test seq_nokey 0
seq_test seq_key 1

# TestPrivilegedResolverDir ends by removing relnettest + lab.relnettest
# (port 5354) and the Search test writes the SAME names again at once
# (port 53): does configd lose track of a name deleted and recreated?
recreate() {
	local a=relnetdel-re b=lab.relnetdel-re i
	for d in "$a" "$b"; do printf '# relnet lo0\nnameserver 127.77.0.9\nport 5354\n' >"/etc/resolver/$d"; done
	sleep 1
	rm -f "/etc/resolver/$a" "/etc/resolver/$b"
	for d in "$a" "$b"; do printf '# relnet lo0\nnameserver 127.77.0.9\nport 53\n' >"/etc/resolver/$d"; done
	sleep 2
	row "recreate: listed with port 53 after rewrite" "$(scutil --dns | grep -A3 "domain   : $a\$" | grep -c 'port     : 53')"
	rm -f "/etc/resolver/$a" "/etc/resolver/$b"
	for i in $(seq 1 40); do
		listed "$a" || listed "$b" || { row "recreate: removed again" "gone after $((i * 250)) ms"; return; }
		sleep 0.25
	done
	row "recreate: removed again" "STILL LISTED after 10 s"
}
recreate

# relnet writes a NEW file as a temp file + hard link (os.Link) + removing
# the temp, and UPDATES it with rename(2). Is removal noticed then?
viaLink() {
	local d="relnetdel-$1" i
	local tmp="/etc/resolver/.relnet-spike$$"
	printf '# relnet lo0\nnameserver 127.77.0.9\nport 53\n' >"$tmp"
	ln "$tmp" "/etc/resolver/$d"
	rm -f "$tmp"
	sleep 1
	if [ "$2" = rename ]; then
		printf '# relnet lo0\nnameserver 127.77.0.9\nport 5354\n' >"$tmp"
		mv -f "$tmp" "/etc/resolver/$d"
		sleep 1
	fi
	listed "$d" || { row "$1" "never listed (skip)"; rm -f "/etc/resolver/$d"; return; }
	rm -f "/etc/resolver/$d"
	for i in $(seq 1 40); do
		listed "$d" || { row "$1" "gone after $((i * 250)) ms"; return; }
		sleep 0.25
	done
	row "$1" "STILL LISTED after 10 s"
}
viaLink link create
viaLink link_rename rename

echo "left in scutil --dns: $(scutil --dns | grep -c 'relnetdel-') (want 0 after cleanup)"

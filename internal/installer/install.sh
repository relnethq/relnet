#!/bin/sh
# relnet installer: adds a machine to a network (the agent) or installs the
# control server. Options and examples: usage() below, or --help.
set -eu

# The control server serving this script fills these in.
DEFAULT_CONTROL=''
DEFAULT_VERSION=''
# The ed25519 public keys (base64, space-separated) that sign releases:
# internal/buildinfo.ReleaseKeys, filled in by the control server serving this
# script and by scripts/release.sh. Empty = this build has no release key.
RELEASE_KEYS=''

BASE_URL=${RELNET_BASE_URL:-https://relnet.dev}
VERSION=${RELNET_VERSION:-$DEFAULT_VERSION}
CONTROL=${RELNET_CONTROL:-$DEFAULT_CONTROL}
AUTHKEY=${RELNET_AUTH_KEY:-}
KEYENV=${AUTHKEY:+1}
KEYFILE=${RELNET_AUTH_KEY_FILE:-}
unset RELNET_AUTH_KEY
# Tests only (internal/installer/script_test.go): every system path under it.
ROOT=${RELNET_TEST_ROOT:-}
# Root runs relnet from LIBEXEC, which only root can write (relnet service:
# internal/selfupdate.DefaultPaths); PREFIX/relnet is a link to it for the
# CLI, and PREFIX may be a user's (Homebrew's /usr/local/bin).
LIBEXEC=$ROOT/usr/local/libexec/relnet
BIN=$LIBEXEC/relnet
PREFIX=$ROOT/usr/local/bin
# Not /var/lib/relnet: that is the agent's, which runs as root and must not
# trust files the control's user can write.
DATA=$ROOT/var/lib/relnet-control
AGENT_DATA=$ROOT/var/lib/relnet
CONF=$ROOT/etc/relnet
UNIT=$ROOT/etc/systemd/system/relnet-control.service
SERVICE=relnet-control
AGENT_UNIT=$ROOT/etc/systemd/system/relnet.service # relnet service install
AGENT_SERVICE=relnet
# Updates ordered from the panel: the control (not root) leaves the version in
# REQUEST; a unit of its own runs this script as root (--from-panel), which
# says how it goes in UPD/status. Root writes nothing in DATA, which is the
# control's user's: a link left there would send it anywhere.
REQUEST=$DATA/update.request
UPD=$ROOT/var/lib/relnet-update
UPDATER=relnet-control-update
UPDATER_UNITS=$ROOT/etc/systemd/system/$UPDATER
# Where the control looks for new releases (its -update-source).
UPDATE_SOURCE=${RELNET_UPDATE_SOURCE:-https://github.com/relnethq/relnet/releases/latest/download/manifest.json}

NAME='' AGENT='' DOMAIN='' EMAIL='' TLS='' CERT='' KEY='' BINARY='' YES='' UNINSTALL='' PURGE='' DOWNLOAD='' SKIPSIG='' ASKKEY='' NOCHECK='' PANEL='' WRITEUNITS='' DIED='' PORT='' PLAINHTTP=''

# ---- output ----

if [ -t 1 ]; then
	B=$(printf '\033[1m') DIM=$(printf '\033[2m') G=$(printf '\033[32m') Y=$(printf '\033[33m') R=$(printf '\033[31m') C=$(printf '\033[36m') N=$(printf '\033[0m')
else
	B='' DIM='' G='' Y='' R='' C='' N=''
fi
step() { printf '%s==>%s %s\n' "$C" "$N" "$*"; }
ok() { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$*" >&2; }
die() {
	DIED=$*
	printf '%serror:%s %s\n' "$R" "$N" "$*" >&2
	exit 1
}

# usage: a heredoc, not this file's comments: with curl | sh there is no file.
usage() {
	cat <<EOF
relnet installer

Add a machine to a network (the agent; the panel's "Add machine" gives the
command, served by the control server itself at /install.sh):

  curl -fsSL https://relnet.example.com/install.sh | sudo sh -s -- --ask-key --name laptop

  asks for the auth key (paste it; it is not shown), installs relnet and
  runs "relnet up" as a service (relnet service install, so the control can
  update it); the key registers the machine once and is then deleted. With
  no terminal, give it in a file only root can read:

  curl -fsSLo install.sh https://relnet.example.com/install.sh
  sudo sh install.sh --auth-key-file /root/relnet.key --name web1

  --agent without a key installs (or updates) only the binary. The key never
  goes in a command line (RELNET_AUTH_KEY still works, but sudo shows it to
  every user in ps and it stays in the shell history).

Install the control server (API + web panel); prints the link that creates
the first admin account:

  curl -fsSL $BASE_URL/install | sh
  curl -fsSL $BASE_URL/install | sh -s -- --domain relnet.example.com --email you@example.com --yes
  curl -fsSL $BASE_URL/install | sh -s -- --tls none --domain 203.0.113.10 --port 7070 --yes
  curl -fsSL $BASE_URL/install | RELNET_VERSION=v0.8.0 sh

Running it again updates relnet and keeps the data. Options:

  --control URL        agent: the control server (default: the one serving this script)
  --name NAME          agent: this machine's name in the network
  --ask-key            agent: ask for the auth key on the terminal
  --auth-key-file FILE agent: read the auth key from FILE (- = stdin, when
                       this script is a file and not piped); also
                       RELNET_AUTH_KEY_FILE
  --insecure-http      agent: accept a control server without HTTPS (--tls none)
  --agent              agent mode without a key: binary only
  -- ARGS              agent: more arguments of relnet up (relnet up -h), e.g.
                       -- -backend kernel -advertise-routes 10.0.0.0/24
                       (default backend: userspace, which has NAT traversal)
  --domain HOST        the name people use to reach the server (with --tls none,
                       its IPv4 address; default: this machine's)
  --email ADDR         Let's Encrypt contact (expiry warnings)
  --tls MODE           acme (default: automatic HTTPS with Let's Encrypt),
                       proxy (behind your reverse proxy: plain HTTP on 127.0.0.1:7070),
                       own (your certificate: --cert and --key),
                       none (no domain: http://IP:PORT, NOT encrypted: passwords
                       and keys can be read on the way; for tests or a private
                       network)
  --port PORT          with --tls none: the port of the panel (default 7070)
  --cert FILE --key FILE
  --version VERSION    a release (default: the latest)
  --binary FILE        install this binary instead of downloading (tests)
  --download FILE      only download and verify the binary into FILE (no root)
  --insecure-skip-signature
                       install even if the release signature cannot be checked
  --no-update-check    control: never ask GitHub for new versions (by default it
                       asks once an hour, and the panel offers the update)
  --yes                no questions (needs --domain, except with --tls none)
  --uninstall          stop and remove the service and binary (data stays)
  --purge              with --uninstall: remove the data too (asks first;
                       --yes does not)

Linux with systemd, amd64 or arm64; on macOS, only the agent (launchd). Needs
root (or sudo).
EOF
	exit "${1:-0}"
}

while [ $# -gt 0 ]; do
	case $1 in
	--domain) DOMAIN=${2:-}; shift ;;
	--email) EMAIL=${2:-}; shift ;;
	--tls) TLS=${2:-}; shift ;;
	--port) PORT=${2:-}; shift ;;
	--insecure-http) PLAINHTTP=1 ;;
	--cert) CERT=${2:-}; shift ;;
	--key) KEY=${2:-}; shift ;;
	--version) VERSION=${2:-}; shift ;;
	--binary) BINARY=${2:-}; shift ;;
	--download) DOWNLOAD=${2:-}; shift ;;
	--insecure-skip-signature) SKIPSIG=1 ;;
	--control) CONTROL=${2:-}; shift ;;
	--name) NAME=${2:-}; shift ;;
	--agent) AGENT=1 ;;
	--ask-key) ASKKEY=1 ;;
	--no-update-check) NOCHECK=1 ;;
	--from-panel) PANEL=1 ;;       # internal: the updater unit
	--write-units) WRITEUNITS=1 ;; # internal: the control's units of this version
	--auth-key-file) KEYFILE=${2:-}; shift ;;
	--yes | -y) YES=1 ;;
	--uninstall) UNINSTALL=1 ;;
	--purge) PURGE=1 ;;
	-h | --help) usage 0 ;;
	--)
		shift
		break
		;;
	*) die "unknown option $1 (see --help)" ;;
	esac
	shift
done
# What is left (after --) goes to relnet up, in the agent's service.
UPARGS=$#

# ---- platform ----

AGENT_LOGS="journalctl -u $AGENT_SERVICE -f"
case $(uname -s) in
Linux) OS=linux ;;
Darwin)
	OS=darwin
	# The paths of relnet service (internal/selfupdate/service_darwin.go).
	AGENT_SERVICE=com.relnet.agent
	AGENT_UNIT=$ROOT/Library/LaunchDaemons/$AGENT_SERVICE.plist
	AGENT_DATA="$ROOT/Library/Application Support/relnet"
	AGENT_LOG=$ROOT/var/log/relnet.log
	AGENT_LOGS="tail -f $AGENT_LOG"
	;;
*) die "relnet's installer supports Linux and macOS only (found $(uname -s))" ;;
esac
case $(uname -m) in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "unsupported CPU $(uname -m) (amd64 and arm64 only)" ;;
esac
command -v curl >/dev/null 2>&1 || die "curl is needed"

# fetch: curl for the release: https only (also after a redirect), TLS 1.2+,
# retries, and no endless hang.
fetch() {
	curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 600 "$@"
}

# ---- the binary ----

# find_openssl: an OpenSSL 3 or newer (ed25519 with -rawin; macOS's LibreSSL
# has neither), also Homebrew's when it is not the first in PATH.
find_openssl() {
	for o in openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
		case $("$o" version 2>/dev/null) in
		"OpenSSL "[3-9].*)
			OPENSSL=$o
			return 0
			;;
		esac
	done
	return 1
}

# verify_signature DIR: DIR/manifest.json.sig signs DIR/manifest.json as
# release $VERSION with one of RELEASE_KEYS (internal/releasesig: ed25519 over
# "relnet-sig-v1" 0 version 0 sha256(manifest.json)). The version in the
# signed message is ours, not the file's: a signature of another release
# does not pass.
verify_signature() {
	[ "$(sed -n 1p "$1/manifest.json.sig")" = relnet-sig-v1 ] || return 1
	[ "$(sed -n 3p "$1/manifest.json.sig")" = "version $VERSION" ] || return 1
	sig=$(sed -n 's/^sig //p' "$1/manifest.json.sig")
	[ -n "$sig" ] || return 1
	printf '%s' "$sig" | "$OPENSSL" base64 -d -A >"$1/sig.bin" 2>/dev/null || return 1
	[ "$(wc -c <"$1/sig.bin" | tr -d ' ')" = 64 ] || return 1
	{
		printf 'relnet-sig-v1\000%s\000' "$VERSION"
		"$OPENSSL" dgst -sha256 -binary "$1/manifest.json"
	} >"$1/msg" || return 1
	for k in $RELEASE_KEYS; do
		# An ed25519 SubjectPublicKeyInfo: a fixed 12-byte prefix (RFC 8410)
		# and the 32 bytes of the key.
		der=$({
			printf '\060\052\060\005\006\003\053\145\160\003\041\000'
			printf '%s' "$k" | "$OPENSSL" base64 -d -A
		} | "$OPENSSL" base64 -A) || continue
		printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$der" >"$1/key.pem"
		if "$OPENSSL" pkeyutl -verify -pubin -inkey "$1/key.pem" -rawin -in "$1/msg" -sigfile "$1/sig.bin" >/dev/null 2>&1; then
			return 0
		fi
	done
	return 1
}

# manifest_sha256 MANIFEST NAME: the sha256 the manifest gives NAME (nothing
# if the manifest is not release $VERSION's).
manifest_sha256() {
	flat=$(tr -d ' \t\r\n' <"$1")
	case $flat in *'"version":"'"$VERSION"'"'*) ;; *) return 0 ;; esac
	printf '%s\n' "$flat" | tr '}' '\n' | grep -F "\"name\":\"$2\"" |
		sed -n 's/.*"sha256":"\([0-9a-f]\{64\}\)".*/\1/p'
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then _sum=$(sha256sum "$1"); else _sum=$(shasum -a 256 "$1"); fi
	printf '%s' "${_sum%% *}"
}

# download_progress URL FILE: writes the percentage of FILE to the status, in
# the background, until progress_stop.
PROGRESS=
download_progress() {
	size=$(fetch -I "$1" 2>/dev/null | tr -d '\r' | sed -n 's/^[Cc]ontent-[Ll]ength: *\([0-9]\{1,12\}\)$/\1/p' | tail -n 1) || size=
	[ "${size:-0}" -gt 0 ] || return 0
	(
		trap - EXIT
		while sleep 1; do
			have=$(wc -c <"$2" 2>/dev/null | tr -d ' ') || have=0
			pct=$((${have:-0} * 100 / size))
			[ "$pct" -le 99 ] || pct=99
			put_status downloading "$pct"
		done
	) &
	PROGRESS=$!
}
progress_stop() {
	[ -n "$PROGRESS" ] || return 0
	kill "$PROGRESS" 2>/dev/null || true
	wait "$PROGRESS" 2>/dev/null || true
	PROGRESS=
}

fetch_binary() { # fetch_binary DEST
	if [ -n "$BINARY" ]; then
		[ -f "$BINARY" ] || die "--binary $BINARY: no such file"
		cp "$BINARY" "$1"
		warn "--binary: $BINARY is used as it is (not verified)"
		return
	fi
	if [ -z "$VERSION" ]; then
		VERSION=$(fetch "$BASE_URL/relnet/latest") || die "cannot reach $BASE_URL to find the latest version"
		VERSION=$(printf '%s' "$VERSION" | tr -d '[:space:]')
	fi
	# It goes in URLs and file names.
	printf '%s\n' "$VERSION" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' ||
		die "version $VERSION is not vX.Y.Z"
	url="$BASE_URL/relnet/$VERSION"
	file="relnet_${VERSION}_${OS}_$ARCH" # scripts/build-release.sh
	step "Downloading relnet $VERSION ($OS/$ARCH)"
	[ -z "$PANEL" ] || download_progress "$url/$file" "$1"
	fetch "$url/$file" -o "$1" || die "download failed: $url/$file"
	progress_stop
	got=$(sha256_of "$1")

	if [ -z "$RELEASE_KEYS" ]; then
		# Nothing to check a signature with. SHA256SUMS comes from the same
		# server as the binary: it only catches a broken download.
		warn "this installer has no release signing key: relnet $VERSION is NOT verified as a release, only checked against SHA256SUMS from $BASE_URL"
	elif [ -n "$SKIPSIG" ]; then
		warn "--insecure-skip-signature: the release signature is NOT checked"
	else
		mkdir -p "$TMP/release"
		{ fetch "$url/manifest.json" -o "$TMP/release/manifest.json" &&
			fetch "$url/manifest.json.sig" -o "$TMP/release/manifest.json.sig"; } ||
			die "relnet $VERSION has no signed manifest at $url (manifest.json, manifest.json.sig); an unsigned release is not installed (--insecure-skip-signature to install it anyway)"
		find_openssl || die "OpenSSL 3 is needed to check the release signature (Debian/Ubuntu: apt install openssl; macOS: brew install openssl@3), or --insecure-skip-signature"
		verify_signature "$TMP/release" || die "the signature of relnet $VERSION does not verify with this installer's release keys: not installed"
		want=$(manifest_sha256 "$TMP/release/manifest.json" "$file")
		[ "$(printf '%s\n' "$want" | grep -c .)" = 1 ] || die "the signed manifest of relnet $VERSION has no $file"
		[ "$want" = "$got" ] || die "$file does not match the signed manifest of relnet $VERSION (want $want, got $got)"
		ok "release signature verified (relnet $VERSION)"
		return
	fi
	sums=$(fetch "$url/SHA256SUMS") || die "download failed: $url/SHA256SUMS"
	want=$(printf '%s\n' "$sums" | awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }')
	[ -n "$want" ] || die "SHA256SUMS has no $file"
	[ "$want" = "$got" ] || die "checksum mismatch for $file (want $want, got $got)"
	ok "checksum verified (no release signature)"
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if [ -n "$DOWNLOAD" ]; then
	fetch_binary "$TMP/relnet"
	chmod 0755 "$TMP/relnet"
	mv "$TMP/relnet" "$DOWNLOAD" || die "cannot write $DOWNLOAD"
	ok "$DOWNLOAD"
	exit 0
fi

# ---- privileges ----

if [ "$(id -u)" -eq 0 ]; then
	SUDO=
elif command -v sudo >/dev/null 2>&1; then
	SUDO=sudo
else
	die "run as root (or install sudo)"
fi
run() { $SUDO "$@"; }

# ---- an update ordered from the panel ----

# put_status STATE [PERCENT] [ERROR]: what the control tells the panel
# (internal/control/self_update.go reads it).
put_status() {
	run install -d -m 0755 "$UPD"
	printf 'state %s\nversion %s\npercent %s\nat %s\nerror %s\n' "$1" "$VERSION" "${2:-0}" "$(date +%s)" "$(printf '%s' "${3:-}" | tr '\n' ' ')" |
		run tee "$UPD/status.tmp" >/dev/null
	run mv -f "$UPD/status.tmp" "$UPD/status"
}
as_relnet() { run runuser -u relnet -- "$@"; }

if [ -n "$PANEL" ]; then
	# Read as the control's user (the file may be a link), and taken away
	# first: the path unit starts this again while it is there.
	VERSION=$(as_relnet head -c 64 "$REQUEST" 2>/dev/null) || VERSION=
	run rm -f "$REQUEST"
	printf '%s\n' "$VERSION" | grep -Eqx 'v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}' || {
		VERSION=
		die "no valid version in $REQUEST"
	}
	SWAPPED='' STOPPED=''
	panel_exit() {
		rc=$?
		trap - EXIT
		progress_stop
		if [ $rc -ne 0 ]; then
			why=${DIED:-"it stopped halfway: journalctl -u $UPDATER"}
			[ -z "$STOPPED" ] || control_rollback || why="$why; and the previous version did not come back: journalctl -u $SERVICE"
			put_status failed 0 "$why" || true
		fi
		rm -rf "$TMP"
		exit $rc
	}
	trap panel_exit EXIT
	trap 'exit 1' INT TERM
	put_status downloading 0
	[ -f "$UNIT" ] && [ -f "$CONF/control.env" ] || die "the control server is not installed here"
	# What the panel orders is always checked: whoever controls the control's
	# user must not choose what root installs.
	[ -n "$RELEASE_KEYS" ] || die "this build has no release key, so it cannot check the new version"
	SKIPSIG='' BINARY=''
	cur=$("$BIN" version 2>/dev/null) || cur=
	printf '%s\n' "$cur" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+' || die "the installed version (${cur:-unknown}) is not a release"
	newest=$(printf '%s\n%s\n' "$cur" "$VERSION" | sort -V | tail -n 1)
	[ "$VERSION" != "$cur" ] && [ "$newest" = "$VERSION" ] || die "$VERSION is not newer than $cur"
fi

# ---- the auth key ----

# Never from a command line: sudo's arguments (sudo VAR=... sh) are in ps for
# every user while this runs, and in the shell's history.
if [ -n "$KEYFILE" ]; then
	if [ "$KEYFILE" = - ]; then
		# Piped (curl | sh), stdin is this script.
		[ -f "$0" ] || die "--auth-key-file -: stdin is this script when it comes from a pipe; save it first (curl -fsSLo install.sh ...) or use --ask-key"
		IFS= read -r AUTHKEY || [ -n "$AUTHKEY" ] || die "--auth-key-file -: nothing on stdin"
	else
		[ -r "$KEYFILE" ] || die "--auth-key-file $KEYFILE: cannot read it"
		IFS= read -r AUTHKEY <"$KEYFILE" || [ -n "$AUTHKEY" ] || die "--auth-key-file $KEYFILE is empty"
	fi
	KEYENV=
elif [ -n "$ASKKEY" ]; then
	(: </dev/tty) 2>/dev/null || die "--ask-key needs a terminal; without one use --auth-key-file FILE"
	printf 'Auth key (from the panel; it is not shown as you paste it): ' >/dev/tty
	stty -echo </dev/tty 2>/dev/null || true
	IFS= read -r AUTHKEY </dev/tty || AUTHKEY=
	stty echo </dev/tty 2>/dev/null || true
	printf '\n' >/dev/tty
	KEYENV=
fi
AUTHKEY=$(printf '%s' "$AUTHKEY" | tr -d ' \t\r')
if [ -n "$ASKKEY$KEYFILE" ] && [ -z "$AUTHKEY" ]; then die "no auth key given"; fi
case $AUTHKEY in *[!A-Za-z0-9_-]*) die "that does not look like an auth key (rla_...)" ;; esac
if [ -n "$KEYENV" ]; then
	warn "RELNET_AUTH_KEY: in 'sudo RELNET_AUTH_KEY=... sh' every user of this machine can read the key in ps while this runs, and it stays in your shell history. Use --ask-key or --auth-key-file, and a single-use key"
fi

# Served by a control server (or given a key): add this machine to it.
if [ -n "$AUTHKEY" ] || { [ -n "$DEFAULT_CONTROL" ] && [ -z "$DOMAIN$TLS" ]; }; then AGENT=1; fi

[ "$UPARGS" -eq 0 ] || [ -n "$AGENT" ] || die "the arguments after -- are relnet up's: only for adding a machine (agent)"
case $OS in
linux) [ -d "$ROOT/run/systemd/system" ] || die "systemd is not running here; start relnet by hand: relnet control -h" ;;
darwin) [ -n "$AGENT$UNINSTALL" ] || die "the control server needs Linux; on a Mac this only adds the machine to a network (the panel's Add machine gives the command)" ;;
esac

# Questions go to the terminal even when the script comes from a pipe.
TTY=
if [ -z "$YES" ] && (: </dev/tty) 2>/dev/null; then TTY=/dev/tty; fi
ask() { # ask VAR "question" [default]
	if [ -z "$TTY" ]; then
		eval "$1=\${3:-}"
		return
	fi
	if [ -n "${3:-}" ]; then
		printf '%s %s[%s]%s ' "$2" "$DIM" "$3" "$N" >"$TTY"
	else
		printf '%s ' "$2" >"$TTY"
	fi
	read -r _answer <"$TTY" || _answer=
	[ -n "$_answer" ] || _answer=${3:-}
	eval "$1=\$_answer"
}

# ---- uninstall ----

[ -z "$PURGE" ] || [ -n "$UNINSTALL" ] || die "--purge goes with --uninstall"
if [ -n "$UNINSTALL" ]; then
	if [ -n "$PURGE" ] && [ -z "$YES" ]; then
		# The database and its key have no other copy.
		[ -n "$TTY" ] || die "--purge deletes relnet's data for good ($DATA: the database and its key; $AGENT_DATA; $CONF); add --yes to confirm"
		printf '  %s--purge deletes for good%s %s (the database and its key), %s and %s.\n' "$B$R" "$N" "$DATA" "$AGENT_DATA" "$CONF" >"$TTY"
		sure=
		ask sure "  Type purge to go on:"
		[ "$sure" = purge ] || die "nothing removed"
	fi
	step "Removing relnet"
	if [ -f "$AGENT_UNIT" ]; then
		# An older installer left the binary in PREFIX.
		old=$BIN
		[ -x "$old" ] || old=$PREFIX/relnet
		if [ -n "$PURGE" ]; then
			run "$old" service uninstall -purge || die "the agent was not removed"
		else
			run "$old" service uninstall || die "the agent was not removed"
		fi
		ok "service $AGENT_SERVICE removed"
	fi
	if [ -f "$UNIT" ]; then
		run systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
		run systemctl disable --now "$UPDATER.path" >/dev/null 2>&1 || true
		run rm -f "$UNIT" "$UPDATER_UNITS.path" "$UPDATER_UNITS.service"
		run rm -rf "$UPD"
		run systemctl daemon-reload
		ok "service $SERVICE removed"
	fi
	run rm -f "$PREFIX/relnet" "$BIN" "$BIN.new" "$BIN.control-old"
	run rmdir "$LIBEXEC" 2>/dev/null || true
	ok "binary removed"
	if [ -n "$PURGE" ]; then
		run rm -rf "$DATA" "$AGENT_DATA" "$CONF"
		if id relnet >/dev/null 2>&1; then run userdel relnet >/dev/null 2>&1 || true; fi
		ok "data, configuration and the relnet user removed"
	else
		printf '  data kept in %s, %s and %s (remove them with --uninstall --purge)\n' "$DATA" "$AGENT_DATA" "$CONF"
	fi
	exit 0
fi

# ---- the binary ----

if [ -z "$WRITEUNITS" ]; then
	fetch_binary "$TMP/relnet"
	chmod 0755 "$TMP/relnet"
fi

# uid_mode PATH: its owner's uid and its octal mode.
uid_mode() {
	if stat -c %u / >/dev/null 2>&1; then
		stat -c '%u %a' "$1" # GNU
	else
		stat -f '%u %Mp%Lp' "$1" # BSD, macOS
	fi
}

# Root trusts uid 0 and, in tests, the owner of RELNET_TEST_ROOT.
TRUSTED_UID=0
if [ -n "$ROOT" ]; then
	TRUSTED_UID=$(uid_mode "$ROOT")
	TRUSTED_UID=${TRUSTED_UID% *}
fi

# root_only DIR: DIR and every directory above it belong to root and nobody
# else can write them (in a sticky one, like /tmp, others cannot replace what
# is not theirs). Who could would replace what root runs from DIR.
root_only() {
	d=$(cd -P "$1" 2>/dev/null && pwd -P) || return 1
	while :; do
		st=$(uid_mode "$d") || return 1
		uid=${st% *} mode=${st#* }
		if [ "$uid" != 0 ] && [ "$uid" != "$TRUSTED_UID" ]; then
			warn "$d belongs to uid $uid, not root"
			return 1
		fi
		m=$((0$mode))
		if [ $((m & 18)) -ne 0 ] && [ $((m & 512)) -eq 0 ]; then # 022, and not sticky (01000)
			warn "$d can be written by others than root (mode $mode)"
			return 1
		fi
		[ "$d" != / ] || return 0
		d=${d%/*}
		[ -n "$d" ] || d=/
	done
}

# install_binary: the binary goes where only root writes, and PREFIX/relnet
# links to it.
install_binary() {
	run install -d -m 0755 "$LIBEXEC"
	root_only "$LIBEXEC" || die "$LIBEXEC is not only root's: relnet runs as root from there, so it is not installed (fix the owner and mode of the directories above)"
	run install -m 0755 "$TMP/relnet" "$BIN"
	run mkdir -p "$PREFIX" # a new Mac has no /usr/local/bin
	run ln -sf "$BIN" "$PREFIX/relnet"
	ok "$BIN ($("$BIN" version 2>/dev/null || echo "${VERSION:-local build}")), linked from $PREFIX/relnet"
}

# ---- agent: this machine joins a network ----

joined() { # joined: prints "node <id> (<name>) <ip>" once this machine is registered
	run "$BIN" status 2>/dev/null | awk '$1 == "node" { print; found = 1 } END { exit !found }'
}

agent_restart() {
	if [ "$OS" = darwin ]; then
		run launchctl kickstart -k "system/$AGENT_SERVICE"
	else
		run systemctl restart "$AGENT_SERVICE"
	fi
}
agent_crashing() { # the service manager had to start it again (macOS: wait for the timeout)
	[ "$OS" = linux ] && [ "$(run systemctl show -p NRestarts --value "$AGENT_SERVICE" 2>/dev/null || echo 0)" -ge 2 ]
}
agent_last_logs() {
	if [ "$OS" = darwin ]; then run tail -n 15 "$AGENT_LOG"; else run journalctl -u "$AGENT_SERVICE" -n 15 --no-pager; fi
}

if [ -n "$AGENT" ]; then
	step "Installing relnet"
	install_binary
	if [ -f "$AGENT_UNIT" ]; then
		[ "$UPARGS" -eq 0 ] || warn "relnet is already installed here: the arguments after -- were not used (change them with sudo relnet set ...)"
		# The service again with its saved arguments (without the key, which
		# is spent): the unit and the launcher are this version's, and so is
		# the path of the binary.
		saved=$(run cat "$CONF/up.args" 2>/dev/null) || saved=
		set --
		skip=
		while IFS= read -r a; do
			if [ -n "$skip" ]; then
				skip=
				continue
			fi
			case $a in
			-authkey-file) skip=1 ;;
			'') ;;
			*) set -- "$@" "$a" ;;
			esac
		done <<EOF
$saved
EOF
		if [ $# -gt 0 ]; then
			run "$BIN" service install -- "$@" || die "the service did not start; its log: $AGENT_LOGS"
		else
			agent_restart
		fi
		ok "service $AGENT_SERVICE restarted"
		if [ -n "$AUTHKEY" ]; then
			warn "this machine is already in a network as $(joined | awk '{ print $3, $4 }'); the key was not used"
			warn "to move it: sudo relnet down -leave, then run the command again"
		fi
		exit 0
	fi
	if [ -z "$AUTHKEY" ]; then
		printf '\n  relnet is installed. To join a network, run the command from the panel (Add machine).\n\n'
		exit 0
	fi
	[ -n "$CONTROL" ] || die "--control URL is needed (the relnet control server to join)"
	# https://, or http:// only to this machine itself (the key goes in the
	# clear): the exact host, not a prefix (http://localhost.evil.example).
	host=${CONTROL#*://}
	host=${host%%/*}
	case $CONTROL in
	https://*) ;;
	http://*)
		case $host in
		localhost | localhost:* | 127.0.0.1 | 127.0.0.1:* | '[::1]' | '[::1]:'*) ;;
		*)
			[ -n "$PLAINHTTP" ] || die "--control must be an https:// URL (plain http:// only to localhost, or with --insecure-http: this machine's key travels unencrypted)"
			warn "$CONTROL has no HTTPS: this machine's keys travel unencrypted, and who can change that traffic controls what it connects to"
			set -- -insecure "$@"
			;;
		esac
		;;
	*) die "--control must be an https:// URL" ;;
	esac
	# No user@ (https://relnet.example.com@evil.example), no odd characters.
	case $host in '' | [.:-]* | *[!A-Za-z0-9.:\[\]-]*) die "--control $CONTROL: not a host name" ;; esac
	hp=${host##*]} # the port, after an [IPv6]
	case $hp in *:*)
		case ${hp##*:} in '' | *[!0-9]*) die "--control $CONTROL: bad port" ;; esac
		;;
	esac
	case $NAME in *[!A-Za-z0-9-]* | -*) die "--name $NAME: letters, digits and hyphens only" ;; esac
	# The key goes in a root-only file, never in arguments.
	(umask 077 && printf '%s\n' "$AUTHKEY" >"$TMP/authkey")
	# The userspace backend has NAT traversal (relay, STUN); kernel WireGuard
	# does not, so a machine behind NAT would not reach others behind NAT.
	backend=
	for a in "$@"; do
		case $a in -backend | -backend=* | --backend | --backend=*) backend=1 ;; esac
	done
	[ -n "$backend" ] || set -- -backend userspace "$@"
	[ -z "$NAME" ] || set -- -name "$NAME" "$@"
	set -- -control "$CONTROL" "$@"
	step "Joining $CONTROL"
	if ! run "$BIN" service install -authkey-file "$TMP/authkey" -- "$@"; then
		# It may have copied the key to $CONF/authkey before failing.
		run rm -f "$CONF/authkey" || true
		die "the service did not start; its log: $AGENT_LOGS"
	fi
	i=0
	until node=$(joined); do
		i=$((i + 1))
		if [ $i -ge 45 ] || agent_crashing; then
			agent_last_logs >&2 || true
			run "$BIN" service uninstall >/dev/null 2>&1 || true
			run rm -f "$CONF/authkey" || true
			die "this machine could not join; the log is above (an expired or used key? create a new one in the panel)"
		fi
		sleep 1
	done
	# Registered: the node's own key in its state takes over. Emptied, not
	# removed: the service's arguments name the file.
	run sh -c ": >'$CONF/authkey'"
	ok "joined as $(printf '%s' "$node" | awk '{ print $3, $4 }')"
	printf '\n  %sThis machine is in the network.%s relnet starts with the system (service %s).\n' "$B$G" "$N" "$AGENT_SERVICE"
	printf '  Status: relnet status    Logs: %s\n\n' "$AGENT_LOGS"
	exit 0
fi

# ---- update ----

# control_unit writes the control's systemd unit (again on every update: the
# binary's path may have changed), and the two of the updater.
control_unit() {
	run tee "$UPDATER_UNITS.path" >/dev/null <<EOF
[Unit]
Description=relnet control server: updates ordered from the panel

[Path]
PathExists=$REQUEST

[Install]
WantedBy=multi-user.target
EOF
	# The installer inside the installed binary, with its release keys.
	run tee "$UPDATER_UNITS.service" >/dev/null <<EOF
[Unit]
Description=relnet control server: install the version ordered from the panel

[Service]
Type=oneshot
RuntimeDirectory=$UPDATER
Environment=RELNET_BASE_URL=$BASE_URL
ExecStart=/bin/sh -c '"$BIN" release install-script >/run/$UPDATER/install.sh && exec sh /run/$UPDATER/install.sh --from-panel'
EOF
	run tee "$UNIT" >/dev/null <<EOF
[Unit]
Description=relnet control server
Documentation=$BASE_URL
After=network-online.target
Wants=network-online.target

[Service]
User=relnet
Group=relnet
EnvironmentFile=$CONF/control.env
Environment=RELNET_UPDATE_REQUEST=$REQUEST
Environment=RELNET_UPDATE_STATUS=$UPD/status
ExecStart=$BIN control \$RELNET_ARGS
WorkingDirectory=$DATA
Restart=on-failure
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$DATA
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
}

if [ -n "$WRITEUNITS" ]; then
	control_unit
	run systemctl daemon-reload
	exit 0
fi

# update_args: the control's flags for new releases.
update_args() {
	if [ -n "$NOCHECK" ]; then printf '%s' "-update-check=false"; else printf '%s' "-update-source $UPDATE_SOURCE"; fi
}
say_check() { ok "asks GitHub for new versions once an hour (turn it off in the panel: Settings, Server)"; }

# control_healthy: the control answers on this machine, and is $VERSION.
control_healthy() {
	listen=$(printf ' %s ' "$cur_args" | sed -n 's/.* -listen \([^ ]*\) .*/\1/p')
	[ -n "$listen" ] || listen=:443 # -acme-domain's default
	host=${listen%:*}
	case $host in '' | 0.0.0.0 | '[::]') host=127.0.0.1 ;; esac
	case $cur_tls in proxy | none) scheme=http ;; *) scheme=https ;; esac
	curl -fsSk --noproxy '*' --max-time 5 --connect-to "::$host:${listen##*:}" "$scheme://$cur_domain/healthz" 2>/dev/null |
		grep -qF "\"version\":\"$1\""
}

wait_healthy() { # wait_healthy VERSION: up to two minutes (migrations)
	i=0
	until control_healthy "$1"; do
		i=$((i + 1))
		restarts=$(run systemctl show -p NRestarts --value "$SERVICE" 2>/dev/null) || restarts=0
		if [ $i -ge 60 ] || [ "${restarts:-0}" -ge 3 ] || run systemctl is-failed --quiet "$SERVICE"; then return 1; fi
		sleep 2
	done
}

# control_rollback: the binary, the units and the database of before.
control_rollback() {
	step "Going back to $cur"
	run systemctl stop "$SERVICE" || true
	if [ -n "$SWAPPED" ]; then
		run mv -f "$BIN.control-old" "$BIN" || return 1
		# A migration cannot be undone, only put back.
		# shellcheck disable=SC2016 # expanded by the inner sh
		as_relnet sh -c 'rm -f "$1/relnet.db" "$1/relnet.db-wal" "$1/relnet.db-shm" && cp -p "$1"/update-backup/relnet.db* "$1/"' sh "$DATA" || return 1
		control_unit
		run systemctl daemon-reload
	fi
	run systemctl reset-failed "$SERVICE" 2>/dev/null || true
	run systemctl start "$SERVICE" && wait_healthy "$cur"
}

if [ -f "$UNIT" ] && [ -f "$CONF/control.env" ]; then
	# What it was installed with. Read, not sourced: the values came from
	# flags.
	cur_url=$(sed -n 's/^RELNET_PUBLIC_URL="\(.*\)"$/\1/p' "$CONF/control.env")
	cur_args=$(sed -n 's/^RELNET_ARGS="\(.*\)"$/\1/p' "$CONF/control.env")
	case " $cur_args " in
	*" -acme-domain "*) cur_tls=acme ;;
	*" -tls-cert "*) cur_tls=own ;;
	*) case $cur_url in http://*) cur_tls=none ;; *) cur_tls=proxy ;; esac ;;
	esac
	cur_domain=${cur_url#*://} cur_port=
	if [ "$cur_tls" = none ]; then cur_port=${cur_domain##*:} cur_domain=${cur_domain%:*}; fi
	cur_email=$(printf ' %s ' "$cur_args" | sed -n 's/.* -acme-email \([^ ]*\) .*/\1/p')
	new_domain=$(printf '%s' "$DOMAIN" | sed 's#^https\{0,1\}://##; s#/.*##' | tr '[:upper:]' '[:lower:]')
	if { [ -n "$TLS" ] && [ "$TLS" != "$cur_tls" ]; } ||
		{ [ -n "$new_domain" ] && [ "$new_domain" != "$cur_domain" ]; } ||
		{ [ -n "$PORT" ] && [ "$PORT" != "$cur_port" ]; } ||
		{ [ -n "$EMAIL" ] && [ "$EMAIL" != "$cur_email" ]; }; then
		die "relnet is already installed here with --tls $cur_tls --domain $cur_domain${cur_port:+ --port $cur_port}${cur_email:+ --email $cur_email}, and running the installer again only updates it: nothing was changed. To change them: run it with --uninstall (the data stays), then again with the new options"
	fi
	if [ -n "$PANEL" ]; then
		case " $cur_args " in
		*" -db $DATA/relnet.db "*) ;;
		*) die "only a server with its SQLite database in $DATA is updated from the panel; run the installer" ;;
		esac
		put_status installing 100
		root_only "$LIBEXEC" || die "$LIBEXEC is not only root's"
		run install -m 0755 "$TMP/relnet" "$BIN.new"
		[ "$("$BIN.new" version 2>/dev/null)" = "$VERSION" ] || die "the new binary does not run on this machine"
		STOPPED=1
		run systemctl stop "$SERVICE"
		# shellcheck disable=SC2016 # expanded by the inner sh
		as_relnet sh -c 'umask 077; rm -rf "$1/update-backup" && mkdir "$1/update-backup" && cp -p "$1"/relnet.db* "$1/update-backup/"' sh "$DATA" ||
			die "the database could not be copied first (is the disk full?)"
		run cp -p "$BIN" "$BIN.control-old"
		SWAPPED=1
		run mv -f "$BIN.new" "$BIN"
		# The new version's units, from its own installer.
		# shellcheck disable=SC2015 # die if either fails
		"$BIN" release install-script >"$TMP/new.sh" && sh "$TMP/new.sh" --write-units || die "$VERSION could not write its service"
		run systemctl reset-failed "$SERVICE" 2>/dev/null || true # its starts of before do not count
		run systemctl start "$SERVICE" || die "$VERSION did not start"
		wait_healthy "$VERSION" || die "$VERSION did not answer"
		STOPPED=''
		run rm -f "$BIN.control-old"
		put_status "done" 100
		ok "relnet $VERSION is running; the database of before is in $DATA/update-backup"
		exit 0
	fi
	step "Updating relnet"
	install_binary
	case " $cur_args " in
	*" -update-"*) [ -z "$NOCHECK" ] || warn "--no-update-check: to change it, edit RELNET_ARGS in $CONF/control.env" ;;
	*)
		# Installed before the panel offered updates.
		check=$(update_args)
		run sed -i "s#^RELNET_ARGS=\"\(.*\)\"\$#RELNET_ARGS=\"\1 $check\"#" "$CONF/control.env"
		[ -n "$NOCHECK" ] || say_check
		;;
	esac
	if [ "$cur_tls" = own ] && [ -n "$CERT$KEY" ]; then
		[ -f "$CERT" ] && [ -f "$KEY" ] || die "--cert and --key: both, and existing files"
		run install -m 0640 -g relnet "$CERT" "$CONF/tls.crt"
		run install -m 0640 -g relnet "$KEY" "$CONF/tls.key"
		ok "certificate replaced"
	fi
	control_unit
	run systemctl daemon-reload
	run systemctl restart "$SERVICE"
	run systemctl enable --now "$UPDATER.path" >/dev/null 2>&1 || warn "$UPDATER.path did not start: the panel cannot update this server"
	sleep 2
	if run systemctl is-active --quiet "$SERVICE"; then
		ok "relnet updated and running"
	else
		die "relnet did not start after the update: journalctl -u $SERVICE -n 50"
	fi
	[ -z "$cur_url" ] || printf '\n  Open %s%s%s\n\n' "$B" "$cur_url" "$N"
	exit 0
fi

# ---- questions ----

printf '\n%srelnet%s — WireGuard mesh with a control server and a web panel\n\n' "$B" "$N"

if [ -z "$TLS" ]; then
	if [ -n "$TTY" ]; then
		printf '  How will people reach this server?\n' >"$TTY"
		printf '    1) Automatic HTTPS with Let'\''s Encrypt %s(a domain pointing here, ports 80 and 443 open)%s\n' "$DIM" "$N" >"$TTY"
		printf '    2) Behind my own reverse proxy %s(nginx, Caddy, Traefik… on this machine)%s\n' "$DIM" "$N" >"$TTY"
		printf '    3) With my own certificate\n' >"$TTY"
		printf '    4) No domain: by IP address and port %s(http, NOT encrypted: for tests or a private network)%s\n' "$DIM" "$N" >"$TTY"
		ask choice "  Choose" 1
	else
		choice=1
	fi
	case $choice in
	2) TLS=proxy ;;
	3) TLS=own ;;
	4) TLS=none ;;
	*) TLS=acme ;;
	esac
fi
case $TLS in acme | proxy | own | none) ;; *) die "--tls must be acme, proxy, own or none" ;; esac
[ -z "$PORT" ] || [ "$TLS" = none ] || die "--port goes with --tls none"

is_ipv4() { # is_ipv4 A: four numbers from 0 to 255
	printf '%s\n' "$1" | awk -F. 'NF != 4 { exit 1 } { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || length($i) > 3 || $i > 255) exit 1 }'
}
if [ "$TLS" = none ]; then
	# The address this machine goes out with; behind NAT it is a private one.
	myip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1) || myip=
	[ -n "$DOMAIN" ] || ask DOMAIN "  IP address people use to reach this server:" "$myip"
	[ -n "$PORT" ] || ask PORT "  Port:" 7070
	case $PORT in '' | 0* | *[!0-9]* | ??????*) die "--port $PORT is not a port" ;; esac
	[ "$PORT" -le 65535 ] || die "--port $PORT is not a port"
fi

[ -n "$DOMAIN" ] || ask DOMAIN "  Domain (e.g. relnet.example.com):"
DOMAIN=$(printf '%s' "$DOMAIN" | sed 's#^https\{0,1\}://##; s#/.*##' | tr '[:upper:]' '[:lower:]')
if [ "$TLS" = none ]; then
	is_ipv4 "$DOMAIN" || die "--tls none needs this server's IPv4 address, without the port (--domain 203.0.113.10 --port $PORT)"
else
	[ -n "$DOMAIN" ] || die "a domain is needed (--domain), or --tls none to use the IP address"
	case $DOMAIN in *.*) ;; *) die "--domain $DOMAIN is not a full host name" ;; esac
	if [ "$TLS" = acme ] && is_ipv4 "$DOMAIN"; then
		die "automatic HTTPS needs a domain, not an IP address; without one: --tls none --domain $DOMAIN (http, not encrypted)"
	fi
fi

if [ "$TLS" = acme ] && [ -z "$EMAIL" ]; then
	ask EMAIL "  Email for Let's Encrypt (optional):" ""
fi
if [ "$TLS" = own ]; then
	[ -n "$CERT" ] || ask CERT "  Certificate file (PEM, full chain):"
	[ -n "$KEY" ] || ask KEY "  Private key file (PEM):"
	[ -f "$CERT" ] && [ -f "$KEY" ] || die "certificate or key not found"
fi
PUBLIC_URL="https://$DOMAIN"
if [ "$TLS" = none ]; then
	PUBLIC_URL="http://$DOMAIN:$PORT"
	warn "$PUBLIC_URL has no HTTPS: passwords, keys and tokens travel unencrypted. Use it for tests or in a private network"
	case $DOMAIN in
	10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) warn "$DOMAIN is a private address: from the Internet, use the public one (--domain)" ;;
	esac
fi

# ---- checks ----

step "Checking this machine"
port_busy() { # port_busy PORT: something listens on TCP PORT
	if command -v ss >/dev/null 2>&1; then
		ss -Hltn "sport = :$1" 2>/dev/null | grep -q .
	else
		return 1
	fi
}
if [ "$TLS" = acme ] || [ "$TLS" = own ]; then
	for p in 443 $([ "$TLS" = acme ] && echo 80); do
		if port_busy "$p"; then
			die "port $p is in use ($(ss -Hltnp "sport = :$p" 2>/dev/null | sed -n 's/.*users:((\"\([^\"]*\)\".*/\1/p' | head -1)); stop that service or choose option 2 (reverse proxy)"
		fi
	done
	ok "ports 80/443 free"
else
	p=${PORT:-7070}
	if port_busy "$p"; then die "port $p is in use"; fi
	ok "port $p free"
fi
if [ "$TLS" = acme ]; then
	resolved=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{ print $1; exit }')
	if [ -z "$resolved" ]; then
		warn "$DOMAIN does not resolve yet: create an A record pointing to this server before Let's Encrypt can issue the certificate"
	elif ip -o addr 2>/dev/null | grep -qw "$resolved"; then
		ok "$DOMAIN resolves to this machine ($resolved)"
	else
		warn "$DOMAIN resolves to $resolved, not an address of this machine (fine behind NAT or a floating IP; otherwise fix the DNS record)"
	fi
fi

# ---- install ----

step "Installing"
install_binary
if ! id relnet >/dev/null 2>&1; then
	run useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin relnet
	ok "user relnet"
fi
run install -d -m 0750 -o relnet -g relnet "$DATA"
run install -d -m 0755 "$CONF"

args="-db $DATA/relnet.db -secret-key-file $DATA/relnet.key"
case $TLS in
acme)
	args="$args -acme-domain $DOMAIN -acme-cache $DATA/acme"
	[ -z "$EMAIL" ] || args="$args -acme-email $EMAIL"
	[ -z "${RELNET_ACME_DIRECTORY:-}" ] || args="$args -acme-directory $RELNET_ACME_DIRECTORY"
	;;
proxy) args="$args -listen 127.0.0.1:7070 -public-url $PUBLIC_URL -trusted-proxy 127.0.0.1 -trusted-proxy ::1" ;;
none) args="$args -listen :$PORT -public-url $PUBLIC_URL" ;;
own)
	run install -m 0640 -g relnet "$CERT" "$CONF/tls.crt"
	run install -m 0640 -g relnet "$KEY" "$CONF/tls.key"
	args="$args -listen :443 -public-url $PUBLIC_URL -tls-cert $CONF/tls.crt -tls-key $CONF/tls.key"
	;;
esac
args="$args $(update_args)"

printf '# relnet control flags (relnet control -h). Re-run the installer to update.\nRELNET_ARGS="%s"\nRELNET_PUBLIC_URL="%s"\n' "$args" "$PUBLIC_URL" |
	run tee "$CONF/control.env" >/dev/null
control_unit
ok "service $SERVICE"
[ -n "$NOCHECK" ] || say_check
run systemctl daemon-reload
run systemctl enable --now "$SERVICE" >/dev/null 2>&1 || die "the service did not start: journalctl -u $SERVICE -n 50"
run systemctl enable --now "$UPDATER.path" >/dev/null 2>&1 || warn "$UPDATER.path did not start: the panel cannot update this server"

# ---- wait ----

step "Starting"
health() {
	case $TLS in
	proxy | none) curl -fsS --max-time 3 "http://127.0.0.1:${PORT:-7070}/healthz" >/dev/null 2>&1 ;;
	acme) curl -fsS --max-time 5 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/healthz" >/dev/null 2>&1 ;;
	own) curl -fsSk --max-time 3 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/healthz" >/dev/null 2>&1 ;;
	esac
}
i=0
until health; do
	i=$((i + 1))
	if ! run systemctl is-active --quiet "$SERVICE"; then
		run journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
		die "relnet stopped; the log is above"
	fi
	if [ $i -ge 45 ]; then
		if [ "$TLS" = acme ]; then
			warn "no certificate yet; relnet keeps trying. Check: journalctl -u $SERVICE | grep acme"
		else
			warn "relnet does not answer yet: journalctl -u $SERVICE -f"
		fi
		break
	fi
	sleep 2
done
[ $i -ge 45 ] || ok "relnet is up"

SETUP=$(run runuser -u relnet -- "$BIN" control setup-url -db "$DATA/relnet.db" -public-url "$PUBLIC_URL" 2>/dev/null) || SETUP=

# ---- done ----

line='──────────────────────────────────────────────────────────────'
printf '\n%s%s%s\n' "$DIM" "$line" "$N"
printf '  %srelnet is installed.%s\n\n' "$B$G" "$N"
if [ -n "$SETUP" ]; then
	printf '  Create your admin account (the link works once):\n\n    %s%s%s\n\n' "$B" "$SETUP" "$N"
else
	printf '  Sign in at %s%s%s\n\n' "$B" "$PUBLIC_URL" "$N"
fi
[ "$TLS" != proxy ] || printf '  Point your reverse proxy for %s at %shttp://127.0.0.1:7070%s\n  (WebSocket upgrades on /v1/relay).\n\n' "$DOMAIN" "$B" "$N"
if [ "$TLS" = own ]; then
	printf '  Renewed certificate: copy it over %s/tls.crt and tls.key (relnet loads\n' "$CONF"
	printf '  it within a minute, no restart), e.g. as a certbot --deploy-hook:\n'
	printf '    install -m 0640 -g relnet CERT %s/tls.crt && install -m 0640 -g relnet KEY %s/tls.key\n\n' "$CONF" "$CONF"
fi
case $TLS in proxy) p='' ;; none) p="$PORT/tcp, " ;; *) p='443/tcp, ' ;; esac
printf '  Open in the firewall: %s' "$p"
[ "$TLS" = acme ] && printf '80/tcp, '
printf '3478/udp (STUN)\n'
printf '  Logs:      journalctl -u %s -f\n' "$SERVICE"
printf '  Update:    from the panel, or run this installer again\n'
printf '  Uninstall: curl -fsSL %s/install | sh -s -- --uninstall\n' "$BASE_URL"
printf '%s%s%s\n\n' "$DIM" "$line" "$N"

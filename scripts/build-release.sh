#!/usr/bin/env bash
# Build relnet's release binaries: linux and darwin × amd64 and arm64, with
# -X main.version, plus SHA256SUMS and the manifest.json the control and the
# agents read (M8, docs/PROTOCOL-M8.md "Release firmada").
#
#   scripts/build-release.sh [-o DIR] [-k KEYFILE] [VERSION]
#
# -k signs it (manifest.json.sig) with the release key, a PKCS#8 PEM ed25519
# private key that this script only reads (relnet release sign). Without it
# the release is unsigned and nobody installs it: sign it later, offline,
# with "relnet release sign -key KEYFILE DIR".
# VERSION is vX.Y.Z (optionally -prerelease, e.g. v0.0.0-test); by default
# the vX.Y.Z tag on HEAD (git describe --exact-match). Only plain vX.Y.Z
# releases count for "update available" (PROTOCOL-M7 §2.3): a prerelease is
# built, with a warning and without a manifest (-k refuses it). Output: DIR (default bin/release/VERSION, under the
# ignored bin/) with relnet_VERSION_GOOS_GOARCH, SHA256SUMS and manifest.json.
# The tree must be clean unless ALLOW_DIRTY=1 (a release is what the tag
# says). It refuses to build with a dev key (-X …buildinfo.devKey) in GOFLAGS.
# Env: GO (default go), TARGETS (default "linux/amd64 linux/arm64
# darwin/amd64 darwin/arm64"), ALLOW_DIRTY, SKIP_PANEL=1 (do not rebuild the
# web panel the binaries embed).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
GO=${GO:-go}
TARGETS=${TARGETS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64}

usage() {
	echo "usage: $0 [-o DIR] [-k KEYFILE] [VERSION]" >&2
	exit 2
}

out='' key=''
while getopts o:k:h opt; do
	case $opt in
	o) out=$OPTARG ;;
	k) key=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -le 1 ] || usage
if [ -n "$key" ]; then
	[ -r "$key" ] || { echo "build-release: cannot read the key file $key" >&2; exit 1; }
	key=$(cd "$(dirname "$key")" && pwd)/$(basename "$key")
fi

cd "$ROOT"
# A release never carries the dev key. The -ldflags below already replace the
# ones of GOFLAGS, and a vX.Y.Z binary ignores the key anyway: whoever asks
# for it here is confused, so stop.
for f in "${GOFLAGS:-}" "${LDFLAGS:-}" "$("$GO" env GOFLAGS)"; do
	case $f in
	*devKey*)
		echo "build-release: refusing to build a release with a dev key (-X relnet/internal/buildinfo.devKey)" >&2
		exit 1
		;;
	esac
done
version=${1:-}
if [ -z "$version" ]; then
	if ! version=$(git describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null); then
		echo "build-release: HEAD has no vX.Y.Z tag; give the version (e.g. $0 v0.7.0)" >&2
		exit 2
	fi
fi
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
if ! [[ $version =~ $semver ]]; then
	echo "build-release: version $version is not vX.Y.Z[-prerelease]" >&2
	exit 2
fi
if [ -n "${BASH_REMATCH[4]}" ]; then
	if [ -n "$key" ]; then
		echo "build-release: $version is a prerelease: only vX.Y.Z is ever signed" >&2
		exit 2
	fi
	echo "build-release: warning: $version is a prerelease; the update check ignores it (no manifest.json)" >&2
	manifest=
else
	manifest=1
fi
if [ "${ALLOW_DIRTY:-}" != 1 ] && [ -n "$(git status --porcelain --untracked-files=no)" ]; then
	echo "build-release: the working tree has changes (ALLOW_DIRTY=1 to build anyway)" >&2
	exit 1
fi

out=${out:-bin/release/$version}
mkdir -p "$out"
rm -f "$out"/relnet_* "$out"/SHA256SUMS "$out"/manifest.json "$out"/manifest.json.sig

if [ "${SKIP_PANEL:-}" != 1 ]; then
	echo "build-release: web panel" >&2
	(cd dashboard && npm ci --silent && npm run build --silent) >&2
fi

ldflags="-s -w -X main.version=$version"
names=()
for t in $TARGETS; do
	goos=${t%/*} goarch=${t#*/}
	name=relnet_${version}_${goos}_${goarch}
	echo "build-release: $name" >&2
	CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch "$GO" build -trimpath -ldflags "$ldflags" -o "$out/$name" ./cmd/relnet
	# The version string must really be in the binary (-trimpath keeps
	# -ldflags out of go version -m, so look at the bytes: any GOOS/GOARCH).
	if ! LC_ALL=C grep -q -a -F -- "$version" "$out/$name"; then
		echo "build-release: $name does not carry main.version=$version" >&2
		exit 1
	fi
	names+=("$name")
done

if command -v sha256sum >/dev/null; then
	sum=(sha256sum)
else
	sum=(shasum -a 256)
fi
(cd "$out" && "${sum[@]}" "${names[@]}" >SHA256SUMS && "${sum[@]}" -c SHA256SUMS >/dev/null)
echo "build-release: ${#names[@]} binaries and SHA256SUMS in $out" >&2
[ -n "$manifest" ] || exit 0

# manifest.json, from SHA256SUMS (names and versions have no JSON escapes).
{
	printf '{\n  "format": "relnet-manifest-v1",\n  "version": "%s",\n  "created_at": "%s",\n  "files": [' \
		"$version" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	sep=
	while read -r sha name; do
		plat=${name#"relnet_${version}_"}
		printf '%s\n    {"goos": "%s", "goarch": "%s", "name": "%s", "size": %d, "sha256": "%s"}' \
			"$sep" "${plat%_*}" "${plat#*_}" "$name" "$(wc -c <"$out/$name")" "$sha"
		sep=,
	done <"$out/SHA256SUMS"
	printf '\n  ]\n}\n'
} >"$out/manifest.json"

if [ -z "$key" ]; then
	echo "build-release: $out/manifest.json is NOT signed: relnet release sign -key KEYFILE $out" >&2
	exit 0
fi
"$GO" run ./cmd/relnet release sign -key "$key" "$out"
# Binaries that do not trust the key that signs them could never be updated
# from this release on.
if ! "$GO" run ./cmd/relnet release verify "$out" >&2; then
	echo "build-release: warning: the key is not one of internal/buildinfo/releasekey.go: agents will refuse this release" >&2
fi

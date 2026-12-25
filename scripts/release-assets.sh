#!/usr/bin/env bash
# Adds to a release directory (scripts/build-release.sh) the two files that
# relnet.dev redirects to in the newest GitHub release:
#
#   install.sh   relnet.dev/install, with the release keys of this tree
#   latest       relnet.dev/relnet/latest: the version, vX.Y.Z
#
#   scripts/release-assets.sh DIR vX.Y.Z
set -euo pipefail

[ $# -eq 2 ] && [ -f "$1/manifest.json" ] || { echo "usage: $0 DIR vX.Y.Z (DIR from build-release.sh)" >&2; exit 2; }
dir=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
go run ./cmd/relnet release install-script >"$dir/install.sh"
grep -q "^RELEASE_KEYS='..*'" "$dir/install.sh" || { echo "release-assets: install.sh has no release key" >&2; exit 1; }
echo "$2" >"$dir/latest"

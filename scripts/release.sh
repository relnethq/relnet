#!/usr/bin/env bash
# Lays out a release for the installer (internal/installer/install.sh) and,
# with RELEASE_DEST, uploads it:
#
#   scripts/release.sh [-k KEYFILE] v0.8.0
#   RELEASE_DEST=root@example.com:/var/www/relnet scripts/release.sh v0.8.0
#
# The binaries are scripts/build-release.sh's. Layout (bin/site/, the web root):
#
#   install                  the installer (curl -fsSL https://relnet.dev/install | sh);
#                            serve it as text/plain
#   relnet/latest            the newest version, e.g. v0.8.0
#   relnet/<version>/        relnet_<version>_<os>_<arch>, SHA256SUMS,
#                            manifest.json and manifest.json.sig (with -k)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=${!#}
[[ $# -ge 1 && $VERSION == v* ]] || { echo "usage: $0 [-k KEYFILE] vX.Y.Z" >&2; exit 2; }
OUT=$ROOT/bin/site

"$ROOT/scripts/build-release.sh" -o "$OUT/relnet/$VERSION" "$@"
echo "$VERSION" >"$OUT/relnet/latest"
# install.sh with the release keys the binaries trust, so it checks their
# signature (internal/installer.Script).
(cd "$ROOT" && go run ./cmd/relnet release install-script) >"$OUT/install"
echo "release $VERSION in $OUT"

if [[ -n "${RELEASE_DEST:-}" ]]; then
  echo "==> uploading to $RELEASE_DEST"
  chmod -R u=rwX,go=rX "$OUT"
  rsync -a "$OUT/" "$RELEASE_DEST/"
fi

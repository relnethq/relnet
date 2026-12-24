#!/usr/bin/env bash
# Builds the relnet binary with the web panel embedded:
#
#   scripts/build.sh                      ./bin/relnet for this machine
#   GOOS=linux GOARCH=arm64 scripts/build.sh bin/relnet-linux-arm64
#
# The panel (dashboard/, React + Vite) is built into internal/panel/dist/app,
# which `go build` embeds. VERSION sets the binary's version (default: git
# describe).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$ROOT/bin/relnet}
VERSION=${VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}

if [[ -z "${SKIP_PANEL:-}" ]]; then
  echo "==> building the web panel"
  (cd "$ROOT/dashboard" && { [[ -d node_modules ]] || npm ci --silent; } && npm run build --silent)
fi

echo "==> building relnet $VERSION (${GOOS:-$(go env GOOS)}/${GOARCH:-$(go env GOARCH)})"
mkdir -p "$(dirname "$OUT")"
(cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$OUT" ./cmd/relnet)
echo "$OUT"

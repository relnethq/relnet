#!/usr/bin/env bash
# M8 SP4 on PostgreSQL without Docker Desktop's host port forwarding: PG 17
# and the test (golang:1.27) on a private Docker network, so both sides of
# every query live in the Linux VM. Removes its
# containers and network on exit.
#
#   scripts/spike-sp4-pg.sh [go test args...]   (default: -run TestSP4_ -v -count 1)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${GO_IMAGE:-golang:1.27}
PG_IMAGE=${PG_IMAGE:-postgres:17}
id=$$
net=relnet-sp4-$id pg=relnet-sp4-pg-$id
cleanup() {
	docker rm -f "$pg" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "$net" >/dev/null
docker run -d --rm --name "$pg" --network "$net" -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=relnet \
	-e POSTGRES_DB=relnet "$PG_IMAGE" \
	-c max_connections=400 -c fsync=off -c synchronous_commit=off -c full_page_writes=off >/dev/null
for _ in $(seq 1 120); do
	docker exec "$pg" pg_isready -U relnet -d relnet -h 127.0.0.1 >/dev/null 2>&1 && break
	sleep 0.5
done
[ $# -gt 0 ] || set -- -run TestSP4_ -v -count 1
docker run --rm --network "$net" -v "$ROOT":/src -w /src \
	-v relnet-gomod:/go/pkg/mod -v relnet-gocache:/root/.cache/go-build \
	-e RELNET_SPIKE=1 -e "RELNET_TEST_PG=postgres://relnet@$pg:5432/relnet?sslmode=disable" \
	"$IMAGE" go test ./internal/control "$@"

#!/usr/bin/env bash
# Run a command (default: the control's tests) against a throwaway
# PostgreSQL 17 in Docker on a random local port, with RELNET_TEST_PG set.
#
#   scripts/pg-test.sh                         go test ./internal/control ./cmd/relnet
#   scripts/pg-test.sh go test -race ./...     any command
#   KEEP=1 scripts/pg-test.sh bash             keep the container afterwards
#
# Trust authentication on 127.0.0.1 only: no password anywhere (Q22).
set -euo pipefail

IMAGE=${PG_IMAGE:-postgres:17}
name=relnet-pg-test-$$
docker run -d --rm --name "$name" -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=relnet \
	-e POSTGRES_DB=relnet -p 127.0.0.1::5432 "$IMAGE" \
	-c max_connections=400 -c fsync=off -c synchronous_commit=off -c full_page_writes=off >/dev/null
cleanup() { [ -n "${KEEP:-}" ] || docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

port=$(docker port "$name" 5432/tcp | head -1 | sed 's/.*://')
# -h 127.0.0.1: the image's init server listens only on its Unix socket,
# so TCP answers once the real server is up.
ready=
for _ in $(seq 1 120); do
	if docker exec "$name" pg_isready -U relnet -d relnet -h 127.0.0.1 >/dev/null 2>&1; then
		ready=1
		break
	fi
	sleep 0.5
done
if [ -z "$ready" ]; then
	echo "pg-test: PostgreSQL did not start in 60 s" >&2
	docker logs "$name" 2>&1 | tail -20 >&2
	exit 1
fi
export RELNET_TEST_PG="postgres://relnet@127.0.0.1:${port}/relnet?sslmode=disable"
echo "RELNET_TEST_PG=$RELNET_TEST_PG" >&2
if [ $# -eq 0 ]; then
	set -- go test ./internal/control ./cmd/relnet
fi
"$@"

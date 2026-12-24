#!/usr/bin/env bash
# Runs the dashboard locally against a real control server with demo data.
#
#   scripts/dev-dashboard.sh           # control on :7070 + Vite on :5173
#   scripts/dev-dashboard.sh --reset   # wipe .dev/ state and seed again
#
# The control server is built from a commit (RELNET_REF, default HEAD), so
# uncommitted work in progress elsewhere in the repo cannot break it. Set
# RELNET_FROM_WORKTREE=1 to build from the working tree instead, e.g.
#
#   RELNET_REF=feat/agent-hostinfo scripts/dev-dashboard.sh --reset
#
# State lives in .dev/ (git-ignored): database, master key, API token and the
# node keys of the demo machines. A few of them poll their network map in the
# background so they show as online.
#
# Sign in with admin@example.com / relnet-dev-password (the panel's first
# admin account, created here), or set DEV_TOKEN_LOGIN=1 to skip the sign-in
# page with the server API token (VITE_RELNET_TOKEN).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEV="$ROOT/.dev"
API=http://localhost:7070

if [[ "${1:-}" == "--reset" ]]; then rm -rf "$DEV"; fi
mkdir -p "$DEV"

for p in 7070 5173; do
  if lsof -iTCP:$p -sTCP:LISTEN >/dev/null 2>&1; then
    echo "port $p is already in use; stop whatever is listening there first" >&2
    exit 1
  fi
done

echo "==> building relnet"
if [[ "${RELNET_FROM_WORKTREE:-}" == "1" ]]; then
  (cd "$ROOT" && go build -o "$DEV/relnet" ./cmd/relnet)
else
  rm -rf "$DEV/src" && mkdir -p "$DEV/src"
  git -C "$ROOT" archive "${RELNET_REF:-HEAD}" | tar -x -C "$DEV/src"
  (cd "$DEV/src" && go build -o "$DEV/relnet" ./cmd/relnet)
fi

PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM

echo "==> starting relnet control on $API (log: .dev/control.log)"
"$DEV/relnet" control -listen localhost:7070 -db "$DEV/relnet.db" \
  -secret-key-file "$DEV/relnet.key" -stun-listen "" >>"$DEV/control.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do
  curl -sf "$API/v1/openapi.yaml" >/dev/null 2>&1 && break
  sleep 0.2
done

if [[ ! -s "$DEV/token" ]]; then
  cat "$DEV/relnet.admin-token" >"$DEV/token" 2>/dev/null || true
fi
TOKEN=$(cat "$DEV/token")
[[ -n "$TOKEN" ]] || { echo "no API token found in .dev/relnet.admin-token; try --reset" >&2; exit 1; }

call() { # call METHOD PATH [JSON] [BEARER]
  curl -sf -X "$1" "$API$2" -H "Authorization: Bearer ${4:-$TOKEN}" \
    -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuidgen)" ${3:+-d "$3"}
}
json() { python3 -c "import sys,json; print(json.load(sys.stdin)$1)"; }
pubkey() { head -c32 /dev/urandom | base64; }

register() { # register NETWORK KEY NAME ENDPOINT [online] [VERSION] [OS]
  local res nk
  res=$(call POST /v1/register "{\"public_key\":\"$(pubkey)\",\"name\":\"$3\",\"listen_port\":51820,\"endpoints\":[\"$4\"]}" "$2")
  nk=$(echo "$res" | json "['node_key']")
  [[ "${5:-}" == "online" ]] && echo "$nk" >>"$DEV/online-keys"
  # What the agent would report; a control server without these fields
  # answers 400, which is fine here.
  if [[ -n "${6:-}" ]]; then
    call PATCH /v1/self "{\"agent_version\":\"$6\",\"os\":\"$7\"}" "$nk" >/dev/null 2>&1 || true
  fi
  return 0
}

if [[ ! -f "$DEV/seeded" ]]; then
  echo "==> seeding demo data"
  : >"$DEV/online-keys"
  call POST /v1/networks '{"name":"lab","policy":"grants"}' >/dev/null

  DB=$(call POST /v1/networks/lab/auth-keys '{"description":"Database servers","reusable":true,"tags":["db"],"ttl":"7d"}' | json "['key']")
  WEB=$(call POST /v1/networks/lab/auth-keys '{"description":"Web servers","reusable":true,"tags":["web"],"ttl":"7d"}' | json "['key']")
  CI=$(call POST /v1/networks/lab/auth-keys '{"description":"CI runners","reusable":true,"ephemeral":true,"tags":["ci"],"ttl":"30d"}' | json "['key']")
  LAPTOP=$(call POST /v1/networks/lab/auth-keys '{"description":"Bea laptop","ttl":"1h"}' | json "['key']")
  call POST /v1/networks/lab/auth-keys '{"description":"Old test","tags":["web"],"ttl":"1h"}' >/dev/null

  register lab "$DB" db 203.0.113.7:51820 online 0.4.0 "Linux 6.18.37-generic"
  register lab "$DB" backup 10.0.4.12:51820 offline 0.3.2 "Linux 6.8.0-49-generic"
  register lab "$WEB" web 198.51.100.20:51820 online 0.4.0 "Linux 6.18.37-generic"
  register lab "$WEB" api 198.51.100.21:51820 online 0.4.0 "Linux 6.12.9-arch1"
  register lab "$CI" ci-runner-7 192.0.2.44:51820 online dev+692ceb0 "Linux 6.18.37-generic"
  register lab "$LAPTOP" bea-laptop 192.0.2.80:51820 online 0.4.0 "macOS 26.6.0"

  call POST /v1/networks/lab/access '{"subject":"node:web","target":"node:db","ports":[5432],"ttl":"2h","description":"App database"}' >/dev/null
  call POST /v1/networks/lab/access '{"subject":"tag:web","target":"tag:db","ports":[5432],"ttl":"7d"}' >/dev/null
  call POST /v1/networks/lab/access '{"subject":"tag:ci","target":"node:api","ports":[443,8080],"ttl":"8m","description":"Integration tests"}' >/dev/null
  call POST /v1/networks/lab/access '{"subject":"node:bea-laptop","target":"node:backup","ports":[22],"ttl":"30m"}' >/dev/null
  JOIN=$(call POST /v1/networks/lab/access '{"subject":"agent:deploy-bot","target":"node:db","ports":[5432],"ttl":"1h","description":"Nightly migration"}' | json "['join_key']")
  register lab "$JOIN" deploy-bot 192.0.2.90:51820 online 0.4.0 "Linux 6.18.37-generic"
  OLD=$(call POST /v1/networks/lab/access '{"subject":"user:ana@example.com","target":"node:backup","ports":[22],"ttl":"1h"}' | json "['id']")
  call DELETE "/v1/networks/lab/access/$OLD" >/dev/null || true

  # SSO users only appear by signing in through an identity provider, which
  # the demo has none of: write a few straight into the database instead
  # (control servers before M4 have no users table; skip them).
  if sqlite3 "$DEV/relnet.db" "SELECT 1 FROM users LIMIT 1" >/dev/null 2>&1; then
    NOW=$(($(date +%s) * 1000)); DAY=86400000
    sqlite3 "$DEV/relnet.db" <<SQL
INSERT INTO users (id, issuer, sub, email, name, created_at, last_login_at, groups) VALUES
  ('usr_demoana00000001', 'https://id.example.com', 'ana',  'ana@example.com',  'Ana Ruiz',    $NOW - 40*$DAY, $NOW - 2*3600000, '["engineering","dbas"]'),
  ('usr_demobea00000002', 'https://id.example.com', 'bea',  'bea@example.com',  'Bea Martín',  $NOW - 12*$DAY, $NOW - 20*60000,   '["engineering"]'),
  ('usr_democarl0000003', 'https://id.example.com', 'carl', 'carl@example.com', 'Carl Nilsen', $NOW - 90*$DAY, $NOW - 45*$DAY,    '["support"]'),
  ('usr_demodani0000004', 'https://id.example.com', 'dani', 'dani@example.com', '',            $NOW - 3*$DAY,  NULL,              '[]');
UPDATE nodes SET owner_user_pk = (SELECT pk FROM users WHERE email = 'bea@example.com') WHERE name = 'bea-laptop';
SQL
  fi

  touch "$DEV/seeded"
fi

# The panel's first admin account (self-hosted login; older controls have no
# /v1/setup).
if [[ ! -f "$DEV/admin" ]] && curl -sf "$API/v1/setup" >/dev/null 2>&1; then
  CODE=$("$DEV/relnet" control setup-url -db "$DEV/relnet.db" 2>/dev/null | sed -n 's/.*#code=//p')
  if [[ -n "$CODE" ]]; then
    curl -sf -X POST "$API/v1/setup" -H 'Content-Type: application/json' \
      -d "{\"code\":\"$CODE\",\"email\":\"admin@example.com\",\"name\":\"Admin\",\"password\":\"relnet-dev-password\"}" >/dev/null
  fi
  touch "$DEV/admin"
fi

# Keep the "online" machines online: poll their network map like an agent.
if [[ -s "$DEV/online-keys" ]]; then
  while read -r nk; do
    ( while true; do curl -s -o /dev/null "$API/v1/self/netmap" -H "Authorization: Bearer $nk"; sleep 20; done ) &
    PIDS+=($!)
  done <"$DEV/online-keys"
fi

if [[ "${DEV_TOKEN_LOGIN:-}" == "1" ]]; then
  echo "VITE_RELNET_TOKEN=$TOKEN" >"$ROOT/dashboard/.env.local"
else
  : >"$ROOT/dashboard/.env.local"
fi
[[ -d "$ROOT/dashboard/node_modules" ]] || (cd "$ROOT/dashboard" && npm install)

echo
echo "==> dashboard: http://localhost:5173   (admin@example.com / relnet-dev-password; API token in .dev/token)"
echo
cd "$ROOT/dashboard" && npx vite --port 5173 --strictPort

#!/usr/bin/env bash
# M6 F0 spike SP9: OIDC refresh tokens against a real
# Keycloak in Docker. What the group refresh (stream G) relies on:
#
#   - scope offline_access gives an offline refresh token (typ Offline);
#   - grant_type=refresh_token: is the refresh token rotated? does the
#     response carry an id_token, with the groups claim? and userinfo?
#   - the user leaves a group → the next refresh shows it;
#   - the user is disabled / deleted / its offline session revoked →
#     the refresh fails with invalid_grant (exact body printed);
#   - an old (pre-rotation) refresh token still works or not.
#
#   scripts/spike-idp-refresh.sh            (needs docker, curl, jq)
#   KC_IMAGE=quay.io/keycloak/keycloak:26.0 KEEP=1 scripts/spike-idp-refresh.sh
#
# Direct grant (password) is used to get the first tokens: the refresh side,
# which is what the spike is about, is the same as after an authorization
# code login. One container, 1 GiB, removed on exit (unless KEEP=1).
set -euo pipefail

IMAGE=${KC_IMAGE:-quay.io/keycloak/keycloak:26.0}
for c in docker curl jq; do command -v "$c" >/dev/null || { echo "spike-idp-refresh: needs $c" >&2; exit 2; }; done

name=relnet-kc-spike-$$
docker run -d --rm --name "$name" -m 1g -p 127.0.0.1::8080 \
	-e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
	-e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
	"$IMAGE" start-dev >/dev/null
cleanup() { [ -n "${KEEP:-}" ] || docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT TERM
port=$(docker port "$name" 8080/tcp | head -1 | sed 's/.*://')
KC=http://127.0.0.1:$port
echo "keycloak $IMAGE on $KC"
ready=
for _ in $(seq 1 180); do
	if curl -fsS "$KC/realms/master/.well-known/openid-configuration" >/dev/null 2>&1; then
		ready=1
		break
	fi
	sleep 1
done
[ -n "$ready" ] || { echo "keycloak did not start in 180 s" >&2; docker logs "$name" 2>&1 | tail -20 >&2; exit 1; }

ADM=$(curl -fsS "$KC/realms/master/protocol/openid-connect/token" \
	-d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r .access_token)
api() { # api METHOD PATH [JSON]
	local m=$1 p=$2
	shift 2
	curl -fsS -X "$m" "$KC/admin/realms$p" -H "Authorization: Bearer $ADM" -H 'Content-Type: application/json' "$@"
}

R=relnet
api POST "" -d "{\"realm\":\"$R\",\"enabled\":true}"
api POST "/$R/groups" -d '{"name":"dba-team"}'
GID=$(api GET "/$R/groups?search=dba-team" | jq -r '.[0].id')
SECRET=spike-secret
api POST "/$R/clients" -d "$(jq -n --arg s "$SECRET" '{
	clientId: "relnet", enabled: true, publicClient: false, secret: $s,
	directAccessGrantsEnabled: true, standardFlowEnabled: true,
	redirectUris: ["http://127.0.0.1/*"],
	protocolMappers: [
	  {name: "groups", protocol: "openid-connect", protocolMapper: "oidc-group-membership-mapper",
	   config: {"claim.name": "groups", "full.path": "false", "id.token.claim": "true",
	            "access.token.claim": "true", "userinfo.token.claim": "true"}},
	  {name: "groups_full", protocol: "openid-connect", protocolMapper: "oidc-group-membership-mapper",
	   config: {"claim.name": "groups_full", "full.path": "true", "id.token.claim": "true",
	            "access.token.claim": "true", "userinfo.token.claim": "true"}}]}')"
newuser() {
	api POST "/$R/users" -d "$(jq -n --arg u "$1" '{username: $u, enabled: true, email: ($u + "@example.com"),
		emailVerified: true, firstName: $u, lastName: "Spike",
		credentials: [{type: "password", value: "pw", temporary: false}]}')"
	local id
	id=$(api GET "/$R/users?username=$1&exact=true" | jq -r '.[0].id')
	api PUT "/$R/users/$id/groups/$GID"
	echo "$id"
}

TOK=$KC/realms/$R/protocol/openid-connect/token
login() { # login USER SCOPE → token response JSON
	curl -sS "$TOK" -d grant_type=password -d client_id=relnet -d client_secret=$SECRET \
		-d username="$1" -d password=pw -d scope="$2"
}
refresh() { # refresh REFRESH_TOKEN → response JSON (errors too)
	curl -sS "$TOK" -d grant_type=refresh_token -d client_id=relnet -d client_secret=$SECRET -d refresh_token="$1"
}
claims() { # claims JWT → payload JSON
	local p=${1#*.}
	p=${p%%.*}
	p=$(printf '%s' "$p" | tr '_-' '/+')
	while [ $((${#p} % 4)) -ne 0 ]; do p="$p="; done
	printf '%s' "$p" | base64 -d 2>/dev/null
}
row() { printf '%-62s %s\n' "$1" "$2"; }

echo
echo "== alice: login with and without offline_access"
AID=$(newuser alice)
on=$(login alice "openid offline_access")
off=$(login alice "openid")
row "offline_access: refresh typ" "$(claims "$(jq -r .refresh_token <<<"$on")" | jq -r .typ)"
row "offline_access: refresh_expires_in (0 = no absolute expiry)" "$(jq -r .refresh_expires_in <<<"$on")"
row "offline_access: id_token groups / groups_full" "$(claims "$(jq -r .id_token <<<"$on")" | jq -c '[.groups, .groups_full]')"
row "no offline_access: refresh typ / refresh_expires_in" "$(claims "$(jq -r .refresh_token <<<"$off")" | jq -r .typ) / $(jq -r .refresh_expires_in <<<"$off")"
id0=$(claims "$(jq -r .id_token <<<"$on")")
row "login id_token nonce (password grant)" "$(jq -r '.nonce // "none"' <<<"$id0")"

echo
echo "== refresh"
rt0=$(jq -r .refresh_token <<<"$on")
r1=$(refresh "$rt0")
rt1=$(jq -r .refresh_token <<<"$r1")
row "refresh: response keys" "$(jq -c 'keys' <<<"$r1")"
row "refresh: refresh token rotated (new string)" "$([ "$rt1" != "$rt0" ] && echo yes || echo no)"
row "refresh: new refresh typ" "$(claims "$rt1" | jq -r .typ)"
row "refresh: id_token present" "$(jq -r 'if .id_token then "yes" else "no" end' <<<"$r1")"
id1=$(claims "$(jq -r '.id_token // empty' <<<"$r1")" || true)
row "refresh id_token: groups" "$(jq -c .groups <<<"${id1:-null}")"
row "refresh id_token: sub equal / nonce / iss / aud" "$(jq -r .sub <<<"$id1" | grep -qx "$(jq -r .sub <<<"$id0")" && echo same || echo DIFF) / $(jq -r '.nonce // "none"' <<<"$id1") / $(jq -r .iss <<<"$id1") / $(jq -c .aud <<<"$id1")"
ui=$(curl -sS "$KC/realms/$R/protocol/openid-connect/userinfo" -H "Authorization: Bearer $(jq -r .access_token <<<"$r1")")
row "userinfo with the refreshed access token: groups" "$(jq -c .groups <<<"$ui")"
r1b=$(refresh "$rt0")
row "old (pre-rotation) refresh token still works" "$(jq -r 'if .access_token then "yes" else "no: " + (.|tostring) end' <<<"$r1b")"
roff=$(refresh "$(jq -r .refresh_token <<<"$off")")
row "online refresh (no offline_access) works" "$(jq -r 'if .access_token then "yes" else "no" end' <<<"$roff")"

echo
echo "== alice leaves dba-team"
api DELETE "/$R/users/$AID/groups/$GID"
r2=$(refresh "$rt1")
row "refresh after leaving: id_token groups" "$(claims "$(jq -r .id_token <<<"$r2")" | jq -c .groups)"
row "refresh after leaving: access_token groups" "$(claims "$(jq -r .access_token <<<"$r2")" | jq -c .groups)"
api PUT "/$R/users/$AID/groups/$GID"
r3=$(refresh "$(jq -r .refresh_token <<<"$r2")")
row "back in the group: id_token groups" "$(claims "$(jq -r .id_token <<<"$r3")" | jq -c .groups)"
rt_alive=$(jq -r .refresh_token <<<"$r3")

echo
echo "== alice disabled"
api PUT "/$R/users/$AID" -d '{"enabled": false}'
rd=$(refresh "$rt_alive")
row "refresh while disabled: HTTP body" "$(jq -c . <<<"$rd")"
rdo=$(refresh "$(jq -r .refresh_token <<<"$off")")
row "online refresh while disabled: HTTP body" "$(jq -c . <<<"$rdo")"
api PUT "/$R/users/$AID" -d '{"enabled": true}'
re=$(refresh "$rt_alive")
row "re-enabled: same offline token works again" "$(jq -r 'if .access_token then "yes" else "no: " + (.|tostring) end' <<<"$re")"
code=$(curl -sS -o /dev/null -w '%{http_code}' "$TOK" -d grant_type=refresh_token -d client_id=relnet \
	-d client_secret=$SECRET -d refresh_token="$rt_alive")
row "status code of a refresh (re-enabled)" "$code"

echo
echo "== bob: offline session revoked (consent/offline token removed by the admin)"
BID=$(newuser bob)
bon=$(login bob "openid offline_access")
row "bob: consents/offline clients" "$(api GET "/$R/users/$BID/consents" | jq -c '[.[] | {clientId, grantedClientScopes}]')"
api DELETE "/$R/users/$BID/consents/relnet" || echo "(DELETE consent failed)"
rb=$(refresh "$(jq -r .refresh_token <<<"$bon")")
row "refresh after revoking the offline session: body" "$(jq -c . <<<"$rb")"
code=$(curl -sS -o /dev/null -w '%{http_code}' "$TOK" -d grant_type=refresh_token -d client_id=relnet \
	-d client_secret=$SECRET -d refresh_token="$(jq -r .refresh_token <<<"$bon")")
row "  HTTP status" "$code"

echo
echo "== carol: logout of all sessions (admin) keeps offline sessions?"
CID=$(newuser carol)
con=$(login carol "openid offline_access")
api POST "/$R/users/$CID/logout"
rc=$(refresh "$(jq -r .refresh_token <<<"$con")")
row "refresh after admin logout (offline token)" "$(jq -r 'if .access_token then "yes (offline survives logout)" else "no: " + (.|tostring) end' <<<"$rc")"

echo
echo "== alice deleted"
api DELETE "/$R/users/$AID"
rx=$(refresh "$rt_alive")
row "refresh after deleting the user: body" "$(jq -c . <<<"$rx")"
code=$(curl -sS -o /dev/null -w '%{http_code}' "$TOK" -d grant_type=refresh_token -d client_id=relnet \
	-d client_secret=$SECRET -d refresh_token="$rt_alive")
row "  HTTP status" "$code"

echo
echo "== garbage refresh token"
row "refresh with a garbage token: body" "$(refresh not-a-token | jq -c .)"

cat <<'EOF'

Checklist (Keycloak):
 [ ] offline_access → refresh typ "Offline", refresh_expires_in 0
 [ ] refresh response carries an id_token with the same sub/iss/aud and no nonce
 [ ] leaving the group shows up in the next refresh (id_token and access token)
 [ ] disabled user → 400 invalid_grant
 [ ] deleted user / revoked offline session → 400 invalid_grant
Keep the output (SP9).
EOF

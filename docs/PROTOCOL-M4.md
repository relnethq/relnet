# relnet M4: protocolo de DNS, ACL, rotación de claves y SSO (congelado en F0)

Este documento es el contrato entre los agentes y el control, y entre los streams de M4. Lo citan
`api/openapi.yaml` (0.4.0) y los `iface.go` de `internal/{acl,dns,dnscfg,oidc,policy}`. Solo el
integrador lo cambia. Ante una discrepancia con el OpenAPI gana el OpenAPI en la forma (campos,
códigos) y este documento en la semántica (orden, atomicidad, quién hace qué).

Duraciones: el formato `Duration` del OpenAPI (`90d`, `12h`, `30m`). Tiempos: RFC 3339 UTC.

## 1. DNS interno

### 1.1 Zona

El control calcula la zona de cada nodo (`NetMap.dns`). El agente la sirve tal cual y no deriva nada.
Contenido (D2, `netmapDNS`):

- `A`: el propio nodo y cada peer **visible** en su mapa, con dos nombres: `<n>.<sufijo>` y
  `<n>.<red>.<sufijo>`. Aquí `<n>` es el nombre del nodo, que ya es una etiqueta DNS.
- `CNAME`: cada alias de red (`GET/PUT /v1/networks/{n}/dns`) cuyo destino (`node:<name>`) sea
  visible, también con las dos formas. Un alias cuyo destino no es visible **no sale**.
- `PTR`: `d.c.b.a.in-addr.arpa` para cada IP con registro `A` (solo de 100.64.0.0/10).
- `domains`: `[<sufijo>, <red>.<sufijo>]`. Estos son los dominios que el SO enruta al resolver
  (§1.3).

Los nombres van en minúsculas, sin punto final. El TTL es de 5 s (`dns.TTL`).

Los alias y los nombres de nodo comparten espacio:
- Registrar o renombrar un nodo con el nombre de un alias da 409 `name_taken`; lo comprueba
  `nameTaken`. Al registrar, si el nombre lo elige el servidor, se saltan los nombres de alias.
- Crear un alias con el nombre de un nodo vivo también da 409 `name_taken`.
- Como mucho hay 256 alias.

Cambiar alias hace bump del mapa de todos los nodos de la red y emite `network.updated`.

### 1.2 Servidor (agente)

- Escucha UDP y TCP en `<ip-mesh>:53`. Si el puerto está ocupado, usa otro libre y lo publica en
  `status.dns.server` y en la configuración del SO: macOS admite `port` en `/etc/resolver`, y
  systemd-resolved acepta `ip:puerto` en `resolvectl dns` desde systemd 246; con un systemd más
  viejo la configuración falla y se avisa en `status.dns.warning`.
- Solo arranca tras `Net.Up` (la IP mesh no existe antes) y para antes de `Net.Down`.
- Responde **solo** a consultas cuyo origen es la IP mesh propia o loopback. A cualquier otro
  origen no le contesta nada (Q11).
- Dentro del sufijo:
  - nombre conocido: `A`, o `CNAME` + `A` del destino;
  - `AAAA` de un nombre conocido: NOERROR sin respuestas (NODATA);
  - nombre desconocido: NXDOMAIN.
- `in-addr.arpa` de 100.64/10: `PTR` o NXDOMAIN.
- Cualquier otro nombre: REFUSED. Sin recursión ni reenvío (RA=0).
- Las consultas no distinguen mayúsculas; la respuesta copia la pregunta tal como vino.
- Por UDP la respuesta es de ≤ 512 B; si no cabe, se trunca y se pone TC. Por TCP va completa.
  Siempre una sola pregunta por mensaje; con otro número, FORMERR.

### 1.3 Configuración del SO (`dnscfg`)

| SO | Modo | Qué se hace | Al bajar |
|---|---|---|---|
| Linux con systemd-resolved | `resolved` | `resolvectl dns <if> <ip>[:puerto]`, `resolvectl domain <if> ~<sufijo> ~<red>.<sufijo>`, `resolvectl default-route <if> false` | `resolvectl revert <if>` (y la interfaz desaparece) |
| macOS | `resolver-dir` | `/etc/resolver/<dominio>` con `# managed by relnet iface=<x>`, `nameserver <ip>`, `port <p>` | borra solo sus ficheros marcados |
| resto / sin resolved | `none` | nada; aviso en el log y en `status.dns.warning` con instrucciones | nada |

Notas:
- Nunca se sobrescribe un fichero de `/etc/resolver` sin la marca.
- Al arrancar se borran los ficheros huérfanos marcados para una interfaz que ya no existe.

**Dos agentes con el mismo sufijo en una máquina** (Q8):
- Solo el primero configura `<sufijo>`. El segundo configura solo `<red>.<sufijo>` y avisa.
- Cómo se detecta:
  - macOS: ya existe un fichero marcado `/etc/resolver/<sufijo>` de otra interfaz;
  - Linux: `resolvectl domain` muestra `~<sufijo>` en otro enlace.
- Cuando el primero baja, el que queda reclama `<sufijo>` en su siguiente mapa o con un timer
  (≤ 30 s).

Comprobado (SP1 y SP2):
- macOS: `dig` y `nslookup` **no** usan `/etc/resolver`; curl, los navegadores, `ping`,
  `dscacheutil` y el resolver de Go con cgo sí.
- Linux: los programas resuelven vía resolved (nss `resolve` o el stub 127.0.0.53).

## 2. ACL

### 2.1 Documento

JSON estricto (`DisallowUnknownFields`). Límites:
- 256 KiB (`acl.MaxBytes`);
- 1000 reglas;
- 200 grupos;
- 500 tests.

Si se pasa algún límite, 422 `acl_invalid`.

```json
{"groups":     {"group:dbas": ["user:alice@x.com"]},
 "tag_owners": {"tag:db": ["group:dbas"]},
 "members":    ["group:dbas"],
 "rules": [{"id": "ci-db", "description": "ci a postgres", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}],
 "tests": [{"from": "tag:ci", "to": "tag:db", "port": 5432, "expect": "allow"},
           {"from": "tag:ci", "to": "tag:db", "port": 22,   "expect": "deny"}]}
```

**Selectores**

| Selector | Dónde | Casa con |
|---|---|---|
| `*` | src, dst | todo nodo normal (no identidad) |
| `tag:<t>` | src, dst, `tag_owners` (clave) | nodos normales con ese tag |
| `node:<name>` | src, dst | ese nodo normal |
| `user:<email>` | src, dst, `groups`, `members`, `tag_owners` | máquinas **sin tags** que esa persona dio de alta por SSO (Q3) |
| `group:<g>` | src, `members`, `tag_owners` | sus `user:` (sin anidar) |

**Puertos**
- `ports` es una lista de 1 a 64 enteros (1-65535), o `"all_ports": true`. Una de las dos cosas,
  nunca ambas.
- No hay protocolo ni rangos: TCP y UDP, como los grants (Q12).

**Validación**
- Una referencia a un grupo o tag indefinido es un error. Un tag está definido si tiene
  `tag_owners` o algún nodo lo lleva.
- `id` de regla:
  - es una etiqueta DNS y debe ser única;
  - si no se da, vale el índice.
- Los errores llevan una ruta (`rules[3].dst[0]`).

**La CLI** acepta comentarios `//` y `/* */` y comas finales (`acl.StripComments`). Se quitan
antes de enviar y no se guardan.

### 2.2 Semántica

- `acl.Compile(doc, v)` → `policy.Grant` con:
  - `Permanent: true`, `Source: "acl"`;
  - `ID "v<N>:<id>"`;
  - `group:` expandido;
  - `All` si `all_ports`.
- Las reglas resultantes en el netmap llevan `source: "acl"`, `access_id: null` y
  `acl_rule: "v<N>:<id>"`.
- La semántica es la de un grant:
  - unidireccional (`src` abre hacia `dst`);
  - TCP+UDP;
  - basta una regla en cualquier sentido para que el par se vea.
- Solo hay reglas de permitir.
- **Nodos identidad** (entrados con join key de `agent:`, `service:`, …) nunca casan con la ACL,
  ni como src, ni como dst, ni con `*` (P27, Q29).
- Unión con grants (Q2 a):
  - en una red `grants`, un paquete pasa si lo permite la ACL **o** un grant activo;
  - en una red `open` las reglas se guardan pero no cambian nada (aviso `acl_not_enforced`).
- `members` y `tag_owners` se aplican siempre, también en `open`. Sin ACL (versión 0) nadie entra
  por SSO.
- `tag_owners` solo limita a las personas que dan de alta su máquina por SSO. Los tokens de admin
  y las auth keys ponen cualquier tag (Q19).
- La API de control nunca pasa por la ACL.

### 2.3 Casos de `user:` (Q3, congelado; tabla de A2)

Los nodos de prueba son:

| Nodo | Cómo entró | Tags | Owner |
|---|---|---|---|
| `lap-a` | SSO por alice@x.com | — | `user:alice@x.com` |
| `lap-a-db` | SSO por alice@x.com | `db` | `user:alice@x.com` |
| `lap-b` | SSO por bob@x.com | — | `user:bob@x.com` |
| `srv` | auth key | — | — |
| `db1` | auth key | `db` | — |
| `bot` | join key de `agent:alice@x.com` | — | — (identidad) |

| # | Regla o grant | Casa con | No casa con |
|---|---|---|---|
| 1 | ACL `src: ["user:alice@x.com"]`, `dst: ["tag:db"]` | `lap-a` → `db1`, `lap-a-db` | `lap-a-db` como src (tiene tag), `lap-b`, `srv`, `bot` |
| 2 | ACL `src: ["group:dbas"]` con `dbas = [user:alice@x.com]` | igual que 1 | igual que 1 |
| 3 | ACL `src: ["*"]` | `lap-a`, `lap-a-db`, `lap-b`, `srv`, `db1` | `bot` |
| 4 | ACL `dst: ["user:alice@x.com"]` | `lap-a` como destino | `lap-a-db`, `bot` |
| 5 | `POST /v1/access` `subject: user:alice@x.com`, `target: tag:db` | `lap-a` → `db1`, `lap-a-db` (temporal) | `lap-a-db`, `lap-b`, `bot` |
| 6 | Igual que 5 | **No** devuelve `join_key` | — |
| 7 | `POST /v1/access` `subject: agent:alice@x.com` | join key; `bot` → target | `lap-a`, `lap-a-db` |
| 8 | `subject: user:Alice@X.com` | 422 (el email va en minúsculas) | — |
| 9 | Grant 5 en red `open` | aviso `grant_not_enforced` | — |
| 10 | `access/check from=user:alice@x.com to=node:db1` con la ACL 1 | `allowed`, razón `acl` | — |
| 11 | `access/check from=agent:alice@x.com to=node:db1` con la ACL 1 y sin grant | `allowed: false` | — |
| 12 | Alice cambia de email (mismo iss+sub) | la regla con el email nuevo | la regla con el viejo, hasta editarla (Q17) |

`access/check` con `from=user:<email>` evalúa una máquina hipotética sin tags de esa persona. Se
le aplican:
- sus grants (`Source=access`);
- las reglas ACL que la nombran, nombran a un grupo suyo, o usan `*`.

Con `from=<identidad>` se evalúan solo los grants de esa identidad.

Hay **regla `source` en `access_check`**: las razones se clasifican por `Rule.Source`, no por
`AccessID == nil`:
- `mesh` da la razón `open_mesh`;
- `access` da `grant`;
- `acl` da `acl`.

Si permiten a la vez un grant y la ACL, la razón es `grant`, y `access_ids` y `acl_rules` traen
ambos.

### 2.4 Versiones (A3)

- `PUT /v1/networks/{n}/acl` crea una versión **inmutable** `N+1`:
  - `ETag: "v<N>"`;
  - `If-Match` es opcional (la CLI lo manda siempre); si no coincide, 412 `precondition_failed`.
- Un documento idéntico al vigente no crea versión: 200 con la versión actual.
- Antes de guardar se ejecutan los tests (`acl.RunTests`, sobre nodos sintéticos, uno por
  selector). Si alguno falla, 422 `acl_test_failed` con `validation`, sin bump.
- Al guardar: bump de todos los nodos de la red y el evento `acl.updated` con `author`
  (`user:<email>` o `token:<id>`) y la versión.
- `validate` es un dry-run: errores, tests, diff de pares vivos (`added`/`removed`) y nodos que se
  quedarían sin ningún peer.
- `rollback {version}` crea una versión nueva con el documento de la antigua y vuelve a pasar sus
  tests.
- Escape ante una ACL mala:
  - `rollback`, o `PUT` con `rules: []`;
  - `set-policy open` solo como último recurso (abre toda la red, Q13).

## 3. Rotación de claves (máquina de estados, segura ante caídas)

La credencial `rln_` rota junto con la clave WireGuard (Q6).

**Quién decide.** El servidor (K3, `netmapKey`) pone `NetMap.key.rotate = true` en dos casos:
- cuando `now ≥ key_rotated_at|created_at + key_rotation + jitter(node_id)`, donde el jitter es
  determinista, de 0 a 10 min por nodo;
- cuando un admin lo pidió (`POST .../nodes/{id}/rotate` → `rotate_requested_at`).

Los nodos efímeros nunca rotan por cadencia; sí si un admin lo pide. Un `key_rotation` null
apaga la rotación.

**Pasos**

1. El agente genera `priv'` (`Deps.KeyGen`). Guarda `State.NextPrivateKey = priv'` (escritura
   atómica, 0600) **antes** de llamar.
2. `POST /v1/self/rotate {public_key: pub', probe_key?}` con
   `Idempotency-Key: rot-<base64(sha256(pub'))[:16]>` (base64 estándar), firmado con la
   credencial vigente.
   En una sola transacción:
   - la `pub` vieja va a `retired_keys` (kind `wg`);
   - el hash de la `rln` vieja **no** entra aún en `retired_keys`;
   - `public_key = pub'`, `key_hash = H(rln')`;
   - `prev_key_hash = H(rln)`, `prev_key_until = now + 24h`;
   - `key_rotated_at = now`, `rotate_requested_at = NULL`;
   - se renueva `key_expires_at` si aplica;
   - bump y `node.key_rotated`.

   Tras el commit, la conexión de relay abierta **sigue abierta y pasa a ser de la clave nueva**
   (cambiado en M8: `relay.Rekeyer.Rekey`, tema de bus `rekey:<vieja>><nueva>` publicado antes
   que `netmap:`; PROTOCOL-M8 "Relay sin cortes"). La clave vieja deja de existir en el relay: ni
   recibe ni puede ser origen. La conexión se cierra como siempre al borrar el nodo, al caducar su
   clave o si el nodo vuelve a conectar. Una instancia M7 del mismo clúster no conoce `rekey:` y
   sigue cerrando (`txState.noteRotated`).

   La respuesta es 200 `RegisterResponse` (`node` + `node_key: rln'`). Si la pública ya se retiró
   en esta red, da 409 `key_reused` (también en `register`); si es la misma pública, da 422.
3. El agente llama a `a.setNodeKey(rln', priv')`, el **único** punto donde cambia la credencial.
   Guarda `{PrivateKey: priv', NodeKey: rln', NextPrivateKey: ""}` y hace `client.SetToken(rln')`.
   Después reconcilia (`wg.Apply` con la clave nueva) y la conexión de relay no
   se toca (M8); si se vuelve a marcar, va con `rln'` (pathbind lee `CurrentToken()` en cada dial,
   H15). Los peers aprenden `pub'` con su siguiente
   mapa.
4. **Commit de la credencial**: el primer uso de `rln'` hace
   `prev_key_until = min(prev_key_until, now + 5m)` (`keyRotCommit`). Ese margen cubre las
   peticiones en vuelo firmadas con la vieja (NetMap, PatchSelf, relay). Al vencer, el sweep
   (`sweepKeys`) pone `prev_key_hash = NULL` y mete el hash viejo en `retired_keys`
   (kind `node_key`). Si la vieja se usa con el solape ya vencido y antes del sweep, se retira en
   ese momento y cuenta como reuso (paso 6).

   Hasta el commit, la vieja vale como máximo 24 h según la tabla de abajo.

   **Precedencia**: un match en `prev_key_hash` con `prev_key_until > now` gana siempre a
   `retired_keys`.

   Si llega un 401 a una petición firmada con un token que ya se sustituyó, el agente reintenta con
   el actual; no es un kick (`agent.kickedBy`).
5. **Arranque con `NextPrivateKey`** (`keyRotResume`): `GET /v1/self` con la credencial guardada.
   - Si `public_key == pub(next)`, repite el POST con la misma `Idempotency-Key` (replay ≤ 24 h)
     y sigue en el paso 3.
   - Si no, descarta `NextPrivateKey`.
6. **Uso de una `rln` retirada** (después del commit y del solape):
   - 401 `key_reused` y el evento `node.key_reuse_detected` con `kind: node_key` y `remote_ip`
     (Q10);
   - `keyRotReuse`;
   - el nodo no se bloquea.

   El agente M4 ante `key_reused` **no borra su estado**: se para (`ErrKeyReused`, exit 4) y
   avisa, porque puede ser la víctima de un ladrón que rotó antes.

**Credencial aceptada por endpoint**

| Credencial | `/v1/self*` (GET, PATCH, netmap, leave), relay | `/v1/self/rotate` | Efecto |
|---|---|---|---|
| `rln` vigente | sí | sí (rotación nueva) | si hay `prev`: commit (paso 4) |
| `rln` previa con `prev_key_until > now` | sí | solo replay idempotente de la misma rotación (misma `Idempotency-Key` y cuerpo); otra cosa → 409 `conflict` | ninguno |
| `rln` en `retired_keys` | 401 `key_reused` + evento | 401 `key_reused` + evento | — |
| desconocida | 401 `unauthorized` (kick M3) | 401 | — |

Una rotación solo se acepta con la clave vigente; la vieja solo puede repetir la misma rotación
(Q10).

**Tokens de API** (K4, Q30):
- `POST /v1/api-tokens/{id}/rotate {grace}` devuelve el secreto nuevo una vez. El viejo sigue
  valiendo `grace` (por defecto 1 h, máximo 7 d) vía `api_tokens.prev_hash`/`prev_until`.
- Evento `api_token.rotated`.
- Un token de red no puede rotar un token de servidor ni de otra red: 403.
- No hay rotación automática.

## 4. Caducidad de clave

- `key_expires_at = (key_rotated_at | created_at) + key_expiry`. Para nodos con owner (SSO) se usa
  `human_key_expiry` en vez de `key_expiry`.
- Lo sella `s.keyExpiresAt(net, base, human)` en `createNode` y en `self/rotate`. Lo recalcula
  `s.keyExpiryChanged(ctx, tx, net)` cuando el PATCH de red cambia `key_expiry` o
  `human_key_expiry`, contando desde lo último entre la rotación y la renovación
  (`max(key_rotated_at | created_at, key_renewed_at)`): un `renew` sobrevive a un cambio posterior
  del plazo.
- Activar la caducidad en una red que ya tiene nodos (el plazo pasa de null a un valor) no los
  deja fuera de golpe: los nodos que no tenían caducidad reciben
  `max(base + plazo, ahora + 7 d)` (gracia de 7 días).
- Valores por defecto en redes nuevas:
  - `key_rotation`: 90 d;
  - `key_expiry`: null (máquinas, apagado);
  - `human_key_expiry`: 180 d.
- Al vencer:
  - `policyNode` pone `ExpiresAt = min(expires_at, key_expires_at)`, así que el nodo sale de
    todos los mapas y de la visibilidad del relay;
  - su propio mapa queda vacío;
  - todas las rutas `/v1/self*` (salvo `/v1/self/reauth`) y el relay dan **403 `key_expired`**;
  - evento `node.key_expired` (lo emite `sweepKeys` una vez);
  - **no se borra**: `liveNodes` no cambia (caducado ≠ borrado).
- 403 y no 401 porque los agentes M3 tratan el 401 como baja y borran su estado (Q9, Q26).
- Rotar renueva el plazo.
- Recuperación:
  - **máquina**: un admin hace `renew` (`POST .../nodes/{id}/renew`, plazo desde ahora). El mismo
    proceso del agente sigue: mientras tanto espera con backoff (≥ 30 s), sin re-registro y con
    la misma IP y nombre;
  - **persona** (`State.Owner` y `-login`): `POST /v1/self/reauth` → URL + código → poll → 200
    con el nodo renovado. Conserva la misma clave y la misma credencial, la IP y el nombre.

## 5. OIDC (verificador stdlib, S1)

- **Discovery**: `<issuer>/.well-known/openid-configuration`, solo https (salvo loopback con
  `-oidc-insecure`). `issuer` debe ser exactamente igual al configurado.
- **JWKS**: solo el de `jwks_uri` del discovery. Se cachea. Un `kid` desconocido refresca como
  mucho 1 vez por minuto; si el JWKS cae, el login falla y los nodos vivos no se tocan.
- **Algoritmos**: lista cerrada RS256, ES256 y EdDSA (Ed25519). El algoritmo lo fija el tipo de
  la clave del JWKS (RSA → RS256, EC P-256 → ES256, OKP Ed25519 → EdDSA). Un `alg` de la cabecera
  distinto se rechaza.

  También se rechazan:
  - `none`, HS*, `crit`;
  - `jwk`/`jku`/`x5u` en la cabecera;
  - claves `use: enc`;
  - RSA de menos de 2048 bits.

  Comprobado en SP5 con los vectores de RFC 7515 A.2/A.3 y RFC 8037 A.4.
- **Claims**:
  - `iss` exacto;
  - `aud` contiene `client_id`, y si hay varias audiencias, `azp == client_id`;
  - `exp`, `nbf` e `iat` con ±60 s de margen (reloj inyectado);
  - `nonce` igual al del login.
- **Flujo**: authorization code con PKCE S256 y `state`. Autenticación del cliente
  `client_secret_basic` (o `post` si el discovery solo anuncia ese).
- **Identidad**:
  - `(iss, sub)`; el email solo se muestra y se usa en reglas como `user:<email>`, en minúsculas;
  - `email_verified` es obligatorio (salvo `-oidc-trust-email`, Q18);
  - dominio permitido: coincidencia exacta tras la `@` (`x.com.evil.com` no casa con `x.com`);
  - el mismo email con otro `sub` da 409 `user_email_conflict` (Q17);
  - un email nuevo para el mismo `(iss, sub)` actualiza el usuario.
- **Admins** (`-oidc-admin`): por email o por `iss|sub`. Reciben un token `rlt_` de servidor de
  12 h ligado al usuario (`api_tokens.user_pk`). Si borras el usuario, el token da 401.

## 6. Cookie de state

- Con `-public-url` https: `__Host-relnet_login`, `Secure`.
- Con `-oidc-insecure` en loopback: `relnet_login` sin prefijo y sin `Secure` (cookiejar no manda
  `Secure` a http).
- Siempre `SameSite=Lax` (Strict pierde la cookie en el redirect del IdP), `HttpOnly`, `Path=/`.
- El valor es aleatorio; en BD se guarda su hash (`logins.state_hash`). Un solo uso.
- Un test por modo (S2).

## 7. Flujos de login

Todas las altas de login comparten esto:
- se guardan en `logins` con un TTL de 10 min;
- los secretos (PKCE verifier, resultado) van sellados con la clave maestra;
- el `poll_token` (`rlr_`) se guarda solo como hash;
- el resultado se entrega **una vez**;
- hay rate limit por `observedIP` (con `-trusted-proxy`, la del cliente, nunca la del proxy).

SSO apagado (sin `-oidc-issuer`): todas las rutas SSO dan 404 `oidc_disabled`.

### 7.1 Admin (`relnet login`, Q38: loopback RFC 8252, sin código)

1. La CLI abre `127.0.0.1:<puerto>` y genera `verifier` y `state`.
2. `POST /v1/auth/login {redirect_uri: http://127.0.0.1:<p>/callback, code_challenge: S256(verifier), state}`
   devuelve 201 `{id, url, expires_at}`. Solo se aceptan `redirect_uri` de loopback http
   (127.0.0.1, [::1] o localhost) y con path.
3. El navegador va a `url`, que es `/v1/auth/oidc/start?login=<id>`. Ahí se pone la cookie de
   state y se redirige (302) al IdP con su propio `state`, `nonce` y PKCE.
4. El IdP vuelve a `/v1/auth/oidc/callback`. El servidor:
   - comprueba la cookie y el `state`;
   - hace `Exchange` y verifica las claims;
   - resuelve el usuario y comprueba que es admin (si no, 403 `not_admin` en la página);
   - redirige (302) a `redirect_uri?code=<code>&state=<state de la CLI>`.
5. La CLI comprueba `state` y hace
   `POST /v1/auth/login/{id}/token {code, pkce_verifier}`, que devuelve 201
   `{token: rlt_…, user, expires_at}` (12 h) una sola vez. Un verifier o un código malo da 403 y quema el login (el código es de un solo uso); un login
   caducado o ya usado, 410.

### 7.2 Alta de una máquina por URL (`relnet up -login`)

1. `POST /v1/register/interactive {network, tags?, hostname?, public_key, name?, listen_port, endpoints, …}`
   devuelve 201 `{id, url, code (6 caracteres), poll_token, expires_at}`.
2. El agente enseña la URL y el código (`Deps.OpenURL`) y hace long-poll de
   `GET /v1/register/interactive/{id}?wait=30` con `Authorization: Bearer <poll_token>`:
   - 202 mientras está pendiente;
   - 201 `RegisterResponse` cuando la persona aprueba;
   - 403 `login_denied` si deniega o no está autorizada;
   - 410 `login_expired`.
3. La persona entra por OIDC (§7.1, pasos 3-4) y llega a una página de confirmación (`html/template`,
   CSP `default-src 'none'; form-action 'self'; frame-ancestors 'none'`, sin JS). La página
   muestra:
   - la red, el nombre, el hostname y los tags pedidos;
   - la IP del solicitante;
   - el código;
   - un aviso si la IP del navegador ≠ la IP del solicitante.
4. `POST /v1/auth/login/{id}/approve` (formulario con cookie de state y un campo oculto
   `csrf`; `deny` igual) crea el nodo con `createNode` y owner
   la persona. Comprobaciones:
   - la persona tiene que estar en `members` (si no, 403 `not_member`);
   - tiene que tener cada tag pedido según `tag_owners` (si no, 403 `tag_not_owned`);
   - en redes `open`, el alta por SSO está prohibida salvo que el admin la active.

   El nodo es persistente (Q37) y tiene `key_expires_at` con `human_key_expiry`.

   `deny` lo cierra.
5. El agente guarda el estado con `Owner` y sigue como tras un registro normal.

### 7.3 Reautenticación (nodo de persona caducado)

`POST /v1/self/reauth` (credencial: la `rln` vigente, aunque esté caducada) devuelve 201
`InteractiveStarted`. El flujo es igual que §7.2, pero:
- la página confirma "volver a entrar con `<nodo>`";
- tiene que ser la misma persona (owner); otra persona da 403;
- el poll devuelve 200 `Node` con `key_expires_at` renovado; la clave y la `rln` no cambian.

## 8. Eventos nuevos (Q28)

| Evento | `data` | Cuándo |
|---|---|---|
| `acl.updated` | `{network_id, version, author}` | PUT o rollback que crea versión |
| `node.key_rotated` | `Node` | paso 2 de §3 |
| `node.key_expired` | `Node` | sweep, una vez por caducidad |
| `node.key_reuse_detected` | `Node + {kind: node_key\|wg, remote_ip}` | §3, paso 6, y registro o rotación con una pública retirada |
| `api_token.rotated` | `ApiToken` (sin secreto) | §3, tokens |
| `user.created` / `user.deleted` | `User` | primer login / `DELETE /v1/users/{id}` (borra sus nodos con `node.removed` razón `user_deleted`, y sus tokens) |

## 9. Compatibilidad (Q26)

- **Agente M3 contra control M4**: aplica las reglas ACL (son reglas normales) e ignora `dns` y
  `key` (el cliente es tolerante). Si caduca, recibe 403 y se queda esperando sin borrarse. Nunca
  rota.
- **Agente M4 contra control M3**: falla en lo nuevo. El control se actualiza primero.
- **Cambio incompatible**: `POST /v1/access` con `user:` ya no devuelve join key (Q3, pre-1.0).
  Para scripts se usa `agent:<nombre>`.

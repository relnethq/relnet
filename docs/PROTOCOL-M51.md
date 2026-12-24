# relnet M5.1: nodos desactivados

Hasta M5, sacar a una persona de `members` de la ACL solo le impedía dar de alta máquinas nuevas: las
que ya tenía por SSO seguían en la red. Desde M5.1 sus nodos se **desactivan** (no se borran). La API
es `api/openapi.yaml` 0.7.0.

## 1. Estado

- Esquema v7 (SQLite y PostgreSQL, misma migración traducida por `pgDDL`): `nodes.disabled_at`
  (NULL = activo), `disabled_reason` (`member_removed` | `idp_group_removed` | `admin`) y
  `disabled_by` (`user:<email>` o `token:<id>` del admin; `idp` para `idp_group_removed`).
- `Node.disabled` = `{at, reason, by}` o `null`. Va también en los eventos `node.*`.
- Un nodo desactivado:
  - sigue registrado (mismo ID, IP, nombre y claves) y puede hacer long-poll, `GET /v1/self`, rotar
    y renovar la clave;
  - no sale en el map de nadie ni en el relay (`visibleTo` usa la misma entrada que los maps);
  - su propio map no tiene peers, ni rutas, ni `next_change_at`, y en `dns` solo están sus propios
    nombres; lleva `NetMap.disabled` (ausente si está activo, así que un agente M5 que no lo conoce
    solo ve un map sin peers);
  - nunca es primario de un prefijo ni exit node usable (`routeRow.eligible`); al desactivarlo los
    prefijos pasan a otro router en la misma transacción (`node.routes_changed`, `failover`); al
    activarlo no los recupera (no hay vuelta atrás, como en M5);
  - en `access/check` (como origen o destino) da `allowed: false`, `reason: node_disabled`;
  - sigue en `GET .../nodes` y su nombre sigue ocupado.
- En `policyInput`, `byID` incluye los nodos desactivados (nombres, búsquedas) y `nodes` (lo que ve
  `policy.Compute`) no.

## 2. Quién es miembro

"Miembro" es lo mismo que comprueba el alta por SSO: `acl.MayJoin` sobre el documento en vigor con
`group:` expandido e `idp:` resuelto (`aclResolve`). Una red sin ACL (versión 0) no tiene miembros:
ahí `members` no aplica. No existe un endpoint para borrar la ACL (solo para sustituirla), así que el
caso "la ACL desaparece" no se da; quitar todos los `members` es un cambio más.

La política de la red no importa: también en una red `open` (donde `members` y `tag_owners` aplican
siempre) un cambio que saca a alguien de `members` desactiva sus nodos.

## 3. Cambio de ACL (`PUT .../acl`, `POST .../acl/rollback`)

Tras validar el documento (errores y tests primero: 422 antes que 409):

1. Afectados = personas que son miembros con la ACL en vigor y no con la nueva, y que tienen al menos
   un nodo vivo y activo en la red. Solo se miran los dueños de nodos: quien deja de ser miembro sin
   máquinas no cuenta. Tampoco cuenta quien ya no era miembro antes (por ejemplo, nodos de antes de
   M5.1).
2. Si hay afectados y no viene `?disable_nodes=true`: **409 `members_have_nodes`** con
   `nodes_to_disable: [{user, user_id, nodes: [{id, name}]}]` y no cambia nada.
3. Con `?disable_nodes=true` (otro valor que no sea `true`/`false` es 400): en la misma transacción
   se crea la versión, se desactivan esos nodos (`member_removed`, `by` = autor del cambio), se emite
   un `node.disabled` por nodo, se recalculan los primarios y se emite `acl.updated`.

`POST .../acl/validate` devuelve la misma lista en `nodes_to_disable` (vacía si no hay nada) sin
cambiar nada.

`Idempotency-Key`: la huella de la petición incluye ya la query string, así que repetir un `POST
.../acl/rollback` con `?disable_nodes=true` y la misma clave da `idempotency_key_reused` en vez de
reproducir el 409.

## 4. Grupos del IdP

En `userGroupsSeen` (todo login de admin, alta por URL y reauth), si se quitan grupos:

1. Antes de guardar los grupos nuevos se calcula, por cada red donde la persona tiene nodos activos,
   si es miembro.
2. Se guardan los grupos; se recalcula sin la caché de ACL compiladas (la transacción aún no ha hecho
   commit).
3. En las redes donde era miembro y ya no lo es, sus nodos se desactivan sin confirmación
   (`idp_group_removed`, `by: idp`) con un `node.disabled` cada uno.

Sigue sin haber refresco periódico de grupos: el corte llega en el siguiente inicio de sesión de esa
persona.

## 5. Endpoints

- `POST /v1/networks/{network}/nodes/{id}/disable` → `Node` (reason `admin`). Idempotente: si ya
  estaba desactivado responde igual y conserva el motivo original.
- `POST /v1/networks/{network}/nodes/{id}/enable` → `Node`. **409 `not_member`** si el nodo tiene
  dueño SSO y la red tiene ACL y el dueño no está en sus `members`. Sin dueño, o en una red sin ACL, se
  activa siempre. Idempotente. Activar nunca es automático (volver a meter a alguien en `members` no
  reactiva sus nodos).
- `{id}` admite ID o nombre. Eventos: `node.disabled` / `node.enabled` (data = `Node`), también en
  webhooks.

## 6. CLI y agente

- `relnet acl validate` lista los nodos que se desactivarían y los `warnings`.
- `relnet acl set` pregunta "apply as version N and disable M node(s)?"; si el PUT da 409 (por
  ejemplo, alguien dio de alta una máquina entretanto) enseña la lista y vuelve a preguntar si hay
  nodos nuevos. `relnet acl rollback` hace lo mismo. `-yes` no pregunta; sin terminal y sin `-yes`
  falla con la lista. Luego repite con `?disable_nodes=true`.
- `relnet nodes disable|enable <nodo>`; `relnet nodes list` tiene la columna `STATE`.
- El agente escribe en el log cuándo lo desactivan o activan y guarda `disabled` en `status.json`;
  `relnet status` muestra `DISABLED` con el motivo (del control si responde, si no del último map).

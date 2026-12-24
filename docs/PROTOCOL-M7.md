# relnet M7: protocolo de inventario, IP real de origen y site-to-site (congelado en F0)

Este documento es el contrato entre los agentes y el control y entre los streams de M7. Lo citan
`api/openapi.yaml` (0.9.0) y los `iface.go` de `internal/{policy,filter,fwd}` y el paquete nuevo
`internal/buildinfo`. Solo el integrador lo cambia. Ante una discrepancia con el OpenAPI gana el
OpenAPI en la forma (campos, códigos) y este documento en la semántica (orden, atomicidad, quién hace
qué). Lo que M4-M6 definieron (`docs/PROTOCOL-M4.md` … `PROTOCOL-M6.md`) sigue en vigor salvo donde
esto lo amplía.

`-update-check-url` va **sin valor por defecto**: sin URL no hay comprobación ni petición alguna. Las
decisiones conservadoras tomadas al fijar el protocolo están marcadas **[F0]**. Los ajustes que salgan de los spikes se marcan
**[SPn]**.

## 1. Capacidades y compatibilidad

- `knownCapabilities` = `routes` (M5), `ipv6`, `lan_ingress`, `dns_forward` (M6), `lan_src` (M7). El
  agente M7 las manda siempre todas (`agent.Capabilities`, en ese orden).
- `lan_src` = el agente entiende `Rule.keep_src`, `Peer.return_routes`, `Peer.site_routes`,
  `Rule.src_lan` junto a `dst` (site-to-site) y `Rule.src_lan` en `allowed_in` (orígenes LAN que un
  router deja pasar con su IP real).
- `stripForCaps` (F0, congelado) gana un paso antes de los de M6: sin `lan_src`, fuera
  `return_routes` y `site_routes` de cada peer, fuera toda regla de `allowed_in` con `src_lan` o
  `keep_src`, fuera toda regla de `allowed_out` con `src_lan` **y** `dst`, y `keep_src = false` en
  las que quedan (un router M6 con `lan_ingress` sigue recibiendo su regla LAN → malla, y disfraza
  como en M6). Contrato: un nodo con las capacidades de M6 recibe exactamente el mapa de M6
  (`TestM7ContractM6Map`, `TestM7StripForCaps`); todos los campos M7 del mapa son `omitempty`.
- `return_routes` y `site_routes` **nunca** van en `allowed_ips`: los añade el agente (§4.3, §5.4).
  Así el recorte no tiene que tocar `allowed_ips`.
- Agente M7 contra control M6: el control M6 rechaza con 400 `invalid_request` ("unknown field") los
  campos `agent_version`, `os` y `snat_routes`; el agente reintenta una vez sin ellos y, si vuelve a
  fallar igual, cae a lo de M5 (`olderControl`). `lan_src` en `capabilities` lo ignora el control M6.
- Agente M6 contra control M7: no manda inventario (`agent_version = os = null`), no tiene `lan_src`
  y su router no informa de `snat_routes` (null = disfraza): todo funciona como en M6.

## 2. Inventario

### 2.1 Agente

- `agent_version` = `buildinfo.Version()`: `main.version` (`-ldflags "-X main.version=vX.Y.Z"`,
  registrado con `buildinfo.SetMain` al arrancar el binario); si es `dev`, `dev+<vcs.revision
  corta>` de `debug.ReadBuildInfo` (`dev` a secas sin datos VCS). Nunca vacío.
- `os` = `"<goos>/<goarch> · <distro o macOS x.y> · <kernel>"` (Q4): `linux/amd64 · Ubuntu 24.04.5 LTS ·
  6.8.0-45-generic`, `darwin/arm64 · macOS 26.6.2 · 25.6.0`; el kernel va tal cual lo da `uname`
  (release completa) **[SP6]**. Linux: `/etc/os-release` (`PRETTY_NAME` recortado
  o `NAME VERSION_ID`) + `uname` por syscall; macOS: `kern.osproductversion` y `kern.osrelease` por
  sysctl, sin procesos hijos; otros: `<goos>/<goarch>`. ≤ 128 B. Se calcula una vez al arrancar y se
  guarda (en caliente 4-6 µs, pero la primera lectura con la caché de ficheros fría llega a 12 ms)
  **[SP6]**. `Deps.SysInfo` lo sustituye en
  tests.
- Se mandan en `POST /v1/register` y en el primer `PATCH /v1/self` tras arrancar (también tras el
  alta por SSO); no cambian durante la vida del proceso, así que no se vuelven a mandar.
- `Status.agent_version` = `buildinfo.Version()`.

### 2.2 Control

- `register` y `PATCH /v1/self` llaman `s.inventorySeen(ctx, tx, n, inventoryReport{AgentVersion,
  OS})` (I): `nil` = no viene en la petición (lo guardado se queda; un `null` en `PATCH` también deja
  lo guardado **[F0]**). Se guarda recortado (espacios), sin caracteres de control y cortado a 64 B
  (`agent_version`, en frontera de runa) y 128 B (`os`). Es **lo que dice el agente**: se enseña tal
  cual y nunca entra en `policy.Compute` ni en ningún permiso (Q26).
- Escribir versión u OS **no** hace bump del mapa ni emite eventos (Q24), ni cuenta para el límite de
  `PATCH /v1/self` visible.
- `Node` gana `agent_version`, `os` (null = no reportado), `update_available` y `managed_by`.
  `scanNode` los rellena sin tocar la base de datos: `s.updateAvailable(n.AgentVersion)` lee la
  caché de la instancia y `managedBy(n)` solo mira `n`.

### 2.3 Release

- Config: `UpdateCheckURL` (`relnet control -update-check-url`, **sin valor por defecto**) y
  `UpdateCheck` (`-update-check`, def. true). Activa = URL no vacía **y** `UpdateCheck`. Sin URL, el
  control nunca hace una petición: `GET /v1/server/release` responde `enabled: false`, `error:
  "update check not configured (-update-check-url)"`; con URL y `-update-check=false`, `error:
  "update check disabled (-update-check=false)"` **[F0]**.
- El líder (`leader(s.runReleaseCheck)` en `Run`, como el refresco de grupos de M6) hace la primera
  comprobación al ganar el liderazgo y luego cada hora con jitter de ±5 min **[F0]**, en el reloj del
  dominio: `GET <url>` con `If-None-Match: <etag>`, timeout 10 s, sin cookies, sin seguir
  redirecciones a otro host **[F0]**, solo `User-Agent: relnet/<versión>` y `Accept:
  application/vnd.github+json`. Formato de la respuesta: el de GitHub `releases/latest`
  (`tag_name`, `html_url`, `draft`, `prerelease`); 304 = sin cambios. El `User-Agent` es
  obligatorio (GitHub responde 403 sin él); el ETag (débil, `W/"…"`) se devuelve tal cual. Sin token,
  un 304 **también gasta cupo** (60/h por IP): el ETag solo ahorra ancho de banda; 1 petición/h por
  clúster va sobrada **[SP5]**. 404 (repo sin releases) = `error: "no release published"`; red caída,
  403 o 5xx = se conserva el último `tag` y se guarda el error **[SP5]**.
- Solo cuentan tags `vX.Y.Z` (sin prerelease ni build, ni `draft`/`prerelease` true): otro tag se
  ignora como "sin release válida" (se guarda el error, no se marca nada).
- Resultado en `meta.latest_release` = JSON `{tag, url, etag, checked_at, error, source}` (lo
  escribe el líder). `source` **[integración]** = la `-update-check-url` a la que se preguntó: el
  resultado de otra URL (el flag cambió) no se usa, y un reinicio o un cambio de líder no vuelve a
  preguntar si el clúster ya preguntó a esa misma URL hace menos de una hora (como mucho 1 petición/h
  por clúster). Las demás instancias no lo leen en su latido **[integración]**: `GET
  /v1/server/release` lee `meta` en el momento y `update_available` usa una caché que, con más de
  1 min, se relee de `meta` en segundo plano (solo PostgreSQL; con SQLite la única instancia es el
  líder que la escribe). Un fallo conserva el último `tag` conocido y guarda `error`. Sin red:
  `error` y ningún nodo marcado si nunca hubo tag.
- `update_available` (nodo) = `agent_version` es `vX.Y.Z` válido y `buildinfo.Compare(ver, latest)
  < 0`. `dev`, `dev+…`, `m6`, prereleases y builds sin tag nunca se marcan; `current > latest` no
  marca.
- `GET /v1/server/release` (admin-srv): `{enabled, current, latest, url, checked_at, error,
  update_available}`; `current` = versión de la instancia que responde (`Config.Version`; Q25).
- Los agentes nunca salen a Internet por esto.

### 2.4 Managed by

- `managed_by` = `user:<email>` del dueño SSO (`nodes.owner_user_pk`); si no, `auth_keys.created_by`
  de la key con la que entró (join en `nodeCols`); si no, null (Q5).
- `auth_keys.created_by` = `c.aclAuthor()` de quien la crea: `user:<email>` (token de una persona,
  `relnet login`) o `token:<id>` (token de API). Join keys de `POST …/access`: quien crea el acceso.
  Rotar una key: la nueva lleva `created_by` = quien rota. Keys de antes de M7: null. Lo rellenan
  `authkeys.go`, `access.go` y `authkeys_rotate.go` (F0, congelado); `AuthKey.created_by` lo enseña.

## 3. Esquema v9

```sql
ALTER TABLE nodes ADD COLUMN agent_version TEXT;   -- NULL = no reportado
ALTER TABLE nodes ADD COLUMN os TEXT;              -- NULL = no reportado
ALTER TABLE nodes ADD COLUMN snat_routes INTEGER;  -- NULL = no reportado (se lee como 1); 1/0
ALTER TABLE auth_keys ADD COLUMN created_by TEXT;  -- user:<email> | token:<id>; NULL = antes de M7
-- meta.latest_release (JSON {tag, url, etag, checked_at, error, source}): sin DDL
```

Aditiva, traducida a PostgreSQL por `pgDDL` como v6-v8. Rolling como M6: una instancia M6 sobre v9 no
arranca ("migra con la primera M7").

## 4. IP real de origen

### 4.1 Flag y modo

- `relnet up -snat-subnet-routes` (def. true); `-snat` es su alias oculto (M5). `up.go` pone
  `Options.SNAT` y `Options.SNATSubnetRoutes` al mismo valor; el modo efectivo es `SNAT ||
  SNATSubnetRoutes` (así las opciones de los tests M5/M6 siguen igual). Un solo interruptor para los
  dos sentidos (Q8). macOS: `-snat-subnet-routes=false` con rutas → error al arrancar (Q14).
- El agente lo reporta como `snat_routes` (bool) en `register` y en el primer `PATCH /v1/self`, solo
  si anuncia rutas de subred (`-advertise-routes`; el exit no cuenta). `s.snatRoutesSeen(ctx, tx, ch,
  n, *bool)` (A) lo guarda en `nodes.snat_routes`; un cambio hace bump de la red y va dentro de
  `node.routes_changed` (Q24). `NodeRoutes.snat` lo enseña (null = no reportado o no router).
- El exit **siempre** disfraza (H6).

### 4.2 Malla → LAN (Linux)

- `fwd.Config` gana `SNATRoutes` y `Routes`: con `Routes` no vacías y `SNATRoutes=false`, el
  masquerade v4 se parte en `iifname <if> oifname != <if> ip daddr != @routes masquerade` (exit:
  siempre) y nada hacia `@routes`; con `Routes` vacías, M6 (`SNAT` decide solo). `ForwarderV3.
  SetRoutes` cambia `@routes` sin bajar el reenvío (rutas aprobadas que cambian). Con
  `SNATRoutes=true` el masquerade hacia `@routes` es una regla aparte (`ip daddr @routes
  masquerade`); comprobado en kernel y userspace: el exit sigue saliendo con su IP y la LAN ve la IP
  de malla **[SP2]**. IPv6: NAT66 como en
  M6 (siempre). La LAN ve la IP de malla del cliente y necesita la ruta `100.64.0.0/10 → router`.

### 4.3 LAN → malla

- Compute marca `KeepSrc` en la regla `Out` del router R hacia el destino D (la de `SrcLAN` de M6)
  **solo** si R tiene `SNATRoutes=false` **y** R y D tienen `LANSrc`. Entonces D recibe en su vista de
  R `In += Rule{SrcLAN: [P], Ports, KeepSrc}` (en lugar de la regla sin `src_lan` de M6) y
  `ReturnRoutes += P`. Sin cualquiera de las tres condiciones: SNAT exactamente como M6 (la `In` de
  D sin `src_lan`, sin `return_routes`).
- El filtro LAN de R no disfraza los pares de `@lan_keep` (`ip saddr . ip daddr`); el resto de
  `@lan_src`, como M6.

### 4.4 Rutas de vuelta (agente de D)

- `translate` (F0, congelado) mete cada `return_routes` de un peer en sus `AllowedIPs` y en
  `desired.Routes` (tabla de rutas por la interfaz), **aunque no haya `-accept-routes`**, salvo si
  solapa una red conectada (`identity.Connected`), el camino propio de relnet (`Underlay`, endpoints
  de peers) o cualquier prefijo que reclame **otro** peer (sus `routes`, `site_routes` o
  `return_routes`): entonces no se instala, va a `desired.ReturnSkipped` y `Status.routes.
  return_warnings` lo dice; el control no puede saberlo y esos flujos fallan cerrado. Dos peers con
  el mismo prefijo de vuelta: ninguno se instala. Sin `-accept-routes`, solo prefijos privados
  (RFC 1918, `100.64.0.0/10`, `fc00::/7`); los demás van a `desired.Refused` (auditoría 1.4).
- Validación (mapa entero rechazado si no): prefijos IPv4 canónicos, fuera de la malla y de los
  rangos reservados, cada uno una vez (Q13).
- Filtro de D: una regla de `allowed_in` con `src_lan` (sin `dst`) da `filter.Rule{Src: <IP de
  malla de R>, SrcPrefix: P, Ports}`: solo acepta de R paquetes con origen en P que casen esa regla;
  nunca abre nada de D hacia P (las respuestas pasan por conntrack). La IP de malla de R no queda
  abierta por esa regla. WireGuard (AllowedIPs) ya descarta un origen en P que no venga de R.
  Con `internet` no se abre nada.
- `returnRoutesOnMap` (F, tras `reconcile`) hace lo que `translate` no puede (avisos de estado).

### 4.5 Comprobación

- `relnet routes check-return <ip-lan>` (en el router, root como `relnet up`; lee la interfaz y el
  estado como `relnet status`): eco ICMP a `<ip-lan>` con origen la IP de malla del router; "OK" si
  la respuesta vuelve al router; si no, imprime la ruta que le falta a la LAN (`100.64.0.0/10` y,
  con site-to-site con IP real, los prefijos de las otras oficinas, `vía <IP LAN del router>`). Los
  prefijos de otras oficinas no se pueden probar desde el router: se listan. Al arrancar con
  `-snat-subnet-routes=false` el agente lo hace una vez contra la puerta de enlace de la LAN y solo
  avisa en el log (Q17).

## 5. Site-to-site

### 5.1 ACL

- `{"src": ["host:oficina-a"], "dst": ["host:oficina-b"], "ports": [443]}`: `src` dentro de una
  ruta **aprobada, primaria y con `lan_ingress`** de R1 (el régimen de avisos `lan_src_unroutable` de
  M6 se mantiene) y cada `dst` (`host:` o CIDR IPv4) dentro de una ruta **aprobada y primaria** de
  R2 ≠ R1. Origen y destino que se solapan → 422 `lan_overlap` (Q12). Un `dst` que no cae en la ruta
  de ningún otro router sigue siendo el 422 de M6 ("only reaches nodes"). Solo IPv4 (Q13). Un solo
  sentido: las respuestas vuelven, las conexiones nuevas solo desde `src` (Q15).

### 5.2 Compute

- R1 ve a R2 con `Out += Rule{SrcLAN: [P1], Dst: [P2], Ports, KeepSrc}` y `SiteRoutes += P2`.
- R2 ve a R1 con `In += Rule{Dst: [P2], Ports}` (disfraz: el origen es la IP de malla de R1; es una
  regla de M5 que un R2 M6 ya entiende) o, con `KeepSrc` (R1 y R2 con `SNATRoutes=false` y `LANSrc`),
  `In += Rule{SrcLAN: [P1], Dst: [P2], Ports, KeepSrc}` y `ReturnRoutes += P1` en su vista de R1
  (R2 responde a P1 por R1). R1 y R2 se ven.
- Relevo de primario: las reglas siguen al nuevo primario (como LAN → malla en M6).
- `access/check` con `from` LAN y `to` LAN: `via` = R1 (como M6), `via_routers = [R1, R2]` y
  `seen_as` = la IP con la que llega al destino (la LAN real o la IP LAN/malla de R2 según el modo)
  **[F0: `via_routers` es un campo nuevo; `via` no cambia de tipo]**.

### 5.3 Filtro

- R1: la cadena LAN → malla de M6 con `daddr` prefijo (`filter.Rule.DstPrefix` en
  `LANIngress.Set`; set `type ipv4_addr . ipv4_addr . inet_service; flags interval` con `ip saddr .
  ip daddr . th dport @set accept`, reemplazo atómico `flush set` + `add element` en un solo `nft -f`;
  un host suelto se escribe `/32`; sin plan B **[SP4]**); `KeepSrc` → `@lan_keep` (`oifname <if> ip
  saddr . ip daddr @lan_keep accept` antes del masquerade de `@lan_src`, **[SP2]**).
- R2: `filter.Site.Set(in, clampMSS)` con las reglas malla → LAN de origen prefijo
  (`desired.SiteRules`: `Rule{Src: R1, SrcPrefix: P1, Dst: P2, Ports}`), nft en la tabla de `fwd`,
  ambos backends Linux. Con disfraz, la regla de R2 es la de M5 (`Rule.Dst`, filtro principal).
- MSS: en una cadena aparte `type filter hook forward priority mangle`, `iifname <if>` y `oifname
  <if>`: `tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu` en R1 y R2 para todo lo
  que cruza `<if>` (Q16; `clampMSS` = true siempre que el router reenvía) **[SP3]**.
- Un router nunca reenvía `<if> → <if>` (malla → malla) ni LAN → LAN sin regla (test negativo). La
  regla `iifname <if> oifname <if> drop` va la primera del forward, antes de `ct state established`
  **[SP1]**.
- Con disfraz también, las respuestas de la LAN de R2 llegan a R1 con origen P2 (R2 deshace el NAT
  del destino, no el origen): por eso `site_routes` va a las AllowedIPs de R2 en R1, y WireGuard en
  R1 acepta P2 de R2. Lo único que impide que la LAN de R2 abra conexiones nuevas hacia la de R1 es
  la cadena forward de R1 (`iifname <if>` sin regla → drop): test negativo obligatorio **[SP1]**.
- Revocar una regla site-to-site corta los flujos abiertos solo con `conntrack -D` (acepta CIDR) en
  al menos uno de los dos routers: R1 con `-s P1` o R2 con `-d P2` **[SP1]**.

### 5.4 Agente R1

- `translate` instala `site_routes` (AllowedIPs del peer + `desired.Routes`) aunque no haya
  `-accept-routes` (Q11), con las protecciones de las rutas de M5 (nunca sobre una red conectada ni
  el camino propio: van a `desired.Skipped`). Un `site_route` que ya es una ruta aceptada del mismo
  peer aparece una vez; uno que pertenece a la ruta de otro peer invalida el mapa (como dos peers
  con la misma ruta en M5). `siteOnMap` (F) carga `desired.SiteRules` en `Deps.Site`. Auditoría
  1.4: sin `-accept-routes`, solo un nodo que anuncia rutas (`identity.Router`) instala
  `site_routes`, y solo prefijos privados; el resto va a `desired.Refused`.
- **El endpoint del propio router** **[integración]**: un router publica también su IP de LAN
  (`10.2.0.1:51820`) como candidato, dentro de la ruta que anuncia. "El camino propio" que impide una
  ruta (M5) es el underlay propio (el control) y los endpoints de los **otros** peers; un endpoint de
  un peer que cae dentro de una ruta aceptada, `site_route` o `return_route` que se instala **por ese
  mismo peer** se descarta de sus candidatos (y deja de contar como el anunciado, `Advertised`) y la
  ruta se mantiene, como Tailscale. Un nodo que tiene esa LAN conectada no instala la ruta (red
  conectada, antes) y conserva el endpoint LAN. Así site-to-site y `-accept-routes` funcionan sin
  `-no-lan-endpoints`.

## 6. Agente

- `Options.SNATSubnetRoutes` (§4.1). `Deps.SysInfo func() string` (nil = el `sysInfo` del SO,
  `sysinfo_{linux,darwin,other}.go`) y `Deps.Site filter.NewSiteFunc` (nil = `filter.NewSite`).
- Capacidad `lan_src`; `agent_version`, `os` y `snat_routes` en register/primer PATCH (§2.1, §4.1),
  con la caída a control M6 de §1.
- Hooks de `onMap` (en este orden, tras los de M6): `returnRoutesOnMap` (F, `return_glue.go`) y
  `siteOnMap` (F, `router_glue.go`).
- `desired` gana `Return`, `ReturnSkipped`, `Site`, `SiteRules` (§4.4, §5.4).
- `Status` gana `agent_version` y `routes.{snat, return, return_warnings, site}`.

## 7. CLI

- `relnet up -snat-subnet-routes` (`-snat` alias oculto). `relnet control -update-check`,
  `-update-check-url`.
- `relnet version [-check]` (I): versión del binario; con `-check`, la del control y la última
  release (`GET /v1/server/release`, token de servidor).
- `relnet routes check-return <ip-lan>` (F, §4.5).
- `relnet nodes list` (I, sacado a `nodes_list.go`): + `VERSION`, `OS`, `MANAGED BY`, `KEY EXPIRES`
  (y `update available` junto a la versión); `-json` con todo. `relnet routes list` (A): columna
  `SNAT`.
- En F0 `version` y `routes check-return` salen con "not implemented yet (M7)" (`notYetM7`).

## 8. Quién hace qué (hooks congelados)

| Hook (firma en `server.go` / `run.go`) | Fichero | Stream |
|---|---|---|
| `inventorySeen`, `managedBy` | `internal/control/inventory_glue.go` | I |
| `initRelease`, `runReleaseCheck`, `updateAvailable`, `getRelease` | `internal/control/release_glue.go` | I |
| `buildinfo.Version`, `buildinfo.Compare` | `internal/buildinfo/{buildinfo,semver}.go` | I |
| `sysInfo` | `internal/agent/sysinfo_{linux,darwin,other}.go` | I |
| `runVersion`, `runNodesList` | `cmd/relnet/{version,nodes_list}.go` | I |
| `snatRoutesSeen`, `policySite`, `netmapSite` | `internal/control/site_glue.go` | A |
| `NodeRoutes.snat` (en `fillNodeRoutes`) | `internal/control/routes_glue.go` | A |
| ACL site-to-site, `lan_overlap` | `internal/acl/**`, `internal/control/acl_glue.go` | A |
| `policy.Compute` (`KeepSrc`, `ReturnRoutes`, `SiteRoutes`) | `internal/policy/compute.go` | A |
| `access/check` (`via_routers`, `seen_as`) | `internal/control/access_check.go` | A |
| `fwd` `SNATRoutes`/`Routes`, `SetRoutes` | `internal/fwd/fwd_{linux,darwin,other}.go` | F |
| `filter.NewSite`, `DstPrefix`/`KeepSrc` en `LANIngress`, `SrcPrefix` en el engine y nft | `internal/filter/{site,lan,engine,nft}.go` | F |
| `returnRoutesOnMap` | `internal/agent/return_glue.go` | F |
| `siteOnMap`, `routerStart` con `SNATRoutes` | `internal/agent/router_glue.go` | F |
| `runRoutesCheckReturn` | `cmd/relnet/routes_check.go` | F |
| `stripForCaps` (`lan_src`), `translate` (`return_routes`, `site_routes`, `src_lan` en `allowed_in`), `created_by` | `internal/control/nodes.go`, `internal/agent/translate.go`, `authkeys*.go`, `access.go` | F0 (congelado) |

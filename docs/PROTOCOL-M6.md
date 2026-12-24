# relnet M6: protocolo del relay en malla, LAN → malla, reenvío DNS, refresco de grupos e IPv6 (congelado en F0; ajustes de la integración marcados [integración])

Este documento es el contrato entre los agentes y el control, entre las instancias del control y entre
los streams de M6. Lo citan `api/openapi.yaml` (0.8.0) y los `iface.go` de
`internal/{policy,filter,netcfg,oidc,dns,dnscfg,fwd,relay,pathbind,relaymesh,netmon}`. Solo el
integrador lo cambia. Ante una discrepancia con el OpenAPI gana el OpenAPI en la forma (campos,
códigos) y este documento en la semántica (orden, atomicidad, quién hace qué). Lo que M4, M5 y M5.1
definieron (`docs/PROTOCOL-M4.md`, `PROTOCOL-M5.md`, `PROTOCOL-M51.md`) sigue en vigor salvo donde
esto lo amplía.

Decisiones de producto:
Q5 doble permiso para LAN → malla (`-lan-ingress` en el router **y** regla de ACL) con SNAT; Q8 DNS
por el exit por defecto (`-exit-node-dns=false` lo apaga); Q10 persona desactivada en el IdP →
nodos desactivados con `idp_user_inactive` y tokens de login revocados, y un error temporal nunca
desactiva. Q21 (cambio de red en macOS) y Q22 (exit con wireguard-go sin relay) entran en M6. Los
ajustes que salieron de los spikes de F0 están marcados **[SPn]**.

## 1. Capacidades y compatibilidad

- `knownCapabilities` = `routes` (M5), `ipv6`, `lan_ingress`, `dns_forward` (M6). El agente M6 las
  manda siempre todas (`agent.Capabilities`) en `POST /v1/register` y en cada `PATCH /v1/self`; el
  control guarda las conocidas en ese orden y descarta las demás.
- El recorte por capacidad está centralizado en `stripForCaps(self, m)` (`nodes.go`, F0, congelado),
  que corre al final de `buildNetMap` sobre el mapa ya completo:
  - sin `lan_ingress`: fuera toda `Rule` con `src_lan`;
  - sin `ipv6`: fuera `network.ipv6`, `self.ip6`, `Peer.ip6`, `Peer.exit_node_v6`, todo prefijo IPv6
    de `allowed_ips`, `routes` y `Rule.dst` (una regla cuyo `dst` era solo IPv6 desaparece entera:
    sin `dst` significaría "a mí"), registros AAAA y PTR `ip6.arpa`;
  - sin `dns_forward`: fuera `Peer.dns_forwarder`, `dns.forward`, `dns.serve`;
  - sin `routes`: lo de M5 (`m4Peers`).
- Si no hay nada que quitar, el slice original se devuelve tal cual, así que un mapa sin contenido M6
  sale byte a byte igual. Contrato: un nodo M5.1 (`["routes"]`) recibe exactamente el mapa de M5.1
  (`TestM6ContractM51Map`, `TestM6StripForCaps`). Todos los campos M6 del mapa son `omitempty`.
- El gating es doble donde hace falta (IPv6, §6): el recorte del receptor no basta, porque el *peer*
  también tiene que tener la capacidad.

## 2. Relay en malla

### 2.1 Modo

- `mesh` si todas las instancias vivas (`seen_at` < 15 s) anuncian `relay_mesh` en
  `instances.capabilities`; si no, `leader` (exactamente M5: solo el líder sirve el relay y las demás
  le hacen proxy). Lo decide cada instancia en cada latido (`relayMeshHeartbeat`).
- Al pasar a `leader`, una instancia que no es líder cierra sus conexiones locales con
  `CloseShutdown`; el agente reconecta y cae en el proxy. Al pasar a `mesh` deja de proxyar las
  peticiones nuevas (las ya proxyadas siguen hasta que se cierran).
- `relay_mesh` se anuncia con `-relay-mesh` (encendido por defecto desde la integración de M6b;
  `-relay-mesh=false` vuelve a M5). Con SQLite o una sola instancia el modo es `mesh` trivial: sin
  enlaces, nada cambia. **[integración]** Una instancia solo pasa a `mesh` tras `2 × leaseRenew`
  (6 s) en el clúster (`meshSettle`), para haber visto el latido de todas antes de fiarse de "todas
  anuncian `relay_mesh`"; salir de `mesh` es inmediato. Sin clave maestra no hay malla.
- **[integración]** En modo `mesh`, perder el lease del líder no echa a los agentes de esa instancia
  (`kickRelay` solo actúa en modo `leader`).
- `GET /v1/server/relay` (admin-srv) da `{mode, instances: [{id, conns, links: [...]}]}` y
  `GET /v1/server/instances` gana `capabilities` y `relay: {conns, links}` (columnas
  `instances.capabilities` e `instances.relay`, que escribe cada latido).

### 2.2 Enlace entre instancias

- Una conexión por par de instancias vivas; marca quien tiene el `id` menor. `GET /v1/cluster/relay`
  a `instances.url` (`-cluster-url`), WebSocket con subprotocolo `relnet-cluster-relay.v1`.
- Auth en `Authorization: Relnet-Cluster <id>.<ts>.<nonce>.<mac>`:
  - `K = HMAC-SHA256(SecretKey, "relnet cluster v1")` (la clave maestra de `-secret-key-file`; todas
    las instancias la comparten, y `secret_key_fp` de `meta` ya detecta que no coincidan, así que no
    hace falta otra huella);
  - `ts` = segundos Unix en decimal; `nonce` = 16 bytes aleatorios en base64url sin relleno;
  - `mac = base64url(HMAC-SHA256(K, "GET /v1/cluster/relay|" + id + "|" + peer + "|" + ts + "|" + nonce))`,
    donde `peer` es el `id` de la instancia que recibe.
  - Se acepta solo con `|now - ts| ≤ 60 s`, nonce no visto (caché de 2 min), `peer` = el propio `id`
    e `id` presente y vivo en `instances`. Si no: 401 `cluster_unauthorized` **antes** de cualquier
    upgrade. En modo `leader`: 409 `relay_mode_leader`.
- `-cluster-url` con `http://` solo hacia IP privada o loopback; si no, `https://` (Q3).
- La ruta es `x-relnet-internal: true` en el OpenAPI y no admite ninguna credencial de cliente.

### 2.3 Tramas

Mismo framing que el relay (tipo u8 + longitud u16):
`HELLO{id, gen}`, `SNAPSHOT{gen, part, [key(32) + net(u64) + since(u64)]…}`, `ADD{key, net, since}`,
`DEL{key}`, `FWD{net, src(32), dst(32), pkt}`, `GONE{src, dst, reason}`, `PING`/`PONG`.

**[integración]** Valores (`internal/relaymesh/link.go`): `HELLO=1 {gen u64, id}`,
`SNAPSHOT=2 {gen u64, part u16, [key 32 + net u64 + since u64 (UnixNano)]…}`, `ADD=3`, `DEL=4`,
`FWD=5 {net u64, src 32, dst 32, pkt}`, `GONE=6 {src 32, dst 32, reason u8}`, `PING=7`/`PONG=8`
(8 bytes). Cada trama va en un mensaje binario WebSocket; enmascara quien marca. Nada antes de
`HELLO`; un `HELLO` con otro `id` que el autenticado cierra el enlace.

### 2.4 Reenvío

- La instancia de entrada hace lo de siempre (`c.sees(dst)`, límites por nodo y de instancia). Si
  `dst` no está conectado aquí, el `relay.Server` llama a `Options.Remote.Forward(src, dst, pkt)`; la
  malla mira la presencia y, si dice instancia I, manda `FWD` por el enlace con I.
- La instancia de salida entrega con `relay.Server.Deliver`, que comprueba que `dst` es local, de la
  misma red y que `d.sees(src)` con **su** caché de autorización; si no, `GONE` (limitado como
  `notice`).
- Un `FWD` recibido **nunca** sale por otro enlace (TTL 1, sin bucles).
- **[integración]** La instancia de salida solo entrega un `FWD` cuyo `src` su par anunció
  (presencia) en esa misma red; si no, se descarta y cuenta en `drops` (cada vuelta del escritor
  manda la presencia antes que los `FWD`).
- **[integración]** `Remote.Connected`/`Disconnected` se llaman con el lock del servidor cogido (así
  llegan en orden): un `Remote` no puede llamar al servidor desde ahí.
- **[integración]** `instances.relay` guarda también el detalle de los enlaces (`detail`), así que
  `GET /v1/server/relay` los da para todas las instancias (los de las demás, de su último latido).
- Cola de `FWD` por enlace: 4096 tramas; llena → se descarta y se cuenta (`LinkStats.Dropped`).

### 2.5 Presencia [SP2]

- Opción (a) del spike: la presencia viaja por los enlaces (snapshot al subir, deltas después), no
  por la base de datos. Cada instancia es la fuente de verdad de sus conexiones; enlace caído → se
  olvida toda la presencia de esa instancia.
- **[SP2]** Las tramas de presencia (`SNAPSHOT`, `ADD`, `DEL`) van por una cola propia del enlace que
  **nunca descarta** (si se llena, el enlace se cierra y se vuelve a abrir con snapshot); compartir la
  cola drop-tail de los `FWD` perdió 3388 deltas en la tormenta de 10 000 reconexiones.
- La misma clave en dos instancias: gana `since` mayor (empate: `id` mayor) y la otra cierra la suya
  con `CloseReplaced` (una conexión por nodo en todo el clúster, como en M3).
- Kick: el tema `kick:` del bus de M5 ya llega a todas las instancias; cada una echa a los suyos.

## 3. Router en macOS

- `routerStart` admite darwin con el backend userspace. Orden: filtro forward (engine, default deny)
  → reglas → `fwd.Up` (guarda `net.inet.ip.forwarding` y lo pone a 1; `pfctl -E` y guarda el token;
  carga `nat on <uplink> inet from <self>/32 to any -> (<uplink>)` y lo mismo para el resto de la
  malla en el anchor `com.apple/relnet`). `routerStop` al revés: vacía el anchor, `pfctl -X <token>`,
  restaura el sysctl.
- Estado en `/Library/Application Support/relnet/<if>/fwd.json` para limpiar tras un crash.
  **[integración]** Es `/Library/Application Support/relnet/fwd.json`, uno por Mac (el `utunN`
  cambia en cada arranque y solo hay un anchor): un solo router relnet por Mac. Si el dueño (pid)
  sigue vivo, `Up` falla; si murió, se deshace lo suyo antes de seguir.
- **[integración]** Orden real de `Up`: comprobaciones (root, Compartir Internet, `pf.conf`) →
  `fwd.json` → `pfctl -E` → anchor con NAT → `sysctl net.inet.ip.forwarding=1` (NAT antes que
  forwarding, como el masquerade de Linux antes de `ip_forward`); `Down` al revés. El filtro (engine)
  va antes y se quita después. Regla NAT `nat on <uplink> inet from 100.64.0.0/10 to any ->
  (<uplink>)`; una LAN en otra interfaz que no sea la de la ruta por defecto no se NATea (beta). Sin
  `-snat`, pf no se toca. IPv6 como router/exit en macOS: no (`fwd_darwin` rechaza `Config.IPv6`,
  `relnet up` rechaza rutas IPv6 y el exit no anuncia `::/0`). El aviso de "beta" y de que el Mac
  puede dormirse va solo al log.
- Si `/etc/pf.conf` no incluye `nat-anchor "com.apple/*"`, no arranca y lo dice (Q18). Si
  "Compartir Internet" está activo, se aborta.
- La uplink es la interfaz de la ruta por defecto, releída en cada latido del router y en cada cambio de
  red (`netmon`, §8).
- F0 parte `internal/fwd/fwd.go` en `fwd_linux.go` (F) y `fwd_darwin.go` (X); `fwd_other.go` falla.
  `fwd.ForwarderV2.UpWith(Config{Ifname, SNAT, IPv6, Uplink})` es la entrada M6; `Up` queda como en
  M5. En el agente, `osForwarder()` (`router_{linux,darwin,other}.go`) elige el de la plataforma.

## 4. LAN → malla

- El router anuncia `lan_ingress` (flag `-lan-ingress`, ⊆ rutas anunciadas; capacidad
  `lan_ingress`); si no: 422 `lan_ingress_not_advertised`. Se guarda en `node_routes.lan_ingress`.
  **[integración]** Es una marca por ruta anunciada: el control exige que cada prefijo de
  `lan_ingress` sea uno de `advertised_routes`; el agente manda las rutas que contienen sus
  prefijos de `-lan-ingress` y abre solo esos prefijos (`lanRulesOf` ignora un `src_lan` más ancho).
- La ACL acepta en `src` `host:<n>` o un CIDR que caiga entero dentro de un prefijo **aprobado,
  primario y con `lan_ingress`** de un router; si no, 422 `lan_src_unroutable` al validar. Si deja de
  cumplirse luego, la regla no produce nada y `acl validate` avisa. **[integración, decisión del
  coordinador]** El 422 queda solo para un origen fuera de toda ruta aprobada de la red (y que no
  estuviera ya en la ACL en vigor); dentro de una ruta aprobada que ahora nadie ofrece (router
  caído, no primario, sin `lan_ingress`) es un aviso `lan_src_unroutable` en `warnings` de `PUT` y
  `validate`, para poder editar la ACL durante un incidente. `dst` solo nodos (`*`, `tag:`,
  `node:`, `user:`, `group:`), nunca prefijos (Q20).
- Compute: el router R recibe en su vista del destino D `Out += Rule{SrcLAN: [P], Ports}` y D recibe
  en su vista de R `In += Rule{Ports}` (D ve la IP de malla de R: SNAT, Q6). R y D se ven.
- `access/check` acepta `from` = IP o `host:` de una LAN con `lan_ingress` y devuelve `via` = el
  router.
- **[integración]** Desviaciones de F: las reglas LAN van en la tabla del filtro `relnet_<if>`
  (kernel, antes de su `oifname <if> drop`, porque un `drop` en cualquier cadena base del hook es
  final) o en una tabla propia `inet relnet_lan_<if>` (userspace), siempre antes del masquerade;
  cada paquete del flujo se comprueba contra los sets (no solo `ct state new`), así que revocar o
  caducar corta el flujo aun sin agente; masquerade solo de `ip saddr @lan_src`; solo TCP y UDP.
- **[SP4]** Filtro Linux, igual en los dos backends (el engine userspace ve src = router tras el NAT,
  H8, así que el filtro va en nft `forward`, no en el engine): en la tabla de `fwd`,
  `meta l4proto {tcp, udp} ip saddr . ip daddr . th dport @lan_port accept` (y `@lan_all` sin puertos;
  elementos con el timeout de la regla; las respuestas pasan por `ct direction reply`: cada paquete
  de ida se comprueba contra los sets, no solo el primero, ver la nota de integración de arriba) antes del `oifname <if> ip saddr != <self> masquerade` (a la IP de
  malla). Todo lo demás LAN → malla, como M5: solo respuestas.
- **[SP4]** Revocar una regla borra también los flujos abiertos: `conntrack -D -s <P> -d <D>` (sin eso
  la conexión establecida sigue).
- macOS: `-lan-ingress` → error (Q19).

## 5. DNS

### 5.1 Reenviador

- Lo corre un agente con `dns_forward` que es router o exit, en el mismo socket que el resolver de M4
  (`<ip de malla>:53`, UDP y TCP).
- Acepta de un peer solo lo que el filtro deja pasar: Compute añade a cada derechohabiente
  `In += Rule{Ports: [53], Source: "dns"}` en la vista del reenviador. **[integración]** Lo añade el
  control (`netmapDNSForward`), no Compute, que no conoce los upstreams; `Rule.source` gana `dns` en
  el OpenAPI. Y solo consultas de sus
  dominios `serve` (router) o de cualquiera (exit con `exit_dns`).
- Upstreams: los de `serve` (split DNS) o los del sistema del exit; `-exit-node-dns-upstream` los
  cambia (Q26).
- **[SP6]** Los del sistema se leen por enlace de systemd-resolved (no el stub 127.0.0.53, que
  puede reenviar a relnet), quitando los enlaces `relnet*`, toda IP de `100.64.0.0/10` y
  `127.0.0.53`; sin resolved, `/etc/resolv.conf`; en macOS `scutil --dns`.
- **[SP6]** Anti-bucle: singleflight por pregunta (nombre + tipo + clase); una pregunta que vuelve
  mientras se reenvía la misma se contesta SERVFAIL. **[integración]** La pregunta repetida espera al
  intercambio en vuelo; en un bucle ese intercambio acaba por timeout y las dos reciben SERVFAIL (un
  rebote, sin amplificación), y dos aplicaciones que preguntan lo mismo a la vez no se rompen. El ID de la consulta no sirve para esto (lo
  cambia cada salto). Nunca reenvía a una IP de la malla ni a sí mismo.
- IDs aleatorios hacia el upstream; respuesta UDP > 1232 B → TC (el cliente repite por TCP); EDNS0 se
  pasa tal cual; límite 200 consultas/s por origen.

### 5.2 Split DNS

- `upstreams: [{domain: "corp.example.com", servers: ["10.0.0.53"]}]` por red (`PUT .../dns`;
  ≤ 32 dominios, ≤ 4 servidores; nunca el sufijo de la malla ni `.`; 422 `dns_upstream_invalid`).
  Columna `networks.dns_upstreams`.
- Para cada servidor, el router es el primario del prefijo aprobado más específico que lo contiene;
  un nodo tiene derecho si la ACL le deja llegar a `servidor:53` (Q7).
- Su mapa lleva `dns.forward: [{domain, via: [IP de malla del router]}]`; el agente añade el dominio
  como dominio de ruta del sistema hacia su resolver (resolved `~corp.example.com`, macOS
  `/etc/resolver/corp.example.com`) y su resolver lo reenvía a `via:53` por la malla (socket **sin**
  Bypass). El router recibe `dns.serve: [{domain, servers}]`.

### 5.3 DNS por el exit [SP5]

- `Peer.dns_forwarder = true` en el exit si la red tiene `exit_dns` (`networks.dns_exit`, def. true)
  y el exit tiene `dns_forward`.
- Al usar ese exit (y sin `-exit-node-dns=false`, Q8) el agente pone su resolver como resolver por
  defecto (`dnscfg.Settings.Default`) y reenvía al exit todo lo que no es `.mesh` ni split.
- **[SP5]** Linux: `resolvectl dns <if> <ip>` + `resolvectl domain <if> '~.'` +
  `resolvectl default-route <if> yes` no deja salir ninguna consulta por la interfaz física (0 de 100
  nombres aleatorios); `revert` lo deja como estaba. macOS (**cierre de M6, Mac real, macOS 26**):
  la clave `State:/Network/Service/relnetexit-<if>/DNS` (`ServerAddresses`, sin
  `SupplementalMatchDomains`) solo es el resolver por defecto porque el exit hace de ese mismo servicio
  el primario de configd (`relnetexit-<if>/IPv4` con `OverridePrimary`, ver PROTOCOL-M5 "Cliente"); sin
  eso ninguna variante de clave dinámica lo consigue (casos A-D de `spike-dns-exit-macos.sh`). Y el
  sistema apunta al **gemelo en loopback** del resolver (`127.0.0.1:53`, o un puerto libre): con la utun
  como primaria, las consultas de mDNSResponder a la IP de malla propia entran en la utun en vez de
  entregarse en local (472 paquetes, 0 respuestas); en loopback, 20/20. Vale para `/etc/resolver`
  (`.mesh`, split DNS), los nombres cortos y el DNS por el exit. `check-exit-macos.sh` lo comprueba.
- Si el exit desaparece: vuelve el DNS del sistema (con `-exit-node-strict`: SERVFAIL).
- `relnet status` enseña `dns: via exit <name>` (`StatusDNS.ExitVia`) y las zonas `forward`.

## 6. Refresco de grupos del IdP

### 6.1 Tokens

- Con `-oidc-groups-refresh D` (def. `1h`; `0` = apagado, como M5) el control pide `offline_access`
  (o, para Google, `-oidc-auth-param access_type=offline -oidc-auth-param prompt=consent`) y guarda
  el refresh token de cada login de admin, alta por URL y reauth en `users.idp_refresh`, sellado con
  la clave maestra (AAD `user:<pk>`). Nunca en logs, eventos ni API (`oidc.Tokens.String` lo oculta).
- Hook: `sso_glue.go` llama `s.storeRefreshToken(ctx, tx, ch, userPK, tok)` tras el login (vacío si
  el IdP no dio refresh token) y `userGroupsSeen` recibe `source` (`login` | `refresh`).

### 6.2 Barrido

- El líder corre `sweepGroups` cada minuto (`runGroupsRefresh` en `sweep.go`, un `leader(...)` propio
  de `Run`, no dentro de `Sweep`): usuarios con `idp_refresh_due_at <= now`, ≤ 50 por vuelta,
  ≤ 5 peticiones/s al IdP, jitter ±10 %.
- `grant_type=refresh_token` (`oidc.Refresher.Refresh`). **[SP9]** El id_token de la respuesta, si
  viene, se verifica como en el login **salvo el `nonce`** (no lo lleva), con el mismo `iss`, `aud` y
  `sub`; si no viene (Keycloak sin `scope=openid` en el refresh, algunos proveedores), los grupos
  salen de userinfo. `sub` distinto → error y se borra el token. El refresh token rotado se guarda; si la respuesta no trae refresh token (Google, Okta web), se conserva el anterior.
- **[SP9]** Si el claim de grupos **falta** en la respuesta pero se vio en el login, cuenta como
  `[]` (Keycloak no manda el claim vacío al quitar el último grupo). Si nunca se vio, "sin
  información" como en M5.
- **[SP9]** Entra: si el id_token del refresh no verifica (firma o `aud` de otra versión de la app),
  es un error **temporal**, no `invalid_grant`.
- Resultado → `userGroupsSeen(source=refresh)`: mismo camino que M5/M5.1 (bump, `user.updated` con
  `source`, desactivar sin confirmar al perder la membresía, `idp_group_removed`).
- `POST /v1/users/{id}/refresh` (admin-srv) hace lo mismo ya: 409 `no_refresh_token`, 502
  `idp_unavailable`, **[integración]** 503 `db_busy` si otro refresco de esa persona está en vuelo
  (`idp_refresh_due_at` negativo = reclamado hasta `-due_at`, 10 min: nunca se canjea el mismo token
  dos veces a la vez).
- **[integración]** El barrido va con el reloj del dominio y no arranca sin refresco. El refresco no
  cambia el email ni el nombre (solo grupos). Errores en el contrato: `oidc.ErrInvalidGrant`,
  `oidc.ErrSubjectMismatch` (se borra el token, no se desactiva a nadie) y `oidc.ErrRefresh`
  (temporal; `401 invalid_client` también es temporal).

### 6.3 Fallos

- `invalid_grant` (`oidc.ErrInvalidGrant`) → persona inactiva en el IdP: grupos = `[]`, token borrado,
  nodos desactivados donde deje de ser miembro con motivo `idp_user_inactive` (`by: idp`) y sus
  tokens de `relnet login` revocados (Q10, Q24). **[SP9]** Keycloak devuelve `invalid_grant` al
  deshabilitar al usuario; el logout de admin **no** invalida un token offline.
- Errores temporales (red, 5xx, 429, verificación fallida): nada cambia; reintento con espera
  5 min → 6 h; `user.groups_refresh_failed` como mucho una vez al día; `users.idp_refresh_failures` y
  `idp_refresh_error` lo cuentan (`User.refresh`).
- Con `-oidc-groups-max-stale D` (def. apagado) los temporales se tratan como `invalid_grant` pasado
  ese tiempo sin éxito (Q23).
- Fencing: la escritura lleva la época del líder (como los primarios).

## 7. IPv6

- `meta.ula48`: /48 RFC 4193 aleatorio escrito al abrir una base v8 (`ensureMeta`, `INSERT … ON
  CONFLICT DO NOTHING`, así que N instancias a la vez coinciden); nunca solapa
  `fd52:4c4e:6574::/48`; `relnet control migrate` lo copia (la base de destino borra el suyo antes de
  copiar). **[SP8]** 10⁵ sorteos sin solape.
- Red con `ipv6` (`PATCH /v1/networks/{n}` `{ipv6: true}`, admin-srv): `networks.ip6_subnet`
  (16 bits libres, aleatorio) → `/64`; `Network.ipv6 = {enabled, prefix}`. Nodo:
  `ip6 = /64 + ::<IPv4 de malla>` (p. ej. `fd8a:1b2c:3d4e:7::6440:5`) en `nodes.ip6` (Q11).
  **[SP8]** El mapeo es inyectivo dentro de la /10. Apagarlo quita `ip6` de todos los mapas (la
  columna se conserva para volver a encender con las mismas direcciones).
- Gating doble: un `ip6` sale en el mapa solo si la red tiene `ipv6`, el nodo de ese `ip6` tiene la
  capacidad `ipv6` y quien recibe el mapa también (si no, ese par solo se habla por IPv4).
- `allowed_ips += ip6/128`; la misma regla vale para las dos direcciones del peer (el agente duplica
  las `filter.Rule` por familia: `filter.DualStack`, `SetSelf(Self{V4, V6})`). **[integración]**
  `reconcile` llama `SetSelf` con la IPv6 propia cuando el filtro es `DualStack` (con `Set` la
  perdía hasta el siguiente mapa); el primer mapa da también `DataplaneConfig.Self6`. ICMPv6 echo como ICMP;
  ICMPv6 PTB y dest-unreach siempre como `related`.
- **[SP7]** Kernel WireGuard: `/128` en el peer y una sola tabla nft `inet` para v4 y v6; hay que
  **quitar el drop de IPv6** que M5 ponía en la interfaz. PMTU por ICMPv6 PTB funciona (1400 B con
  1280 en medio).
- Rutas IPv6: hasta 64 prefijos en total; prohibidos el ULA de la malla, `fd52:4c4e:6574::/48`,
  `::1`, `fe80::/10`, `ff00::/8`, `::ffff:0:0/96`. `::/0` = exit IPv6 (`-advertise-exit-node` lo
  anuncia si el exit tiene IPv6 global y la capacidad). Cliente: `Peer.exit_node_v6` → `::/0` en ese
  peer (ya no se descarta, H18). **[integración]** El exit (Linux) anuncia `::/0` solo si el host
  tiene una IPv6 global (fuera de ULA), decidido una vez por arranque (`Deps.HostIPv6`), y lo retira
  si el control responde 422 (control M5.1); nunca en macOS. NAT66 siempre que hay IPv6 (también con
  `-snat=false`).
- Exit Linux: `net.ipv6.conf.all.forwarding=1` y **[SP7]** `accept_ra=2` en la uplink (con `1` se
  pierden la ruta por defecto y la dirección SLAAC a los ~25 s de activar el forwarding), ambos
  restaurados al parar; NAT66 por `masquerade` en la tabla de `fwd` (Q27).
- `internet` v6 = todo salvo ULA (`fc00::/7`), link-local, multicast, `::1`, documentación y la IP del
  control.
- DNS: AAAA de self y peers visibles con `ip6`, PTR `ip6.arpa`; tags y hosts IPv6 igual que A.
- **[SP8]** Con AAAA presente y el camino IPv6 bloqueado por la ACL, glibc/curl y Go caen a IPv4 en
  < 1 s (Happy Eyeballs); como la ACL vale igual para las dos familias, eso solo pasa con un nodo sin
  la capacidad (Q29).

## 8. Agente

- Flags nuevos de `relnet up`: `-lan-ingress <cidr,...>` (F), `-exit-node-dns` (def. true) y
  `-exit-node-dns-upstream <ip,...>` (D); `-advertise-routes` acepta IPv6 (Linux).
- **[integración]** `Deps` gana `DNSDial dns.DialFunc` (cómo llega el reenviador a sus upstreams;
  nil = el `agent.DNSDial` del paquete o los sockets del sistema, nunca Bypass) y `HostIPv6 func()
  bool`. `StatusRoutes` gana `exit_node_v6` y `lan_ingress` sale relleno.
- Hooks de `onMap` (en este orden, tras las rutas de M5): `ipv6OnMap`, `lanIngressOnMap`,
  `dnsForwardOnMap`. Tras publicar el estado: `rebindStart`.
- Cambio de red (Q21, X): `netmon.Watch(ctx, changed)` avisa de cambios de la ruta por defecto
  (`RTM_ADD/DELETE` en macOS); `rebindStart` reata pathbind (`Bind.Rebind`), el relay y el cliente
  HTTP, y recarga el anchor de pf (§3). Pendiente del spike manual SP11.
- Exit con wireguard-go sin relay (Q22, X) **[SP12]**: con cero relays en el mapa, `exitTraversal`
  devuelve un `pathbind.Config` sin `Relay` (válido: solo UDP, marcable); caudal 0,99–1,02× el del
  bind por defecto y el hook `Listen` se sigue llamando (Bypass aplicable).
- `Status` gana `ip6`, `routes.lan_ingress`, `dns.exit_via` y `dns.forward`.

## 9. CLI

- `nodes rm` y `network rm` borran por la API existente tras confirmar; `nodes rm` enseña nombre,
  dueño, IP y si es primario de rutas o exit en uso (el relevo es inmediato, como `-leave`);
  `network rm` enseña recuentos y pide escribir el nombre (Q14).
- `authkey list|get|revoke|rotate` (K, `rotate` usa `POST .../auth-keys/{id}/rotate`), `token
  list|create|revoke` (K; `create` imprime el secreto una vez), `users refresh <id>` (G),
  `server relay` (M), `dns upstream add|rm` (D), `network update -ipv6 on|off` (V).
- Control: `-oidc-groups-refresh`, `-oidc-groups-max-stale`, `-oidc-auth-param K=V` (repetible),
  `-relay-mesh` (encendido por defecto).
- En F0 todos estos comandos existían y salían con "not implemented yet (M6)" (`notYetM6`); tras la
  integración no queda ninguno.
- **[integración]** `POST .../auth-keys/{id}/rotate` sin `grace` deja la vieja inválida al momento
  (0 por defecto); una key ya rotada no se puede rotar (409): se rota su sucesora. `token create` y
  `token revoke` emiten `api_token.created`/`api_token.revoked` (sin secreto).

## 10. Quién hace qué (hooks congelados)

| Hook (firma en `server.go` / `run.go`) | Fichero | Stream |
|---|---|---|
| `initRelayMesh`, `relayRemote`, `relayMode`, `relayMeshHeartbeat`, `relayLinksUp`, `relayLinkStats`, `clusterRelayHandler`, `relayStatus` | `internal/control/relaymesh_glue.go` | M |
| `relaymesh.New`, enlaces, presencia | `internal/relaymesh/{mesh,link,presence}.go` | M |
| `storeRefreshToken`, `sweepGroups` | `internal/control/groups_refresh_glue.go` | G |
| `refreshUserGroups` | `internal/control/users.go` | G |
| `oidc.Refresher` (`ExchangeTokens`, `Refresh`) | `internal/oidc/refresh.go` | G |
| `allocateIP6`, `networkIPv6`, `networkIP6Prefix`, `policyIPv6`, `netmapIPv6` | `internal/control/ipv6_glue.go` | V |
| `lanIngressAdvertised`, `policyLANIngress`, `netmapLANIngress` | `internal/control/lan_glue.go` | A |
| `policy.Compute` (IPv6, `SrcLAN`, derechos DNS), `ComputeDNS` | `internal/policy/compute.go` | A |
| `netmapDNS`, `policyDNS`, `netmapDNSForward`, `getDNS`/`putDNS` (`upstreams`, `exit_dns`) | `internal/control/dns_glue.go` | D |
| `dns.NewServerWith`, `SetForwarding` | `internal/dns/forward.go` | D |
| `rotateAuthKey` | `internal/control/authkeys_rotate.go` | K |
| `ipv6OnMap` | `internal/agent/ipv6_glue.go` | V |
| `lanIngressOnMap`, `routerStart` en darwin | `internal/agent/router_glue.go` | F / X |
| `filter.NewLANIngress` | `internal/filter/lan.go` | F |
| `fwd` Linux (`UpWith`: IPv6, LAN) | `internal/fwd/fwd_linux.go` | F |
| `fwd` macOS | `internal/fwd/fwd_darwin.go` | X |
| `osForwarder` | `internal/agent/router_{linux,darwin,other}.go` | F / X |
| `dnsForwardOnMap` | `internal/agent/dns_glue.go` | D |
| `rebindStart`, `exitTraversal` | `internal/agent/rebind_glue.go` | X |
| `netmon.Watch` | `internal/netmon/netmon_darwin.go` | X |
| `pathbind.Bind.Rebind` | `internal/pathbind/rebind.go` | X |
| `netcfg` `SetAddr6`, `SetExitWith` | `internal/netcfg/v6.go` | V |
| `stripForCaps` | `internal/control/nodes.go` | F0 (congelado) |

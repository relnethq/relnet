# Seguridad de M6

Qué cambia en el modelo de amenazas con M6 y qué defiende cada pieza. El resumen está en el README
("Modelo de amenazas (M6)"); el protocolo, en [PROTOCOL-M6.md](PROTOCOL-M6.md); la operación del
relay en malla, en [OPERATIONS-HA.md](OPERATIONS-HA.md). Lo de [SECURITY-M5.md](SECURITY-M5.md) sigue
en vigor salvo donde esto lo amplía.

## 1. Filas nuevas del modelo de amenazas

Una fila, una defensa y los tests que la sostienen.

| Amenaza | Defensa | Tests |
|---|---|---|
| Alguien en la red interna se hace pasar por una instancia y mete paquetes en el relay | Enlace `GET /v1/cluster/relay` autenticado con `K = HMAC(clave maestra, "relnet cluster v1")`: firma con ventana de ±60 s, nonce de un solo uso (caché de 2 min), el `peer` firmado es quien recibe y el `id` tiene que estar vivo en `instances`; 401 antes de cualquier upgrade. `-cluster-url` con `http://` solo hacia loopback o IP privada (RFC 1918/ULA; `100.64/10` no cuenta), comprobado con la dirección real al conectar; los enlaces nunca usan el proxy del entorno | `TestM6Red_M_ClusterAuth`, `TestMESH_AuthVerify`, `TestMESH_AcceptNeedsUpgrade`, `TestMESH_PrivateOnlyOverHTTP` |
| Una instancia comprometida inyecta tráfico con `src` falso | Fuera de alcance (tiene la base y la clave maestra, como en M5). Aun así la instancia de salida solo entrega si **su** caché de autorización dice que el destino ve al origen (`d.sees(src)`), si el origen está anunciado por ese enlace en esa red, y un `FWD` recibido nunca sale por otro enlace (TTL 1) | `TestMESH_DeliverAuthorizesAtExit`, `TestMESH_ExitAuthorizesAgainAndGone`, `TestMESH_FWDTTL1AndSourceChecked`, `TestM6Red_M_FWDNeverForwarded`, `TestSpikeSP1NoMisdelivery` |
| Un router anuncia `lan_ingress` para colar tráfico como si fuera de la LAN | Doble opt-in: el dueño del router lo ofrece (`-lan-ingress`, capacidad `lan_ingress`, prefijo dentro de una ruta anunciada) **y** la ACL nombra el origen (`host:`/CIDR dentro de una ruta aprobada). El destino ve la IP de malla del router (SNAT): auditable. Destinos solo nodos (Q20), solo TCP/UDP. El router solo abre sus propios prefijos aunque el mapa traiga uno más ancho | `TestM6Red_A_LANIngressNotAdvertised`, `TestM6Red_A_LANSourceRule`, `TestACL6_LANSourceUnroutable`, `TestACL6_LANNeedsCapability`, `TestACL6_LANFollowsPrimary`, `TestFW6_LANIngressAgent`, `TestFW6_LANRulesOf`, `TestFW6_LANKernelTable`, `TestPrivilegedLANIngress` |
| Un equipo de la LAN falsifica su IP de origen para usar la regla de otro | La LAN es frontera de confianza (documentado): relnet no puede saber quién es quién dentro de una LAN sin agente. Recomendación: `host:` de equipos con IP fija, puertos mínimos y, donde importe, filtrado anti-spoofing en el switch | doc |
| Split DNS: un router responde lo que quiere para `corp.example.com` | Solo dominios que configura el admin (`relnet dns upstream`), nunca el sufijo de la malla, algo por debajo o que lo contenga, ni `.`; servidores nunca en la malla, loopback ni link-local. El router es el primario del prefijo aprobado más específico que contiene al servidor (como el tráfico, que ya pasaba por él). Solo reciben `dns.forward` los nodos a los que la ACL deja llegar a `servidor:53` | `TestDNS6_SplitDNSRights`, `TestDNS6_UpstreamsValidation`, `TestM6Red_D_ForwardNeedsPort53`, `TestACL6_ComputeDNS`, `TestDNSFwd_PeerPolicy`, `TestDNSFwd_NeverForwardsIntoTheMesh` |
| Exit DNS: el exit ve todas las consultas | Como el tráfico, que ya veía (documentado). Opt-out por cliente (`-exit-node-dns=false`) y por red (`exit_dns: false`). El reenviador solo atiende a peers con la regla `source: dns` hacia su puerto 53, limita 200 consultas/s por origen, nunca reenvía a la malla y corta bucles (singleflight) | doc; `TestDNS6_ExitDNS`, `TestDNS6_ExitNodeDNSOff`, `TestDNSFwd_PeerRateLimit`, `TestDNSFwd_NoLoop` |
| Fuga de DNS por la interfaz física con exit | resolved `~.` + `default-route` en la interfaz de relnet; macOS: la utun es el servicio primario de configd y su clave DNS apunta al gemelo del resolver en `127.0.0.1` (las consultas a la IP de malla propia entrarían en la utun). Al perder el exit vuelve el DNS del sistema, o SERVFAIL con `-exit-node-strict` | `TestDNSFwd_ClientSplitAndDefault`, `TestDNSFwd_ClientRefusedAndStrict`, `TestDNS6_ExitGoneStrict`, `TestPrivilegedResolvedDefault` (Docker); macOS: `scripts/check-exit-macos.sh` (manual, 0 FAIL en un Mac real, 2026-12-14) |
| Refresh token robado de la base | Sellado con la clave maestra (que no está en la base), AAD `user:<pk>`; nunca en logs, eventos ni API | `TestGRF_RefreshTokenNeverLeaks`, `TestSecretNotInDBPlaintext` |
| Refresh token reutilizado tras borrar al usuario | Se borra con el usuario y al recibir `invalid_grant`; una respuesta con otro `sub` lo descarta sin desactivar a nadie; un token sellado con otra clave maestra se borra | `TestGRF_InvalidGrantMakesInactive`, `TestGRF_RefreshInvalidGrantAndTemporary`, `TestM6Red_G_InvalidGrantInactive` |
| Grupo cambiado en el IdP tarda en aplicarse | ≤ `-oidc-groups-refresh` (1 h, jitter ±10 %) o `relnet users refresh` al momento; perder la membresía desactiva los nodos (`idp_group_removed`), la baja en el IdP (`invalid_grant`) también y revoca los tokens de `relnet login` (`idp_user_inactive`); salir del grupo de `-oidc-admin` revoca los tokens de login. Un IdP caído nunca desactiva a nadie (salvo `-oidc-groups-max-stale`) | `TestM6Red_G_RefreshGroupRemoved`, `TestGRF_SweepRefreshesDueUsers`, `TestGRF_TransientNeverDisables`, `TestGRF_MaxStale`, `TestGRF_AdminLeavesGroupLosesLoginToken`, `TestGRF_OneRefreshPerUser`, `TestM6aGroupsRefreshSweep` |
| IPv6 dentro de la malla usado para saltarse una regla solo-IPv4 | No existe "regla solo-IPv4" entre nodos: una regla vale para las dos direcciones del peer (el agente la duplica por familia); `hosts`/CIDR son de una familia explícita. Default deny IPv6 en todos los caminos (entrada, reenvío, exit); antes de M6 todo IPv6 se tiraba. Gating doble: sin la capacidad `ipv6` en los dos lados no hay `ip6` | `TestV6_TranslateRulesPerFamily`, `TestACL6_ComputeTable`, `TestFW6_EngineInboundTable`, `TestFW6_EngineForward`, `TestFW6_EngineNoIPv6Self`, `TestFW6_NFTDualStackGolden`, `TestM6Red_V_IPv6Map`, `TestPrivilegedIPv6` |
| El ULA de la malla choca con pathbind o con una LAN | /48 aleatorio por instalación que nunca solapa `fd52:4c4e:6574::/48`; rutas y `hosts` que solapan el ULA de la malla se rechazan; aviso en el log del agente si solapa una red conectada | `TestSpikeSP8ULANeverOverlapsPathbind`, `TestACL6_AdvertiseIPv6`, `TestV6_AgentWarnsOverlap` |
| pf/sysctl de macOS quedan abiertos tras un crash | Solo el anchor `com.apple/relnet` (nunca `/etc/pf.conf`), token de `pfctl -E`/`-X`, estado en `/Library/Application Support/relnet/fwd.json` (dueño por pid) y limpieza al siguiente arranque o `relnet down`; no arranca con "Compartir Internet" ni con un pf sin el anchor de Apple | `TestMAC_CrashRecovery`, `TestMAC_LiveOwnerRefused`, `TestMAC_UpRollback`, `TestMAC_RefusesManagedPFAndSharing`, `TestMAC_ForwarderGolden`; Mac real: `scripts/check-router-macos.sh` (manual) |
| El exit pierde su IPv6 al activar forwarding (`accept_ra`) | `accept_ra=2` en la uplink mientras reenvía, restaurado al parar | `TestFW6_ForwarderGolden`, `TestFW6_ForwarderCrashRecovery`, `TestPrivilegedIPv6` |
| Token de API listado expone secretos | `list` nunca devuelve el secreto (ni hashes); solo `create` y una vez; `api_token.created`/`revoked` sin secreto | `TestCLI_Token`, `TestCLI_APITokenEvents`, `TestEventsNeverContainSecrets` |
| Borrado por error desde la CLI | Resumen antes de borrar, y/N para nodos, escribir el nombre para redes, `-yes` explícito; sin terminal y sin `-yes`, error con el resumen | `TestCLI_Confirm`, `TestCLI_NodesRm`, `TestCLI_NetworkRm` |

## 2. Relay en malla

- **Los límites de ritmo son por instancia** (Q28): con N instancias en malla caben hasta N ×
  `-relay-max-rate`. El ritmo se cobra en la instancia de entrada; la de salida solo tiene la cola
  del destino.
- **Una conexión por nodo en todo el clúster**: la misma clave en dos instancias se resuelve por
  `since` (empate: `id` mayor) y la otra cierra la suya con `CloseReplaced`.
- **Presencia fuera de la base**: viaja por los enlaces (snapshot + deltas, cola que nunca descarta);
  un enlace caído olvida toda la presencia de esa instancia, así que un paquete nunca va a una
  instancia que ya no tiene al destino.
- **Modo mixto** (rolling upgrade): mientras quede una instancia viva sin `relay_mesh`, todas se
  comportan exactamente como M5 (solo el líder sirve el relay); `GET /v1/cluster/relay` responde 409
  `relay_mode_leader`.

## 3. Router y exit en macOS (beta)

- Cliente de exit node (cierre de M6): la utun pasa a ser el servicio primario de configd mientras se
  usa el exit (`relnetexit-<if>/IPv4`, `OverridePrimary`). Si el agente muere, la clave apunta a una
  utun que ya no existe (configd la ignora) y se borra en el siguiente encendido del exit. El resolver
  del agente escucha también en `127.0.0.1` (acepta solo loopback y la IP de malla propia, Q11).

- Solo IPv4: `relnet up` rechaza rutas IPv6 en macOS y el exit no anuncia `::/0` (no hay NAT66 en pf
  aquí). LAN → malla no existe en macOS (Q19).
- El NAT sale solo por la interfaz de la ruta por defecto (releída en cada latido y en cada cambio de
  red): una ruta anunciada hacia una LAN de otra interfaz no se NATea (limitación de la beta).
- Un solo router relnet por Mac (un anchor, un `fwd.json`).
- El aviso de que el Mac puede dormirse va solo al log al arrancar el router.

## 4. Cambios de comportamiento a conocer

- **`lan_src_unroutable`**: un origen LAN dentro de una ruta aprobada que ahora no ofrece ningún router
  (router caído, no primario, sin `lan_ingress`) es un **aviso** (`warnings` de `PUT`/`validate`), no
  un error, para poder editar la ACL en un incidente; la regla no deja pasar nada mientras tanto. Un
  origen fuera de toda ruta aprobada sigue siendo 422.
- **Rotar una auth key** sin `grace` la invalida al momento (por defecto 0).
- **IPv6 "Internet"** excluye ULA, link-local, multicast, loopback, IPv4-mapped y documentación
  (`2001:db8::/32`). Auditoría A5: también el NAT64 de uso local (`64:ff9b:1::/48`) y 6to4
  (`2002::/16`); en el NAT64 conocido (`64:ff9b::/96`) solo es Internet lo que lo es en IPv4 (no
  RFC 1918 sin `-exit-node-allow-lan`, ni link-local, ni la malla, ni la IP del control). Auditoría
  A4: el engine userspace tira todo IPv6 con origen o destino IPv4-mapped, como nft.
- **Exit IPv6 automático**: un exit Linux con IPv6 global anuncia `::/0` con `-advertise-exit-node`
  (en redes con IPv6 y con la capacidad; si el control es M5.1 y lo rechaza, se retira solo).

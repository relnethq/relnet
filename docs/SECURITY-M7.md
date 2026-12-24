# Seguridad de M7

Qué cambia en el modelo de amenazas con M7 y qué defiende cada pieza. El resumen está en el README
("Modelo de amenazas (M7)"); el protocolo, en [PROTOCOL-M7.md](PROTOCOL-M7.md); la comprobación de
release en el líder, en [OPERATIONS-HA.md](OPERATIONS-HA.md). Lo de [SECURITY-M6.md](SECURITY-M6.md)
sigue en vigor salvo donde esto lo amplía.

## 1. Filas nuevas del modelo de amenazas

Una fila, una defensa y los tests que la sostienen.

| Amenaza | Defensa | Tests |
|---|---|---|
| Un equipo de la oficina A falsifica su IP para usar la regla de otro (también site-to-site) | La LAN es frontera de confianza, como en M6: relnet no sabe quién es quién dentro de una LAN sin agente. Recomendación: `host:` de equipos con IP fija, puertos mínimos y anti-spoofing en el switch donde importe | doc |
| Un router anuncia la LAN de otra oficina para recibir su tráfico | Las rutas las aprueba un admin o `auto_approvers`; una regla site-to-site solo va hacia el router **primario** aprobado de la ruta que contiene el destino, y el origen tiene que estar en una ruta aprobada, primaria y con `lan_ingress` de **otro** router (R1 ≠ R2). Las reglas siguen al primario en un relevo | `TestM7Red_A_SiteToSiteRule`, `TestACL7_SiteDestinations`, `TestSITE_ACLSiteDestinationRegime`, `TestSITE_ComputeTable`, `TestSITE_NextChangeOnFailover`, `TestSITE_MapsSiteToSite` |
| Site-to-site abre más de lo pedido (toda la oficina B a toda la A) | Doble opt-in de M6 (`-lan-ingress` en R1 + regla), un sentido por regla (las respuestas vuelven por conntrack, las conexiones nuevas solo desde `src`), puertos de la regla, default deny en R1 y R2; oficinas solapadas → `422 lan_overlap` | `TestM7Red_A_LANOverlap`, `TestACL7_LANOverlaps`, `TestSITE_ACLLANOverlap`, `TestACL7_CompileSite`, `TestACL7_RunTestsSite`, `TestM7bSiteMasquerade` (b1 → a1 y :22 bloqueados), `TestPrivilegedM7`, demo `site` |
| Un router hace de tránsito (malla → malla, LAN B → LAN A sin regla) | `iifname <if> oifname <if> drop` como primera regla del forward de todo router (kernel; en userspace también en la tabla de sitio); nada LAN → malla sin `@lan_*`; malla → LAN con origen LAN solo con regla de sitio (`filter.Site`) | `TestSRC_SiteKernelTable`, `TestSRC_SiteOwnTableGolden`, `TestSRC_CheckSiteRules`, `TestSRC_EngineSite`, `TestPrivilegedM7` (SP1 negativo), demo `site` |
| Un nodo de la malla inyecta paquetes con origen `10.1.0.x` hacia la oficina B o hacia otro nodo | Cryptokey routing: solo R1 lleva `P1` en sus AllowedIPs (como `return_routes`/`site_routes`, nunca encima de otra ruta ni de otro peer: dos peers con el mismo prefijo → ninguno, Q33); el filtro liga `SrcPrefix` al peer (`Rule.Src`) y solo acepta con `KeepSrc` | `TestSRC_ReturnRouteTwoPeers`, `TestSRC_ReturnRouteOverConnected`, `TestSRC_EngineLANSource`, `TestSRC_NFTLANSourceGolden`, `TestM7Red_A_KeepSrcNeedsAll`, `TestPrivilegedM7` (SP2: 0 aceptados de un peer que no es R1) |
| La IP real filtra la topología interna (IPs de la oficina en los logs de la malla) | Opt-in del dueño del router (`-snat-subnet-routes=false`); por defecto disfraz. Un destino sin `lan_src` (agente M6) sigue viendo la IP del router | doc; `TestSITE_NoLANSrcIsM6`, `TestM7ContractM6Map`, `TestM7bLANSrc` |
| IP real sin ruta de vuelta: "no funciona" sin pista, o el flujo sale por otro sitio | Disfraz por defecto; `relnet routes check-return` y aviso al arrancar con la receta; una ruta de vuelta nunca encima de una red conectada ni de otro peer: si choca no se instala, `status` lo dice y el flujo falla cerrado | `TestSRC_CheckReturnReport`, `TestSRC_ReturnCheckAtStart`, `TestSRC_ReturnStatusAndLog`, `TestSRC_ReturnRouteOverConnected`, demo `realip` |
| `-snat=false` de M5 dejaba sin NAT al exit; con IP real el exit deja de dar Internet | El exit **siempre** disfraza: masquerade partido `ip daddr != @routes` (exit) / `ip daddr @routes` (rutas, solo con `snat_routes`) | `TestSRC_ExitAlwaysMasquerades`, `TestSRC_ExitKeepsMasquerade`, `TestSRC_ForwarderSplitMasqueradeGolden`, `TestM7bExitKeepsNAT`, demo `exit` |
| TCP atascado entre dos LAN de 1500 por un túnel de 1280 con ICMP filtrado | MSS clamp (`tcp option maxseg size set rt mtu`) en el forward de todo router Linux | `TestE7_HarnessClampMSS`, `TestM7bMSS`, `TestPrivilegedM7` (SP3), demo `mss` |
| Un router publica su IP de LAN como endpoint y WireGuard acaba dentro de su propio túnel | Un endpoint de un peer que cae dentro de una ruta, `site_route` o `return_route` que se instala **por ese mismo peer** se descarta (se queda la ruta); el underlay propio (el control) y los endpoints de **otros** peers siguen impidiendo la ruta; un nodo que tiene esa LAN conectada no instala la ruta y usa el endpoint LAN | `TestTranslateOwnEndpointInsideRoute`, `TestTranslateOtherPeersEndpointBlocksRoute`, `TestCL_TranslateRoutes`, demo `site` sin `-no-lan-endpoints` |
| Robo del endpoint de releases (DNS/MITM) para ocultar una actualización o marcar todo como desactualizado | HTTPS con la verificación del sistema; solo un aviso, nunca descarga ni ejecuta nada; solo cuentan tags `vX.Y.Z` (ni prerelease ni draft), `current > latest` no marca; redirecciones solo al mismo host, nunca de https a http, máx. 3; sin cookies; cuerpo limitado a 1 MiB | `TestINV_ReleaseCheckAnswers`, `TestCompareTable`, `TestM7Red_I_UpdateAvailable`, `TestM7aReleaseFailures` |
| Privacidad: el control llama a Internet | Apagado sin `-update-check-url` (no hay valor por defecto: 0 peticiones) y con `-update-check=false`; solo el líder, un GET sin datos de la instalación (el `User-Agent` lleva la versión), una vez por hora y por clúster también con reinicios y relevos (`meta.latest_release.source`); los agentes nunca salen | `TestINV_ReleaseOffNoRequest`, `TestM7Red_I_NotConfigured`, `TestINV_ReleasePace`, `TestINV_ReleaseTwoInstances` (PostgreSQL), `TestM7aUpdateCheckOff`, demo `inventory` |
| Versión o SO mentirosos (lo dice el agente) | Solo informativos: se guardan recortados y sin caracteres de control ni de formato; nunca entran en `Compute` ni en permisos; no hacen bump del mapa ni generan eventos | `TestINV_CleanReported`, `TestINV_InventoryKeptAndReplaced`, `TestM7Red_I_RegisterInventory` |
| `managed_by` usado como prueba de autoría | Es la credencial que creó la key en el control (`user:<email>` o `token:<id>`; un token compartido no dice quién); queda en el log de eventos de la key | `TestINV_ManagedBySources`, `TestM7Red_I_ManagedBy`, `TestM7aManagedBy` |

## 2. Cambios de comportamiento a conocer

- **Exit con `-snat=false`**: en M5/M6 apagaba también el NAT del exit; ahora `-snat` es alias oculto
  de `-snat-subnet-routes` y el exit siempre disfraza.
- **`TestACL6_LANSourceUnroutable` / `TestACL6_AccessCheckLAN`**: un destino LAN desde un origen LAN ya
  no es `acl_invalid` (Q20 de M6): es site-to-site, con el régimen de `lan_src_unroutable`.
- **Anti-tránsito**: todo router Linux tira `<if> → <if>` en su forward (cambia una línea de los
  goldens de M5/M6).
- **MSS clamp** en todo router Linux, también en los de M5/M6 que se actualizan.
- **Relay rechazado**: con el nodo desactivado el agente ya no escribe "connection lost" cada pocos
  segundos: tras cinco negativas seguidas lo dice una vez y reintenta cada 15-30 s.

## 3. Límites conocidos

- Site-to-site e IP real solo en Linux e IPv4 (Q13-Q14); en macOS `-snat-subnet-routes=false` da
  error.
- Con disfraz, `b1` no sabe qué equipo de la oficina A le habla (como Tailscale sin IP real).
- Revocar una regla site-to-site corta los flujos abiertos: cada paquete se compara con los sets y
  las entradas de conntrack de los pares que pierden su última regla se borran (best effort).
- `access/check` con un destino partido entre dos routers de destino (un /16 servido por r2 y r3)
  responde `no_grant`: mira las reglas de R1 hacia un solo R2.

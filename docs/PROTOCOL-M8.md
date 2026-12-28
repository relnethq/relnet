# relnet M8: protocolo de releases firmadas, actualización de agentes, relay sin cortes, IPv6 entre oficinas y 4via6 (congelado en F0)

Este documento es el contrato entre los agentes y el control y entre los streams de M8 (R, U, K, A, F,
T, E). Lo citan `api/openapi.yaml` (0.11.0) y los `iface.go` de
`internal/{releasesig,selfupdate,via,policy,filter,fwd,dns,acl}`. Solo el integrador lo cambia. Ante una
discrepancia con el OpenAPI gana el OpenAPI en la forma (campos, códigos) y este documento en la
semántica (orden, atomicidad, quién hace qué). Lo que definieron M4-M7 sigue en vigor salvo donde esto lo
amplía; M8 cambia además un punto de `docs/PROTOCOL-M4.md`: rotar ya no cierra la conexión de relay
(§6).

Marcas: **[SPn]** = medido en un experimento previo; **[F0]** = decisión tomada al fijar el protocolo.

## 1. Capacidades y recorte por capacidades

Capacidades nuevas, cada una por su cuenta: `self_update`, `lan_src6`, `via6`. `agent.Capabilities` sigue
siendo la lista de M7; `(*agent).capabilities()` añade las que den `updateCapabilities` (U),
`lan6Capabilities` (F) y `viaCapabilities` (T). Hasta que su stream entre, el agente no las anuncia.

`stripForCaps` (congelado) se aplica al mapa de cada nodo. `lan_src6` y `via6` exigen además `ipv6`, y
`lan_src6` también `lan_src`.

| Campo del mapa | Agente M7 | M8 sin esa capacidad | M8 completo |
|---|---|---|---|
| `update` | no | no (`self_update`) | sí, si tiene una pendiente |
| IPv6 en `Rule.src_lan`, `Peer.return_routes`, `Peer.site_routes` | no | no (`lan_src6`) | sí |
| `via`, `dns.via`, `Peer.via_routes`, `Rule.dst` dentro de la /64 via | no | no (`via6`) | sí |
| `Network.auto_update` | nunca va en un mapa | igual | igual |

- **Una regla que se queda sin ningún `dst` o `src_lan` se quita entera.** Nunca se manda con la lista
  vacía: un `dst` vacío significa "al propio nodo" y abriría de más.
- Todos los campos nuevos del mapa son `omitempty`. Un nodo con las capacidades de M7 recibe el mapa de M7
  **byte a byte** (`TestM8ContractM7Map`, `TestM8StripForCaps`).
- Agente M8 contra control M7: el control ignora las capacidades que no conoce y rechaza `update_status`
  como campo desconocido. El agente solo lo manda si el mapa le trajo `update`, o para contar una vuelta
  atrás; si se lo rechazan, lo olvida y sigue.

## 2. Release firmada

### 2.1 Manifiesto y firma **[SP1]**

Dos ficheros de nombre fijo junto a los binarios; valen tal cual como assets de GitHub el día que haya
repo. `manifest.json`:

```json
{"format": "relnet-manifest-v1", "version": "v0.8.0", "created_at": "2026-12-17T10:00:00Z",
 "files": [{"goos": "linux", "goarch": "amd64", "name": "relnet_v0.8.0_linux_amd64", "size": 15850000, "sha256": "<64 hex>"}]}
```

`manifest.json.sig`: 4 líneas, solo LF, con LF final, ≤ 1 KiB:

```
relnet-sig-v1
key 1a2b3c4d5e6f7a8b
version v0.8.0
sig <base64 estándar de los 64 bytes de ed25519>
```

- **Mensaje firmado** = `"relnet-sig-v1" 0x00 <version> 0x00 sha256(bytes exactos de manifest.json)`, con
  el hash en binario. `key` = los 8 primeros bytes de `sha256(clave pública)` en hex.
- **Orden de verificación**: tamaño → formato estricto del `.sig` → clave de confianza (`ErrUnknownKey`) →
  ed25519 (`ErrBadSignature`) → solo entonces se lee el JSON → la versión del manifiesto es la de la firma
  (`ErrVersionMismatch`). Formato inválido = `ErrMalformed`. Nada del manifiesto se usa antes.
- Manifiesto válido: `version` estricta `vX.Y.Z` (ni prereleases ni `dev`, Q7); ≥ 1 fichero, sin
  plataformas repetidas; `goos`/`goarch` `[a-z0-9]{1,16}`; `name` `[A-Za-z0-9._-]{1,128}` sin empezar por
  punto; `0 < size ≤ 256 MiB`; `sha256` en minúsculas. Los campos desconocidos se aceptan.
- Binario: `CopyVerified` copia como mucho `size + 1` bytes y falla si tamaño o sha256 no casan
  (`ErrFileMismatch`). El que llama escribe a un temporal y solo lo usa con `nil`.
- El control traduce `ErrUnknownKey`, `ErrBadSignature`, `ErrVersionMismatch` y `ErrMalformed` a
  `bad_signature`.
- Presupuesto: verificar el manifiesto < 1 ms; verificar un binario de 15 MiB < 50 ms.

### 2.2 Claves

- `internal/buildinfo/releasekey.go`: dos huecos para las claves públicas de release, **actual** y
  **siguiente**. La privada está en un fichero offline, fuera del repositorio. Un hueco vacío no
  acepta ninguna firma (falla cerrado); hoy solo está puesta la actual.
- La clave de **desarrollo** va aparte (`devKey`, solo por `-X`) y solo cuenta si la versión del binario no
  es `vX.Y.Z`. `scripts/build-release.sh` (R1) se niega además a compilar una release con esa `-X`.
- Los tests generan su clave en el momento (`releasesig/fake.NewSigner`).
- Rotar la clave: publicar una release con la siguiente clave compilada, esperar a que los agentes la
  tengan y solo entonces firmar con ella.

## 3. Control: releases

### 3.1 Origen de releases

- `relnet control -update-source dir:/ruta` o `https://…/manifest.json`. **Sin valor por defecto**: sin
  ella no hay lectura ni petición alguna y `GET /v1/server/release` dice "not configured". Los binarios se
  leen del mismo directorio o de la misma base de URL, por su `name`.
- `-update-check-url` (M7) se queda: solo avisa de una versión nueva. Los dos a la vez = error al arrancar
  **[F0]**.
- Solo lee el líder: al arrancar y cada hora, con el reloj de dominio. `-update-check=false` = 0 peticiones.
- `GET /v1/server/release`: `manifest` = versión del último manifiesto leído, `verified` = firma aceptada,
  `cached` = todos sus binarios guardados y verificados. Un manifiesto que no verifica deja `manifest: null` (su
  versión no es de fiar), `verified: false`, un `error` que contiene "signature", y no se descarga nada; `latest`
  conserva la última buena.
- **"La más nueva"** (`POST` sin `version`, `latest`, escalonado) = la del último manifiesto verificado de la fuente.
  Si la fuente vuelve a ofrecer una anterior, se la sigue; nadie baja de versión por eso.
- Republicar la misma versión con otro contenido firmado sustituye a la anterior; un agente a mitad de descarga falla.
- Un binario que no se pudo guardar se reintenta a los 10 minutos.
- En `meta`, sin DDL: `update_source`, `release_manifest:<versión>`, `update_order:<nodo>` y `rollout:<red>`. El líder
  borra cada hora los de nodos y redes que ya no existen.

### 3.2 Binarios en la base de datos **[SP4]**

- `release_files` (una fila por versión y plataforma) y `release_blobs` (trozos de **256 KiB**).
- Cada trozo es un INSERT con su propio autocommit, **nunca dentro de `Server.tx`**: en PostgreSQL esa cola
  es un cerrojo de todo el clúster. No hay bump ni evento.
- Qué instancia descarga lo decide una reserva en la fila (`claimed_by`, `claimed_at`); una reserva
  abandonada se puede retomar a los 10 minutos **[F0]**.
- `verified_at` se escribe lo último, cuando tamaño y sha256 casan con el manifiesto firmado. **Sin
  `verified_at` el fichero no existe** para nadie.
- Servir: `http.ServeContent` sobre `blobReader` (da `Range`); una consulta por trozo, la conexión se suelta
  antes de escribir en la red; como mucho 2 lecturas de trozo y 50 descargas a la vez por instancia. Por
  encima, `503 rate_limited` + `Retry-After`.
- Se guardan las 2 últimas versiones, y las que algún nodo tenga pendientes.

## 4. Actualización de agentes

### 4.1 Estados (`nodes.update_*`, `Node.update`)

| De → a | Quién | Evento |
|---|---|---|
| `none`, `failed`, `done` → `pending` | `POST …/nodes/{id}/update`, o el escalonado | `node.update_requested` (`by`) |
| `pending` → `downloading` → `applying` | el agente (`PATCH /v1/self` `update_status`) | — |
| cualquiera → `done` | el agente dice `agent_version` = `target` | `node.agent_updated` (`previous_version`) |
| en curso → `failed` | lo dice el agente, o 10 min sin progreso **[F0]** | `node.update_failed` |
| cualquiera → `none` | `DELETE …/update`; `409 conflict` en `applying` **[F0]** | — |

- Los 10 minutos cuentan desde el último cambio de estado y solo en `downloading` y `applying`: un nodo
  apagado puede estar `pending` sin límite.
- Cambiar de objetivo hace bump de la red, y también `done`, `failed` y cancelar, porque `update` desaparece del mapa;
  `downloading` y `applying` no. `update_at` = último cambio de estado.
- `POST` con otro objetivo en `applying` = `409 conflict`. Un nodo en `done` puede pasar a `failed`: el binario nuevo
  avisó y el lanzador volvió atrás justo después. Un `failed` repetido se ignora.
- Si el nodo pasa por su cuenta a una versión más nueva que la ordenada, la orden se borra: no hay downgrade.
- Cada orden tiene su identificador (`order`, opaco, distinto en cada `POST` o turno del escalonado que
  ordena algo, aunque repita la versión). Se guarda con la orden y no cambia hasta la siguiente; que un admin
  haga suya la orden pendiente del escalonado no es otra orden.
- Un informe sobre otro `order` u otro `target`, o sin `order`, se ignora: el de una orden vieja no cambia el
  estado de la nueva aunque sea de la misma versión. `updateSeen` se llama también cuando el PATCH solo trae
  `agent_version`: es lo que da `done`. El agente nunca informa `done`.
- `POST` sin `version` = la release verificada más nueva. `409 update_not_available` si no la hay, si el
  nodo ya la ejecuta o si está bloqueado; `409 bad_signature` si lo único que ofrece el origen no verifica.
  **Una versión más vieja solo si el admin la nombra**; entonces el mapa lleva `downgrade: true`.
- `Node.update_blocked`: `no_capability` = agente anterior a M8 o que no dice nada;
  `no_supervisor` = agente M8 (anuncia `lan_src6`, o `agent_version` ≥ v0.8.0) sin `self_update`; `no_asset` = la release no tiene binario
  para su plataforma (`Node.os`). Sin consultas a la BD.
- Un nodo deshabilitado también recibe su actualización.

### 4.2 Lo que ve el agente

`NetMap.update` = `{order, version, sha256, size, url, manifest, sig, downgrade}` mientras el estado sea
`pending`, `downloading` o `applying`. `manifest` y `sig` van en base64, con los bytes exactos que se
firmaron: **el control no es raíz de confianza**. `sha256`, `size` y `version` solo informan; manda el
manifiesto verificado.

1. `updateOnMap` informa `downloading` y lanza la descarga en su propia goroutine (una a la vez).
2. `Applier.Apply` verifica la firma con las claves compiladas **antes de pedir un solo byte**, comprueba
   que no es un downgrade sin orden, descarga (con `Range` si se corta), compara tamaño y sha256, arma la
   vuelta atrás y cambia el binario. Informa `applying` una vez, antes del cambio. Una prerelease cuenta como
   anterior a su release (`v0.8.0-rc1` → `v0.8.0` vale; `v0.9.0-rc1` → `v0.8.0` es downgrade); un build `dev` puede
   ir a cualquiera. La descarga se abandona a los 10 minutos; `503` y `429` se reintentan con espera de 1 a 30 s;
   otro 4xx es definitivo, salvo 401 y 408.
3. `a.restart(ErrUpdated)`: `Run` cierra en orden y `relnet up` sale con **75**. Un nodo efímero **no** se da
   de baja por una actualización **[F0]**.
4. Un fallo se informa (`failed` + motivo) y no se reintenta hasta que el control lo ordene de nuevo. Una
   orden nueva es la que trae **otro `order`**, aunque repita la versión y aunque el agente no haya visto entre
   medias ningún mapa sin `update`; si llega con otra en curso, la corta y empieza.
   El `error` empieza por un código cuando lo hay: `bad_signature: …` (también si el binario no casa con el
   manifiesto), `no_asset: …`, `rolled_back: crash_loop|deadline …`, `interrupted: no_swap …`.
5. `update_status` lleva el `order` al que se refiere. Queda escrito en `update.json`, para que el informe de
   una vuelta atrás diga de qué orden era.

### 4.3 Escalonado (`auto_update`)

`off` = ni avisa (`Node.update_available` es siempre `false`; un admin puede ordenar igual); `notify` (por defecto) = `update_available` y el admin pulsa; `auto` = escalonado por red
**[F0]**: un canario; cuando está `done`, tandas del **10 %** de los candidatos (mínimo 1), cada una cuando
la anterior está entera en `done`. Candidato = nodo conectado, sin bloqueo y con versión anterior. **Se para
en el primer `failed`** y retira sus propias órdenes que aún no han empezado; sigue con una release nueva o cuando un
admin borra ese fallo. `auto` nunca ordena un downgrade. El evento lleva `by: "auto"`. Conectado = visto en los últimos
2 minutos. Si un admin cancela una orden del escalonado, el nodo vuelve a ser candidato: para dejarlo fuera hay que
quitar `auto`.

Un nodo que se desconecta no bloquea la tanda ni cuenta como `done`:
- En `pending` (aún no ha empezado): el escalonado le retira **su propia** orden (`none`), sale de la tanda y
  vuelve a ser candidato cuando conecte. Si era el canario, se elige otro. Una orden puesta por un admin no
  se toca y sigue `pending` sin límite.
- En `downloading` o `applying`: cuentan los 10 minutos; al vencer es `failed` y el escalonado se para.
- Una tanda sin ningún `done` no da paso a la siguiente: se elige otra igual. Sin candidatos, espera.

## 5. El agente como servicio

### 5.1 Cambio de binario y vuelta atrás **[SP2]**

El contrato lo comparten `internal/selfupdate` (Go) y `launch.sh`, que **ninguna actualización cambia**.

- Orden de escritura: `relnet.new.tmp` + fsync → rename a `relnet.new` → enlace duro `relnet.old` →
  `update.json` y `update.pending` → rename a `relnet` + fsync del directorio → exit 75. Nunca se escribe
  encima del binario en marcha. Un corte en cualquier paso deja un binario arrancable.
- `update.pending` = `"<límite en epoch> <arranques>"`. El lanzador suma un arranque cada vez. Más de
  **3 arranques** o más de **60 s** = vuelve a `relnet.old` y escribe `update.result`:
  `rolled_back crash_loop|deadline <epoch>`, o `interrupted no_swap <epoch>` si el cambio no llegó a
  hacerse.
- **Sano** = el filtro, WireGuard y las rutas aceptaron un mapa **y** el control aceptó el PATCH o el register con la
  versión nueva (Q10). Si el dataplane falla se reintenta en cada tick hasta los 60 s. Confirmar = borrar
  `update.pending`. La vuelta atrás lo renombra a `.claim`: de los dos, gana exactamente uno, y `Confirm` devuelve
  `false` si llegó tarde. `Confirm` exige además que la versión en marcha sea la ordenada: una release mal etiquetada
  vuelve atrás.
- `.claim` se borra lo último. Si el lanzador muere a mitad de la vuelta atrás, el siguiente arranque la termina.
- El lanzador nunca espera más de 60 s, aunque el reloj retroceda.
- El límite lo vigilan los dos: un temporizador en el agente (`a.restart(ErrUpdated)`) y el lanzador, por si
  el agente se cuelga.
- De vuelta en el binario viejo, el agente lee `Outcome`, informa `failed` con el motivo y solo después lo
  olvida (`Forget`).

### 5.2 Supervisor

`self_update` se anuncia **solo si** se cumplen las tres:

- Lo lanzó un supervisor: `INVOCATION_ID`, o `XPC_SERVICE_NAME` = `com.relnet.agent`, **y** el proceso padre es el
  PID 1. La variable sola no basta: la hereda una shell abierta por una unit.
- El ejecutable es `/usr/local/bin/relnet`.
- El ejecutable, el lanzador instalado y **los directorios de los dos** son de root y nadie más puede escribir en ellos:
  quien escribe en el directorio puede cambiar el binario entre la verificación y el arranque.

Un `relnet up` a mano no se actualiza (Q9). Donde `/usr/local/bin` no es solo de root (Homebrew en Mac Intel, Debian
antiguo con `root:staff 2775`) el nodo sale como `no_supervisor` y el log del agente dice qué fichero es y por qué.

### 5.3 `relnet service`

`install [-- flags de up]`, `uninstall [-purge]`, `status [-json]`. Una instancia por máquina.

| | Linux | macOS |
|---|---|---|
| binario | `/usr/local/bin/relnet` | igual |
| lanzador | `/usr/local/libexec/relnet/launch` | igual |
| argumentos de `up` | `/etc/relnet/up.args`, uno por línea, 0600 | igual |
| auth key | `/etc/relnet/authkey`, 0600, nunca en argv | igual |
| actualización | `/var/lib/relnet/update.{pending,result,json}` | `/Library/Application Support/relnet/…` |
| servicio | `/etc/systemd/system/relnet.service` | `/Library/LaunchDaemons/com.relnet.agent.plist` |

- El lanzador va en `ExecStart` / `ProgramArguments`, no en `ExecStartPre`.
- systemd: `Restart=always`, `RestartSec=1`, `RestartForceExitStatus=75`, `SuccessExitStatus=75` y
  `StartLimitIntervalSec=0` (en `[Unit]`; con el límite por defecto la unit se queda parada para siempre).
  `RestartPreventExitStatus=3 4` **[F0, sin medir]**: un nodo expulsado o con la clave reutilizada no debe
  reintentar en bucle.
- launchd: etiqueta **`com.relnet.agent`**, `RunAtLoad`, `KeepAlive`, `ThrottleInterval=1`, `ExitTimeOut=15`,
  log en `/var/log/relnet.log`. No tiene equivalente a `RestartPreventExitStatus`: limitación conocida. SP3
  (launchd real) está pendiente de probar en un Mac real.
- `uninstall` para el servicio, baja el interfaz y borra unit, lanzador, `up.args`, `authkey` y
  `relnet.old`. **Conserva el binario y el estado del nodo salvo `-purge`.**
- `install` otra vez = argumentos nuevos y reinicio.

## 6. Relay sin cortes **[SP5]**

- Al rotar la clave, la conexión de relay abierta **pasa a ser de la clave nueva**
  (`relay.Server.Rekey(old, new) bool`); no se cierra. La clave vieja deja de existir en el relay: ni recibe
  ni puede ser origen. Se sigue cerrando al borrar el nodo, al caducar su clave o si el nodo reconecta.
- **No hay trama nueva del relay**: el cliente no se entera y los agentes M7 también se benefician.
- Entre instancias: tema de bus `rekey:<vieja>><nueva>` (base64), publicado **antes** que `netmap:` (`txstate.go`). Si
  llegara después, la instancia cerraría la conexión al no encontrar la clave vieja. Una instancia M7 del
  clúster sigue cerrando.
- Rebote del handshake (v3 de SP5): **solo el lado que aprende la clave nueva** rebota a los 150 ms; el nodo
  que rota conserva su rebote de M7.
- La propia conexión también se mueve sin el aviso: `relay.NodeAuthorizer` (`PeersOf`) pregunta por el ID del nodo y
  recibe su clave actual, leída de la base y nunca de la caché. Cubre la ventana entre el commit y `Rekey`, y un
  `rekey:` perdido en el bus. Queda sin cubrir una conexión que se registre con la clave vieja entre `rekey:` y `kick:`
  de la misma rotación: se cierra y el agente reconecta.
- El agente reintenta rápido el handshake al arrancar (a los 0,15, 0,75, 2, 4,4 y 9 s; solo con NAT traversal): con
  wireguard-go, 10 de 81 reinicios tardaron más de 5 s **[SP2]**. La espera se dobla porque a ritmo fijo, en un enlace
  de más de 600 ms, cada intento anulaba el anterior.
- Criterio: hueco UDP < 1 s p99 **sin** `-race`; 0 cierres del relay **con** `-race` y carga; reinicio con
  `REPEAT=30` en varias corridas, todas < 5 s sin ping.
- Riesgo aceptado (→ `docs/SECURITY-M8.md`): una conexión abierta con una credencial robada sobrevive a la
  rotación hasta que se cierre. No lee tráfico; puede retener paquetes.

## 7. IPv6 entre oficinas

Lo de M7 (IP real y site-to-site) y la entrada LAN → malla de M6, también con prefijos IPv6. Solo Linux. El
modelo y las reglas son los de PROTOCOL-M7 §4-§5, por familia.

- Capacidad `lan_src6` en los dos extremos (`policy.Node.LANSrc6`). La anuncian los agentes de todos los sistemas;
  abrir o reenviar sigue siendo solo de Linux. `lan_overlap` se comprueba por familia.
- **Reenviar IPv6 no es salir a Internet por IPv6** (Q11): `fwd.Config.Forward6` (rutas IPv6 aprobadas; no
  exige IPv6 global) va aparte de `IPv6` (nodo de salida; exige uplink y NAT66; implica `Forward6`). Un exit sin uplink
  IPv6 que además tiene rutas IPv6 se queda con las rutas.
- `Forward6` se enciende con anunciar una ruta IPv6, aunque la red aún no tenga IPv6: sin dirección propia el filtro tira
  todo el IPv6 de la malla. `Down` lo restaura, también lo que dejara un cierre brusco.
- **Límite**: `accept_ra=2` solo se pone en la interfaz de la ruta por defecto. Con el reenvío encendido, otra interfaz
  que coja su dirección por SLAAC la pierde al caducar.
- **NAT66 partido**: `ip6 daddr != @routes6 masquerade` siempre (el exit siempre disfraza);
  `ip6 daddr @routes6 masquerade` solo con `snat_routes = true`. **Nunca** se disfraza lo que va a
  `relnet-via`.
- Sets nft nuevos: `site6_port`, `lan6_port`, `lan6_keep`, `lan6_src`, `allow_lan6_port`, junto al
  `fwd6_port` que ya existe, y sus variantes `_all`. Clamp de MSS con `rt mtu`.
- **F2 (nft) y F3 (engine) entran juntos.** Hoy la tabla del backend userspace tiene un
  `meta nfproto ipv6 accept`; abrir el engine con ese accept puesto, o quitarlo sin el engine, deja IPv6 sin
  filtrar o cortado.
- Revocar corta también los flujos abiertos: `conntrack -D -f ipv6` por origen (router de origen) y por
  destino (router de destino).
- `translate` acepta IPv6 en `return_routes`, `site_routes` y `src_lan`. La comprobación de la ruta de vuelta al
  arrancar (M7) sigue siendo solo IPv4.
- Aceptación: además de SP6, un test privilegiado con el backend userspace **real** (el spike no lo cubre).

## 8. 4via6

### 8.1 Direcciones **[SP8]**

```
fd8a:1b2c:3d4e : ffff : 0000:0008 : c0a8:010a
└─ ula48 ────┘  └via┘   └ sitio ┘   └ 192.168.1.10
```

- `/64` via = `ula48` + `meta.via_subnet`: **una por instalación**, 4 cifras hex. Vale `ffff`, o el primer
  subnet libre por debajo si una red anterior a M8 ya tenía ese. Lo escribe `ensureMeta` una vez y no
  cambia. `freeIP6Subnet` no lo sortea nunca para una red.
- Sitio: 1 a 2³²-1. `/96` de un sitio = `/64` via + sitio. Un prefijo IPv4 del sitio = `/96` + su longitud:
  `192.168.1.0/24@site:8` = `…:ffff:0:8:c0a8:100/120` (`via.Route`).
- `internal/policy` no conoce estas direcciones: usa `SitePrefix{Site, Prefix}` y las pinta el control.

### 8.2 Sitio y HA

El sitio lo pone un admin por router (`relnet routes site <router> <id>`, o `PUT …/nodes/{id}/routes` con
`site_id`; `null` lo quita; `approved` es opcional si viene `site_id`). Se guarda en `nodes.site_id`.

**Dos oficinas con el mismo prefijo y distinto sitio no son HA** (H18). El primario se elige por
**(prefijo, sitio)** **[F0]**:

| Routers configurados con el prefijo | Prefijo sin sitio | `@site:N` |
|---|---|---|
| todos sin sitio | el primario, como en M7 | — |
| todos del mismo sitio | el primario de ese sitio | el mismo |
| de dos o más grupos (sitios distintos, o uno con sitio y otro sin él) | **nadie**, aunque solo quede un grupo vivo | el primario de cada sitio |

**Configurado** = ruta aprobada en un router habilitado y no borrado, **vivo o no**. Si cae el único router del
sitio 7, la IP normal sigue sin servirla nadie (nadie debe acabar en la oficina equivocada), `@site:8` sigue
igual y `@site:7` no llega a nadie. La IP normal vuelve al otro sitio cuando un admin deshabilita o borra ese
router, o le quita la ruta. El primario de cada grupo sí se elige entre sus routers vivos. Lo mismo vale para
un prefijo IPv6 repetido en dos sitios (no tiene `@site`, así que no lo sirve nadie) y para una LAN de origen
(`lan_ingress`) repetida, que no deja entrar nadie.

`@site:N` lo sirve el primario del sitio aunque su agente no tenga `via6` y un suplente sí: hasta actualizarlo, nadie
llega por `@site:N`.

En la tercera fila sale `routes_overlap_no_site` en `Route.warning`, y en los avisos de la ACL si una regla
usa el prefijo sin sitio. También se avisa con dos routers sin sitio que comparten prefijo, aunque sigan
siendo HA como en M7. **Consecuencia para el admin: al poner el segundo sitio, quien usaba la IP normal,
incluidos los agentes M7, deja de llegar** hasta que la ACL use `@site:N`.
El aviso no viene en la respuesta del `PUT` (es un `Node`): está en `GET …/routes`, que `relnet routes site`
lee después para decir qué prefijo deja de atenderse por su IP normal.

**Un prefijo más amplio de otro router** (p. ej. `192.168.0.0/16`) sí atiende las IP normales de un /24 repetido
en dos sitios, por la regla de M5 de "la ruta más específica que alguien sirva". El enrutado no cambia en M8: solo
se avisa. El aviso de la ACL y el de `relnet routes site` dicen qué router las recibe y con qué prefijo. La salida
a Internet no cuenta como prefijo más amplio.

`409 site_conflict`: quitar o cambiar el sitio del último router de un sitio que nombran las reglas de la ACL (no mira
sus `tests`).

### 8.3 ACL M8

- `host:<nombre>@site:N` y `<CIDR IPv4>@site:N` **solo en `dst`**, en los tests de la ACL y en
  `access/check` (estos dos, también `<IPv4>@site:N`). Nunca en `src`, en `hosts` ni en `POST …/access`
  (los accesos temporales quedan fuera de M8) **[F0]**.
- `access/check` hacia `@site:N`: `seen_as` es la IP de malla del router que disfraza, porque el control no conoce su IP
  de LAN. Un sujeto hipotético (`user:`) se supone con un agente que tiene `via6`.
- `N` canónico: sin ceros delante, 1 a 2³²-1. El host tiene que ser IPv4.
- `192.168.1.0/24` y `192.168.1.0/24@site:8` son destinos distintos: una regla sobre uno no da el otro.
- Un `dst` con una dirección dentro del /48 se sigue rechazando; si cae en la /64 via, el mensaje sugiere
  `<prefijo>@site:N`.
- Una LAN de origen no llega nunca a `@site:N`: 4via6 sale solo de nodos de la malla. Una regla con una LAN
  explícita en `src` (sola o junto a nodos) y `@site:N` en `dst` se rechaza con `acl_invalid`. `*` son solo
  los nodos, así que esa regla vale y sirve para ellos.

### 8.4 Mapa

- `Peer.via_routes`: los prefijos del sitio que el nodo alcanza por ese router, recortados a lo que la
  policy permite. Nunca en `allowed_ips` ni en `routes` (un agente M7 los aceptaría ahí). **Es la única
  fuente de los sitios visibles.** Son prefijos de /96 a /128, no siempre la /96 entera **[F0]**.
- El cliente los instala como `routes`: en Linux hace falta `-accept-routes` **[F0]**. Necesita IPv6.
- `NetMap.via` = `{prefix, site, route}` para un router con sitio; `route` es su /96.
- `Rule.dst` dentro de la /64 via: en el router, qué puede abrir ese peer; en el cliente, informativo.
- `translate` valida: cada `via_routes` canónico, dentro de la /64 via, /96 o más largo, sitio ≠ 0, sin
  repetir entre peers; `via.route` = la /96 de `via.site`; los `dst` via, /96 o más largos. `checkSubnet`
  rechaza ahora **todo el /48** de la malla en `routes`, `site_routes` y `return_routes` (antes, solo la /64
  de la red). Un mapa que no cumple se rechaza entero.

### 8.5 Qué se abre del /48 (H25)

Solo se abre **la /96 del propio sitio, en el router**, por `filter.Self.Via`:

| Dónde | Se abre |
|---|---|
| nft `forward`: `ip6 daddr <ula48> drop` | sí: la /96 propia va antes, a los sets `@fwd6_*` |
| engine `allowsFwd` | sí, la /96 propia |
| filtro `checkDst` (`Rule.Dst`) | sí, `Dst` dentro de la /96 propia |
| dns `reverse6` | sí: reclama el PTR de toda la /64 via |
| `checkSubnet` del agente | no: rechaza todo el /48; `via_routes` se valida aparte |
| control: rutas anunciadas (`routesAdvertised`), hosts y `dst` de la ACL | no |
| `notInternet6`, `notRoutable6` | no |

Lo de otro sitio, lo de otra red y la /64 via entera se siguen tirando.

### 8.6 Router (dataplane) **[SP7]**

`via.Open` (T) crea el TUN y sus rutas; `fwd.ForwarderV4.SetVia(ctx, ifname)` (cuerpo de F) pone el disfraz;
`filter.Self.Via` (F) abre la /96. Orden en el agente: filtro → TUN → `SetVia`; al cerrar, al revés. **Si el
filtro no aceptó la /96, el TUN no se abre.** `SetVia` va después de `UpWith` y se repite en cada mapa: un forwarder que
se reinicia lo olvida. Si alguien borra `relnet-via`, `status` lo dice y el siguiente mapa lo vuelve a abrir.

`SetVia` enciende además el reenvío IPv6 (`net.ipv6.conf.all.forwarding`, con `accept_ra=2` en el uplink) si
`Forward6` o el exit IPv6 no lo habían encendido: un router que solo anuncia rutas IPv4 también lo necesita para
pasar la malla a `relnet-via`. Con `""` o en `Down` lo restaura, salvo que sigan necesitándolo. No activa NAT66
ni el exit IPv6, y no abre nada: sin regla, la malla hacia la LAN o Internet por IPv6 y la LAN hacia la malla
siguen cerradas.

```
ip link set relnet-via mtu 1280 up
ip -6 route add <su /96> dev relnet-via
ip rule add pref 5207 fwmark 0x5a lookup 90        # antes que las del nodo de salida (5208/5209)
ip route add 100.64.0.0/10 dev relnet-via table 90 mtu 1260
sysctl net.ipv4.conf.{all,relnet-via}.rp_filter=0
prerouting mangle (ipv4): iifname relnet-via ct mark set 0x5a ; ct mark 0x5a meta mark set ct mark
forward: iifname <malla> oifname relnet-via ip6 daddr <su /96> → sets @fwd6_*   (ANTES del drop del /48)
         iifname relnet-via oifname <lan> ip saddr 100.64.0.0/10 accept
nat:     iifname relnet-via oifname != relnet-via masquerade
```

- **Quién pone qué**: `via.Open`, el TUN, la `ip rule`, la tabla 90 y `rp_filter` (el valor anterior de `all` queda en
  `/run/relnet/via_rp_filter.<if>` y se restaura, también tras un `kill -9`); al abrir borra las reglas de una ejecución
  que murió. `fwd.SetVia`, en su tabla `inet relnet_via_<if>`, la marca de conntrack y el disfraz.
- `SetVia` tira además en `input` el IPv4 que entra por `relnet-via` (un peer con permiso a la LAN no llega a los
  servicios del propio router) y en `forward` el IPv6 que entra en `relnet-via` sin venir de la malla.
- **4via6 siempre disfraza** en el destino (Q12), también con `-snat-subnet-routes=false`: la LAN ve la IP
  del router.
- La ACL se aplica en IPv6, al entrar al TUN. Lo que sale del TUN hacia la LAN ya está decidido: el
  traductor solo emite IPv4 para clientes de la /64 de la red hacia su propio sitio.
- Sin estado propio: la vuelta la dan el conntrack del disfraz y la marca.
- `NetMap.via` solo lo usan los routers Linux; en otros sistemas `status` dice por qué no sirve el sitio.

### 8.7 Traducción (SIIT, RFC 7915)

- Origen `/64 de la red + IPv4 de malla` ↔ IPv4 de malla; destino `/96 + IPv4` ↔ IPv4 de la LAN.
- Se traduce TCP, UDP, ICMP echo, los errores ICMP con su paquete interno, frag-needed ↔ Packet Too Big y
  los fragmentos TCP/UDP. MSS ≤ 1220 en los SYN de los dos sentidos, dentro del traductor.
- **Lo que no se sabe traducir se tira**, contado por motivo (`via.Reason`): otro sitio, origen que no es de
  la red, ICMP fragmentado, UDP sin checksum fragmentado, cabeceras de extensión salvo hop-by-hop, destino y
  routing vacío, LSRR/SSRR, otros protocolos, ICMP informativos, ND y MLD.
- También se tira un destino del sitio que no es un host de LAN (IPv4 de malla, loopback, multicast, 0/8): `bad_dest`.
  Con una IP de malla, el paquete saldría disfrazado como el router hacia otro nodo.
- Un Packet Too Big nunca anuncia más MTU que el túnel.
- Limitación aceptada: no funciona un ping IPv6 fragmentado (> 1232 B de datos) a una dirección via.
- Medido: 0,037-0,057 ms p50 añadidos. Objetivo: ≥ 500 Mbit/s.

### 8.8 DNS 4via6 (nombres sintéticos) **[SP8]**

- `<a>-<b>-<c>-<d>-via-<sitio>.<sufijo>`, p. ej. `192-168-1-10-via-8.mesh`; solo en forma canónica
  (minúsculas, sin ceros delante). `NetMap.dns.via` = `{prefix, suffix}`. Otro nombre con `-via-` dentro (un nodo
  `gw-via-madrid`) se resuelve como cualquiera.

| Consulta | Respuesta |
|---|---|
| AAAA de un sitio con algún `via_routes` en el mapa (o el propio, en el router) | la dirección via, aunque la ACL no dé esa IP: quien decide es el filtro |
| **A u otro tipo** de ese nombre | **NODATA**, nunca NXDOMAIN ni silencio |
| sitio sin rutas en el mapa | NXDOMAIN: no se desvela qué sitios hay |
| PTR de una dirección via de un sitio visible | el nombre |
| PTR de cualquier otra de la /64 via, o nombre parcial de esa zona | NXDOMAIN; **nunca se reenvía** al exit ni a otro servidor |

## 9. Esquema v11

Aditivo, el mismo en SQLite y PostgreSQL (`pgDDL`); un control M7 puede seguir en marcha durante el
despliegue. `nodes`: `update_target`, `update_state`, `update_error`, `update_at`, `site_id`;
`networks.auto_update` (`notify`); tablas `release_files` (con `claimed_by`, `claimed_at`) y
`release_blobs`; `meta.via_subnet`.

## 10. Coste **[SP9]**

1000 mapas < 200 ms; por mapa frente a M7: nodo ≤ ×1,10, router ≤ ×1,35, router 4via6 ≤ ×1,60. Se comprueba con la
máquina en reposo: `RELNET_SPIKE_GATE=1 go test ./internal/policy -run TestSpikeSP9Site6Cost -v`.

## 11. Estado

Integrados R, U, K, A, F y T; falta E (e2e y demo). Los contratos de F0 van en el build normal, sin tag:
`go test ./internal/{control,agent,filter} -run M8Red`.

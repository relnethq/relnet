# Operar relnet con PostgreSQL y varias instancias (M5, relay en malla en M6, comprobación de release en M7, releases en M8)

Cómo poner varios `relnet control` sobre una misma base PostgreSQL detrás de un balanceador. El
protocolo está en [PROTOCOL-M5.md](PROTOCOL-M5.md) §1-2 y, para el relay en malla,
[PROTOCOL-M6.md](PROTOCOL-M6.md) §2; aquí va lo que hace falta para operarlo.

## Arquitectura

```
            agentes, CLI, navegador
                     │
               balanceador (HTTP, sin sesiones fijas)
              ┌──────┴──────┐
        relnet control ◀──enlace──▶ relnet control      STUN: todas responden (UDP 3478)
          (líder)   /v1/cluster/relay (seguidor)      relay (M6): cada una el de sus agentes
              └──────┬──────┘
                PostgreSQL
```

- Todas las instancias sirven la API, los long-polls del mapa y STUN.
- Una sola, el **líder**, hace el trabajo periódico: caducar nodos, accesos, claves y logins, elegir
  primarios de las rutas, retención de eventos, webhooks y (M6) el refresco de grupos del IdP.
- **Relay** (M6, modo `mesh`): cada instancia sirve el relay a los agentes que le tocan y, si el
  destino está en otra, le pasa el paquete por un enlace WebSocket entre instancias. Sin malla (modo
  `leader`, M5) solo lo sirve el líder y las demás le hacen proxy. Ver "Relay en malla".
- Los cambios se avisan entre instancias con `LISTEN/NOTIFY`, así que un long-poll retenido en
  una instancia se entera al momento de un cambio hecho en otra.

## Arrancar

Cada instancia con los mismos `-dns-suffix`, `-oidc-issuer`, `-relay` y el **mismo fichero**
`-secret-key-file`. Con PostgreSQL la clave no se crea: debe existir, copiada a todas.
Sin `-dns-suffix` la instancia usa el que ya guarda el clúster. El dominio propio de una red
(panel o `relnet dns set -domain`) está en la base y no toca este ajuste.

```sh
relnet control -listen 10.0.0.11:7070 \
  -db 'postgres://relnet@db.interna/relnet' -db-password-file /etc/relnet/pg-password \
  -secret-key-file /etc/relnet/relnet.key \
  -instance-id ctl-a -cluster-url http://10.0.0.11:7070 \
  -stun-advertise ctl.empresa.com:3478 -public-url https://ctl.empresa.com ...
```

- `-instance-id`: nombre de la instancia (por defecto `hostname-pid`). Si otro proceso vivo usa el
  mismo ID, esta instancia no lidera hasta que el otro lleve 15 s callado.
- `-cluster-url`: URL por la que las demás instancias llegan a esta (para el proxy del relay).
  Obligatoria con PostgreSQL y `-relay`. Debe ser alcanzable desde las otras instancias, no desde
  los agentes.
- `-stun-advertise`: el mismo `host:puerto` en todas (normalmente el nombre del balanceador o un DNS
  con todas las instancias).
- Una instancia cuya configuración no coincide con la del clúster (tabla `meta`) **no arranca**
  (`cluster_config_mismatch`). Para cambiarla a propósito: `-cluster-reconfigure` en una instancia.

### Contraseña de PostgreSQL

Nunca en `-db` (una URL con contraseña se rechaza: acabaría en `ps` y en los logs). Por orden:

1. `-db-password-file FICHERO` (permisos 0600);
2. la variable `PGPASSWORD`;
3. `~/.pgpass` (formato de libpq).

### TLS hacia PostgreSQL

Si la URL no dice `sslmode` y algún host no es local (loopback o socket), relnet usa
`sslmode=require`: falla cerrado en lugar de mandar la contraseña en claro. Para verificar también
el certificado, `?sslmode=verify-full&sslrootcert=/ruta/ca.pem`. Un `sslmode` explícito en la URL
siempre gana (`sslmode=disable` solo en una red de confianza).

### Ajustes del servidor PostgreSQL

- `tcp_keepalives_idle = 30`, `tcp_keepalives_interval = 10`, `tcp_keepalives_count = 3` (o
  equivalentes). Las escrituras del clúster pasan por un lock de sesión (`pg_advisory_lock`); si una
  instancia se cuelga o pierde la red con ese lock, el resto no puede escribir hasta que PostgreSQL
  da la conexión por muerta. Sin keepalives eso puede tardar horas. El lease del líder y el relay no
  dependen de ese lock.
- `max_connections`: cada instancia abre como mucho 16 conexiones, todas del mismo pool: la de
  `LISTEN` y la que retiene el lock de escritura salen de esas 16 (no se suman). Cuenta además las
  de los comandos que van directos a la base (`relnet control migrate`,
  `relnet control reset-admin-token`; pocas y breves).
- NTP en todas las máquinas: el lease tolera ±2 s de diferencia de reloj.

## Balanceador

Cualquier balanceador HTTP sirve. **No** hacen falta sesiones fijas. Necesita:

- **Health check** `GET /healthz` (sin autenticación), esperando 200. Responde:
  - 200 `{"status":"ok","db":"ok","instance_id":...,"leader":true|false,"version":...}`;
  - 503 `db_unavailable` si la instancia no llega a la base;
  - 503 `cluster_config_mismatch` si su configuración no es la del clúster.
- **Timeouts largos**: los long-polls del mapa duran hasta 60 s y el relay es un WebSocket que dura
  horas (`timeout tunnel`).
- `X-Forwarded-For`: pon la IP del balanceador en `-trusted-proxy` de cada instancia.

Ejemplo de haproxy (el que usa `scripts/demo-m5.sh`):

```
defaults
  mode http
  timeout connect 2s
  timeout client 120s
  timeout server 120s
  timeout tunnel 1h
  option redispatch
  retries 2
frontend api
  bind :443 ssl crt /etc/haproxy/ctl.pem
  option forwardfor
  default_backend controls
backend controls
  balance roundrobin
  option httpchk GET /healthz
  http-check expect status 200
  server ctl-a 10.0.0.11:7070 check inter 1s fall 2 rise 1
  server ctl-b 10.0.0.12:7070 check inter 1s fall 2 rise 1
```

STUN (UDP 3478) va aparte: un registro DNS con las IPs de todas las instancias o un balanceador UDP.

## Relay en malla (M6)

Con `-relay-mesh` (por defecto desde M6) cada instancia anuncia la capacidad `relay_mesh` en
`instances.capabilities`. Cuando **todas** las instancias vivas la anuncian y llevan 6 s viéndose
(dos latidos), el clúster pasa a modo `mesh`:

- Cada instancia sirve `/v1/relay` a sus agentes; el agente no cambia (sigue usando el relay del
  host del control, es decir, el balanceador).
- Si el destino de un paquete está conectado a otra instancia, va por el enlace con ella
  (`GET /v1/cluster/relay` a su `-cluster-url`). Una conexión por par; marca quien tiene el `id`
  menor. La instancia de salida vuelve a autorizar el paquete; nunca se reenvía dos veces.
- La presencia (qué nodo está en qué instancia) viaja por los enlaces, no por la base.
- Matar al líder **no corta** el tráfico por relay entre las demás; matar una instancia hace que sus
  agentes reconecten por otra (< 10 s, en la práctica lo que tarde el balanceador en sacarla).
- Perder el lease del líder ya no echa a los agentes de esa instancia.

Requisitos:

- **`-cluster-url`** de cada instancia alcanzable desde las demás. `http://` solo hacia loopback o
  una IP privada (RFC 1918/ULA; `100.64/10` no cuenta), comprobado con la dirección real al
  conectar; si no, `https://`. Los enlaces nunca usan el proxy del entorno (`HTTPS_PROXY`).
- El **mismo `-secret-key-file`** en todas: la clave del enlace sale de ella. Sin clave maestra no
  hay malla (el modo se queda en `leader`).
- El balanceador no tiene que hacer nada especial: los enlaces van directos entre instancias.

Ver el estado:

```sh
relnet server relay           # modo (leader|mesh) y, por instancia, conexiones y enlaces
relnet server instances       # capacidades (relay_mesh) y relay {conns, links} de cada instancia
```

`GET /v1/server/relay` da el detalle de los enlaces (arriba, desde, RTT, tx/rx, descartes) de todas
las instancias; el de las demás es el de su último latido (≤ 3 s). Los cambios de un enlace generan
el evento de servidor `server.relay_link_changed` (lo emite quien marca; un parpadeo de < 3 s no) y
los enlaces van al log cada 5 min.

Para volver al relay solo del líder: `-relay-mesh=false` en **una** instancia basta para que todo
el clúster vuelva a modo `leader` en el siguiente latido (las que no son líder cierran sus
conexiones de relay y los agentes reconectan por el proxy).

## Comprobación de release (M7)

`update_available` (en `relnet nodes list`, `GET …/nodes` y `relnet version -check`) compara la
versión de cada agente, y la del control, con la última release publicada. La comprobación es
**opcional** y la hace solo el líder:

```sh
relnet control ... -update-check-url https://api.github.com/repos/<org>/relnet/releases/latest
```

- **Sin `-update-check-url` está apagada** (no hay valor por defecto): 0 peticiones a Internet;
  `GET /v1/server/release` dice `enabled: false` y `error: "update check not configured"`. Con la URL
  puesta, `-update-check=false` la apaga igual (`"update check disabled"`). Para una instalación sin
  salida a Internet basta con no poner la URL.
- **Solo el líder** pregunta (`leaderOnly`): al ganar el liderazgo y después cada hora ± 5 min, con
  `If-None-Match`, 10 s de timeout y `User-Agent: relnet/<versión>`; sin cookies; redirecciones solo
  al mismo host, nunca de https a http (máx. 3).
- El resultado va a la tabla `meta` (`latest_release`: `{tag, url, etag, checked_at, error,
  source}`), así que **una petición por hora y por clúster** también con reinicios y relevos: un
  líder nuevo no vuelve a preguntar si `meta` dice que esa misma URL (`source`) se consultó hace
  menos de una hora. Cambiar la URL descarta lo guardado.
- **Las demás instancias** leen `meta`: `GET /v1/server/release` en el momento; `update_available`
  de los nodos con una caché que, pasado 1 min, se relee de `meta` en segundo plano. Tras una
  comprobación del líder, las demás lo ven como mucho un minuto después.
- Un fallo (red caída, 403/5xx, límite de la API de GitHub) conserva el último tag conocido y
  muestra el error en `GET /v1/server/release`; si nunca hubo tag, ningún nodo sale marcado. Un 404
  es `"no release published"`. La API de GitHub sin token da 60 peticiones/h por IP y un 304 también
  cuenta: con 1/h por clúster sobra, salvo que muchas instalaciones compartan IP de salida.
- Solo cuentan tags `vX.Y.Z` (sin prerelease ni draft). `dev`, `dev+<commit>` y versiones que no
  son `vX.Y.Z` nunca salen marcadas.
- Los agentes nunca salen a Internet por esto.

Ver el estado:

```sh
relnet version -check          # este binario, el control (current), latest, checked_at y error
relnet nodes list -network lab # columna VERSION con "(update available)"
```

## Releases firmadas y sus binarios (M8)

Con `-update-source` (en lugar de `-update-check-url`) el control guarda los binarios firmados y los sirve a sus
agentes. Cómo publicar y actualizar está en [OPERATIONS-M8.md](OPERATIONS-M8.md); con varias instancias:

- Pon el mismo `-update-source` en todas. **Solo lee el líder**, al arrancar y cada hora, así que con `dir:` el
  directorio tiene que estar en cada máquina que pueda ser líder; con `https://` basta con que todas lleguen.
- Los binarios van a PostgreSQL (`release_files`, `release_blobs`, en trozos de 256 KiB) y **cualquier instancia los
  sirve**. Una sola los descarga; si muere a medias, otra lo retoma a los 10 minutos.
- Cuenta unos **92 MB por versión** en la base y en sus copias. Se guardan las 2 últimas versiones y las que algún nodo
  tenga pendientes.
- Cada instancia sirve como mucho 50 descargas a la vez; por encima responde `503` con `Retry-After` y el agente espera.
- El escalonado (`auto_update: auto`) y los tiempos máximos los lleva el líder; su estado está en la base, así que un
  relevo lo continúa.

## Líder y relevo

| Parámetro | Valor |
|---|---|
| Lease del líder | 10 s |
| Renovación | cada 3 s |
| El líder deja de actuar | 2 s antes de que caduque su lease si no ha podido renovar |
| Instancia viva (`instances.seen_at`) | vista en los últimos 15 s |
| Comprobación de la conexión `LISTEN` | ping cada 3 s; se rehace tras 10 s sin respuesta |

- **Apagado ordenado** (SIGTERM): el líder suelta el lease y avisa; otra instancia lo toma al momento.
- **Caída sin aviso** (`kill -9`, máquina apagada): otra instancia lo toma cuando caduca el lease,
  unos 10 s. Mientras tanto la API, los mapas y el tráfico directo entre nodos siguen. En modo `mesh`
  (M6) el relay entre las demás instancias no se corta; solo reconectan los agentes que estaban en
  la caída. En modo `leader` los nodos que van por relay se reconectan en cuanto hay líder nuevo
  (los seguidores retienen la petición hasta 20 s en lugar de dar 503).
- Los escritos de líder (cursor de webhooks, primarios de rutas) llevan la época del lease: un líder
  que ya no lo es no puede pisar al nuevo.
- Webhooks: **al menos una vez**. En un relevo puede llegar un evento dos veces; deduplicad por `id`.
- `GET /v1/server/instances` (token de servidor) y `relnet server instances` muestran las
  instancias vistas en el último minuto y cuál lidera.

## Actualizar relnet (rolling upgrade)

Las migraciones del esquema solo **añaden** (tablas, columnas, índices).

1. Para una instancia, pon el binario nuevo y arráncala: migra el esquema al arrancar.
2. Las instancias viejas que siguen corriendo **siguen funcionando** con el esquema nuevo.
3. Pero una instancia vieja que se reinicie **no arranca** (`database schema vN is newer than this
   binary`): actualízalas todas antes de reiniciarlas.

No mezcles versiones más tiempo del necesario: lo nuevo de una versión (por ejemplo, un campo de la
API) puede no estar en las respuestas de una instancia vieja.

**De M5.1 a M6** (esquema v8): igual que arriba. Mientras quede viva alguna instancia M5.1 (no
anuncia `relay_mesh`), las M6 se comportan exactamente como M5: relay solo en el líder, proxy en las
demás (`GET /v1/cluster/relay` responde 409 `relay_mode_leader`). Cuando la última M5.1 se actualiza
y todas llevan dos latidos viéndose, el clúster pasa solo a modo `mesh`; si una vuelve a faltar,
vuelve a `leader` al momento. Un rolling normal:

1. Actualiza las instancias de una en una (la primera migra a v8). El relay sigue en el líder.
2. Comprueba `relnet server relay`: `mode: mesh` y todos los enlaces arriba.
3. Los agentes M5/M5.1 no necesitan nada (reciben el mismo mapa); los M6 ganan lo nuevo cuando su
   control es M6. Actualiza siempre primero el control.

**De M6 a M7** (esquema v9, aditivo: `nodes.agent_version`, `os`, `snat_routes`;
`auth_keys.created_by`): igual que arriba, primero los controles. Mientras convivan, una instancia M6
no da los campos nuevos de `Node` ni `GET /v1/server/release`. Los agentes M6 reciben el mismo mapa
que con un control M6; un agente M7 contra un control M6 reintenta el registro sin los campos nuevos
y funciona sin lo nuevo. Las auth keys de antes de M7 tienen `created_by` vacío (`managed_by` null).

**De M7 a M8** (esquema v11, aditivo): igual que arriba, primero los controles. Mientras conviva una instancia M7:

- **No ordenes actualizaciones ni pongas `auto`**: la M7 no sirve los binarios ni manda la orden en el mapa, así que una
  actualización que caiga en ella se corta o falla.
- Al rotar una clave, la M7 sigue cerrando la conexión de relay de ese nodo (reconecta solo); las M8 ya no.
- No pongas sitios: cada instancia elegiría los routers a su manera.

El esquema v12 (aditivo) añade `auth_keys.last_used_at`: una instancia con v11 no lo apunta al registrar una máquina.

El esquema v13 (aditivo) añade la tabla `roles` y `api_tokens.created_by`. **No crees ni des roles propios hasta
actualizar todas las instancias**: una anterior no los conoce y trata como admin a quien tenga uno.

Los agentes M7 reciben el mismo mapa que con un control M7. El primer paso de M7 a M8 en cada máquina es a mano
(`relnet service install` con el binario nuevo); a partir de ahí se actualizan desde el control.

## Pasar de SQLite a PostgreSQL

```sh
# 1. Para todos los controles.
# 2. Copia (la base de destino, vacía):
relnet control migrate -from relnet.db -to 'postgres://relnet@db.interna/relnet' \
  -db-password-file /etc/relnet/pg-password
# 3. Arranca los controles sobre PostgreSQL con el MISMO -secret-key-file.
```

- `migrate` copia todo en una transacción y comprueba, tabla a tabla, número de filas y un hash del
  contenido antes de confirmar. También sirve al revés (PostgreSQL → SQLite).
- **Se niega** si alguna instancia se vio en el último minuto en la base de origen o en la de destino (`instances`):
  la copia tiene que hacerse con todo parado. Espera un minuto tras parar el último control.
- La base de destino debe estar vacía.
- Los secretos de webhooks y logins se copian sellados con la clave maestra: sin el mismo
  `-secret-key-file` no se pueden abrir.

## Recuperar el token de admin

Si se pierde el token de API de servidor (el que imprimió el primer arranque), se genera otro desde
una máquina con acceso a la base, **sin parar** las instancias:

```sh
relnet control reset-admin-token -db 'postgres://relnet@db.interna/relnet' \
  -db-password-file /etc/relnet/pg-password        # pide [y/N]; sin terminal, -yes
```

- Revoca (borra) **todos** los tokens de admin de servidor (sin red y sin usuario SSO) y crea uno
  nuevo, que imprime una sola vez por stdout; el aviso de los revocados va a stderr. Los tokens de
  red y los de `relnet login` siguen valiendo.
- Escribe como una instancia más: toma el mismo lock de escritura del clúster (`pg_advisory_lock`)
  antes de su transacción, así que nunca se cruza con una escritura del líder ni de otra instancia,
  y avisa por el bus (`NOTIFY`) del evento nuevo.
- Los tokens no se cachean en ninguna instancia (cada petición los busca en la base): los revocados
  dan 401 en todas en cuanto el comando termina. No hace falta reiniciar nada.
- Deja el evento de servidor `api_token.reset` (`relnet events -type api_token.reset` con el token
  nuevo), con el ID del token nuevo y los de los revocados. No va a webhooks (son por red).
- No necesita `-secret-key-file`: no toca nada sellado.

## Límites por instancia

Los límites de ritmo (los de las peticiones de los nodos y los de SSO por IP) son **por instancia**:
con N instancias, el límite efectivo del clúster es hasta N veces el configurado. En modo `leader`
el relay lo sirve solo el líder, así que sus límites de ancho de banda son los del clúster; en modo
`mesh` (M6, Q28) también son por instancia: hasta N × `-relay-max-rate`. El ritmo se cobra en la
instancia de entrada; la de salida solo tiene la cola del destino (4096 tramas por enlace; lo que no
cabe se descarta y cuenta en `drops`).

El refresco de grupos del IdP (M6) lo hace solo el líder: como mucho 50 usuarios por minuto y 5
peticiones/s al proveedor en todo el clúster.

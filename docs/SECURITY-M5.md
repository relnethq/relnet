# Seguridad de M5

Qué cambia en el modelo de amenazas con M5 y qué defiende cada pieza. El resumen está en el README
("Modelo de amenazas (M5)"); el protocolo, en [PROTOCOL-M5.md](PROTOCOL-M5.md); la operación de HA,
en [OPERATIONS-HA.md](OPERATIONS-HA.md).

## 1. Reenvío en los routers

Un subnet router o exit node mete tráfico de la malla en otra red. Es la pieza más delicada de M5.

- **Default deny en la cadena `forward`**. La cadena existe en **todos** los nodos Linux con backend
  kernel, no solo en los routers, y se crea antes de encender `ip_forward`. Antes de M5 un nodo con
  `ip_forward=1` (Docker y los netns lo heredan) reenviaba lo que un peer le mandara sin pasar por
  ningún filtro (H19, también en M4). Ahora eso se tira.
  - **Cambio de comportamiento**: un nodo normal ya no puede usarse de router "a mano". Hay que
    anunciar las rutas con `-advertise-routes`.
- **Solo lo que la ACL permite, por origen**. Cada regla de reenvío es (IP de malla del origen,
  prefijo de destino, puertos, caducidad), calculada por el control a partir de la ACL y los
  accesos. Revocar o caducar una regla corta también los flujos reenviados que ya estaban abiertos.
  - En el backend kernel se aplica con nft.
- **Solo lo que el dueño ofrece** (auditoría 1.5). El filtro vuelve a comprobar las reglas del
  control contra los flags locales (`filter.ForwardConfig.Exit` y `Routes`): las reglas `internet`
  se ignoran sin `-advertise-exit-node`, y un `dst` se recorta a su parte dentro de
  `-advertise-routes` (o de su imagen 4via6 en el sitio propio). Además, ningún router (no solo
  el exit) reenvía hacia la IP del control (`Exclude`). Ambos backends; test
  `TestAudit15_RouterForwardsOnlyWhatItOffers`.
  - En userspace la aplica el engine del filtro (`filter.SetForward`).
- **Nunca hacia el propio router**. Una regla hacia una subred o hacia `internet` no abre los
  servicios del router aunque su IP de LAN o su IP pública caigan dentro del prefijo
  (`ForwardConfig.Local`, que el agente relee en cada latido). Para llegar al router en sí hace falta
  una regla hacia el nodo.
- **La LAN no entra en la malla**. Desde el lado LAN solo pasan respuestas y ICMP `related` de flujos
  ya abiertos. Una máquina de la oficina no puede abrir conexiones nuevas hacia los nodos. La opción
  de permitirlo queda para M6.
- **SNAT**. El tráfico reenviado sale con la IP del router (masquerade en una tabla propia,
  `relnet_nat_<if>`). La LAN no necesita rutas hacia 100.64/10 ni puede distinguir orígenes de la
  malla: la auditoría por origen está en el router y en el control, no en la LAN.
- **`ip_forward` se restaura**. Se guarda el valor anterior, también en `/run/relnet`, para que tras
  un crash el siguiente arranque deje el original.
- **Fuera de alcance**. El dueño del router es de confianza: ve en claro lo que reenvía y puede
  saltarse su propio filtro. relnet limita lo que la malla puede hacer **a través** del router, no lo
  que hace el router.

## 2. Aprobación de rutas y secuestro de tráfico

- **Prefijos válidos**. Un nodo solo puede anunciar prefijos IPv4 canónicos fuera de:
  - 100.64.0.0/10 (la malla), loopback, link-local, multicast y reservados;
  - hasta un máximo de 64 prefijos.

  Además:
  - el agente necesita la capacidad `routes` (si no, 422);
  - un nodo dado de alta como identidad (join key de un acceso) nunca puede rutear.
- **Nada se usa sin aprobación**. Una ruta anunciada no llega a ningún mapa hasta que:
  - la aprueba un admin (`relnet routes approve`), o
  - la cubre `auto_approvers`, que solo admite tags.

  Los tags tienen dueños (`tag_owners`), así que nadie puede ponerse `tag:router` en su máquina sin
  ser dueño del tag. Si la ACL deja de cubrir una ruta, la aprobación automática se retira. Quitar a
  mano una aprobación automática da 409: hay que cambiar la ACL.
- **Un prefijo, un primario**. Si varios routers aprobados anuncian lo mismo, solo el primario lo
  recibe en los mapas. El cambio de primario lo hace el líder con fencing (§5).
- **Lo que ve cada cliente**. Un cliente solo recibe en `Peer.routes` los prefijos a los que tiene
  regla, recortados a lo que la regla permite (p. ej. 10.20.0.5/32, no toda la /24).
- **Validación en el agente**. El agente vuelve a validar el mapa:
  - una ruta dentro de la malla, o en dos peers, rechaza el mapa entero;
  - con `-accept-routes`, una ruta nunca se instala si solapa una red conectada, si cubre la IP del
    control o si cubre el endpoint de un peer. Un router malicioso o equivocado no puede robar el
    camino hacia el control ni hacia otros peers, ni la LAN local del cliente.
- **Sin `-accept-routes` no se instala ninguna ruta de subred** (`Peer.routes`). Desde M7 hay dos
  excepciones acotadas (auditoría 1.4): las `return_routes` (cualquier nodo con `lan_src`) y las
  `site_routes` (solo un nodo que anuncia rutas). Sin `-accept-routes` solo se instalan si caen
  enteras dentro de rangos privados (RFC 1918, `100.64.0.0/10` fuera de la malla, `fc00::/7`); lo
  demás se descarta con un log y un aviso en `relnet status` (`desired.Refused`). Así un control
  comprometido no puede desviar espacio público de un nodo que no aceptó rutas.

## 3. Exit nodes y fugas

- **Por defecto, solo Internet**. Un exit node no da acceso a su LAN ni a redes privadas (RFC 1918,
  link-local, CGNAT, multicast), salvo con `-exit-node-allow-lan` de su dueño. Tampoco da acceso a la
  IP pública del control.
- **Los sockets de relnet no pasan por el exit**:
  - Linux: `SO_MARK` 0xca6c con policy routing al estilo wg-quick;
  - macOS: `IP_BOUND_IF` a la interfaz de la ruta por defecto.

  Esto cubre el cliente HTTP de la API, el relay y el socket UDP de WireGuard, STUN y sondas. En
  Linux, también las consultas DNS para resolver el nombre del control. La IP resuelta se guarda: con
  `-exit-node-strict` y el exit caído, el agente sigue llegando al control.
- **Fugas conocidas**:
  - **DNS**: las consultas de la máquina siguen yendo a sus servidores DNS de siempre, no por el
    exit (M6). Quien mire esa red ve los nombres, aunque no el tráfico.
  - **IPv6**: relnet solo lleva IPv4. Mientras se usa un exit, el IPv6 global va a la interfaz de
    relnet y WireGuard lo tira (sin fuga, pero sin IPv6).
  - **Caída del exit**: por defecto se vuelve a la conexión normal con aviso. `-exit-node-strict`
    corta Internet en su lugar.
  - **wireguard-go sin relay**: su socket UDP no se puede marcar, así que el agente no usa el exit y
    lo dice en status. Así se evita un bucle o una fuga.
  - **macOS, cambio de Wi-Fi**: el socket UDP queda atado a la interfaz anterior hasta
    `relnet down`/`up`. Los sockets nuevos ya van por la nueva.
- **Lo que ve el exit node**: los destinos y todo lo que no vaya cifrado de extremo a extremo, como
  cualquier VPN de salida. Usar un exit es confiar en su dueño.

## 4. Grupos del proveedor de identidad

- **Fiabilidad del claim**. Los grupos son tan fiables como el proveedor y su configuración. Se leen:
  - del id_token ya verificado (firma, issuer, audiencia, nonce);
  - o, si no vienen ahí, de userinfo con el access token de la misma respuesta. La respuesta de
    userinfo solo vale si:
    - `sub` es el del id_token;
    - `iss` y `aud` cuadran, si vienen;
    - es JSON;
    - no hubo redirecciones.
- **Fallo cerrado**. Un claim ausente, con otra forma o un overage de Entra cuenta como sin grupos,
  con aviso en el log. Con `-oidc-groups-claim ""` ningún `idp:` coincide con nadie, y el control no
  arranca si un `-oidc-admin idp:` depende de ellos.
- **Solo el issuer configurado**. Solo cuentan los usuarios del issuer configurado. Los nombres se
  comparan exactos, con mayúsculas. Ojo con proveedores donde un usuario puede crear o renombrar
  grupos.
- **Persistencia**. Cuando cambian los grupos de alguien, o se borra un usuario con grupos, se
  recompila la ACL de todas las instancias. Por eso un email reutilizado no hereda grupos.
- **Sin refresco periódico (M5)**. Quien sale de un grupo conserva el acceso hasta su siguiente
  inicio de sesión (desde M5.1, en ese inicio de sesión sus nodos se desactivan si deja de ser
  miembro: sección 7). Mitigaciones:
  - `human_key_expiry` corto (la ACL avisa con `idp_groups_stale` si pasa de 30 días o está
    apagado);
  - o borrar al usuario.
- **`-oidc-admin idp:<grupo>`**. Da token de admin a cualquiera de ese grupo en ese mismo inicio de
  sesión. Es tanto poder como el que tenga quien gestiona ese grupo en el proveedor.
- **Tests con `idp:`**. Los tests de la ACL usan una persona sintética por grupo (`~idp:<g>`) que
  nunca coincide con un usuario real.

## 5. Varias instancias: líder zombi y fencing

- **Lease del líder**. Hay un único lease en la base: 10 s, renovado cada 3 s, con época que sube en
  cada cambio de titular. Un líder que no consigue renovar deja de actuar 2 s antes de que caduque
  su lease (margen de reloj; NTP obligatorio) y cancela al momento sus tareas.
- **Fencing**. Los escritos que solo hace el líder llevan
  `AND (SELECT epoch FROM leases WHERE name = 'leader') = ?`:
  - el avance del cursor de cada webhook;
  - el registro de una entrega con éxito;
  - el cambio de primario de una ruta.

  Un líder zombi (pausado, sin red el tiempo justo) que despierta no puede pisar al nuevo: su
  `UPDATE` no afecta a ninguna fila y la transacción se deshace. Lo peor posible es un webhook
  entregado dos veces. El contrato es al menos una vez: deduplicad por `id` del evento.
- **Idempotencia**. Cada `Idempotency-Key` guarda la instancia dueña. Si esa instancia muere a mitad,
  otra se queda la clave (dueña no vista en 15 s o más de 60 s), en una sola sentencia, sin carreras.
- **Relay**:
  - solo lo sirve el líder;
  - una instancia que no lidera **autentica** la petición antes de retenerla o pasarla al líder, así
    que un cliente sin credenciales no puede ocupar sus recursos;
  - una petición ya pasada por proxy no se vuelve a pasar (sin bucles);
  - al perder el lease, la instancia cierra sus conexiones de relay.
- **Configuración común**. Las instancias deben compartir:
  - la huella de la clave maestra (HMAC, nunca la clave);
  - el sufijo DNS, el issuer OIDC y el relay.

  Si no coinciden, la instancia no arranca (`cluster_config_mismatch`). `/healthz` da 503 en ese
  caso, por si se arrancara igualmente. Con PostgreSQL la clave maestra no se crea: debe existir y
  ser la misma en todas.
- **Mismo `-instance-id`**. Dos procesos con el mismo `-instance-id` no lideran a la vez: el segundo
  espera a que el primero lleve 15 s callado.
- **Límites de ritmo**. Son por instancia: con N instancias, hasta N veces el límite.

## 6. PostgreSQL: credenciales y transporte

- **La contraseña nunca va en `-db`**. Una URL con contraseña se rechaza (acabaría en `ps`, en los
  logs y en el historial). Fuentes, por orden:
  1. `-db-password-file` (0600);
  2. `PGPASSWORD`;
  3. `~/.pgpass`.
- **TLS por defecto**. Si la URL no dice `sslmode` y algún host no es local, relnet usa
  `sslmode=require`: falla cerrado en vez de mandar credenciales en claro. Para verificar el
  certificado del servidor, `sslmode=verify-full` con `sslrootcert`. Un `sslmode` explícito siempre
  gana.
- **Quien escribe en la base controla la red**. Puede:
  - dar de alta nodos;
  - aprobar rutas;
  - cambiar ACLs.

  Mínimos:
  - un usuario de PostgreSQL propio para relnet;
  - la base en una red privada;
  - copias de seguridad cifradas.

  Los secretos de webhooks y logins van sellados con la clave maestra, que no está en la base.
- **Lock de escritores y keepalives**. Una instancia colgada con el lock de escritores
  (`pg_advisory_lock` de sesión) bloquea las escrituras del clúster hasta que PostgreSQL da por
  muerta su conexión. Configurad `tcp_keepalives_*` en el servidor (OPERATIONS-HA.md).
- **Migración**. `relnet control migrate` se niega si alguna instancia se vio en el último minuto
  (copia en caliente = datos incoherentes). Copia en una transacción y verifica número de filas y
  hash por tabla antes de confirmar.

## 7. Ex-miembros con máquinas (M5.1, corregido)

- **Amenaza**. Hasta M5, `members` solo controlaba las altas nuevas por SSO. Sacar a alguien de
  `members` (o de un `group:`/`idp:` que lo hacía miembro) le dejaba sus máquinas ya dadas de alta
  en la red, con sus reglas `user:` y `*`, hasta que caducara su clave (`human_key_expiry`, 180 días
  por defecto). Un ex-empleado conservaba el acceso.
- **Corrección**. Un cambio de ACL que saca de `members` a personas con nodos activos en la red
  se rechaza (`409 members_have_nodes`, con la lista) salvo que se confirme con
  `?disable_nodes=true`; entonces la ACL nueva y la desactivación de sus nodos van en la **misma
  transacción** (no hay ventana en la que la ACL ya no lo incluya y sus nodos sigan dentro). Perder un
  grupo del IdP desactiva sus nodos en el inicio de sesión que lo revela, sin confirmación. Detalle
  en `docs/PROTOCOL-M51.md`.
- **Qué hace "desactivado"**. Sale de todos los maps y del relay (misma fuente: `policy.Compute`),
  su map queda sin peers ni rutas ni nombres de otros, deja de ser primario de sus prefijos y
  `access/check` responde `node_disabled`. Lo aplican los agentes de los demás: un nodo desactivado
  que ignore su map no gana nada, porque nadie lo tiene como peer.
- **Sin reactivación automática**. Volver a meter a alguien en `members` no reactiva nada: un admin
  llama a `enable`, que se niega (`409 not_member`) mientras el dueño no sea miembro.
- **Límites**. Quien ya no era miembro antes del cambio (nodos anteriores a M5.1) no cuenta como
  "deja de ser miembro": un admin los desactiva a mano (`relnet nodes disable`). Los grupos del IdP
  siguen sin refresco periódico (sección 4). Los nodos sin dueño SSO (auth keys) no dependen de
  `members`.

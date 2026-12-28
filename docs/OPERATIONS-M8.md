# Operar M8: releases, servicio, actualizaciones y sitios

Qué hace falta para publicar una release, actualizar los agentes desde el control y unir oficinas, también las que
tienen la misma red. El protocolo está en [PROTOCOL-M8.md](PROTOCOL-M8.md); los riesgos, en
[SECURITY-M8.md](SECURITY-M8.md); lo propio de varias instancias, en [OPERATIONS-HA.md](OPERATIONS-HA.md).

## 1. Publicar una release

**Una sola vez**: crear la clave, en una máquina que no sea ni el control ni la de CI, y poner la pública en
`internal/buildinfo/releasekey.go`. Mientras los huecos estén vacíos, un binario `vX.Y.Z` no acepta ninguna firma.

```sh
openssl genpkey -algorithm ed25519 -out release.pem && chmod 600 release.pem
openssl pkey -in release.pem -pubout -outform DER | tail -c 32 | base64    # la pública
```

**Cada release en GitHub**: sube un tag `vX.Y.Z` de un commit de `main` con `ci` y `heavy` en verde. `release.yml`
compila y deja un borrador sin firmar y sin notas. Escribe en él qué cambia, en inglés y como lista: es lo que sale en
relnet.dev/changelog. Después, en la máquina que puede leer la clave:

```sh
git fetch --tags && scripts/publish-release.sh -k /Volumes/clave/release.pem v0.8.0
```

El script comprueba que hay notas y el origen, recompila el tag y compara los binarios, firma, sube `manifest.json.sig` y pregunta antes
de publicar. Conecta el disco de la clave solo cuando lo pida.

**Sin GitHub**, con el árbol limpio y el tag puesto:

```sh
scripts/build-release.sh -k release.pem v0.8.0        # bin/release/v0.8.0: binarios, SHA256SUMS, manifest.json y .sig
relnet release verify bin/release/v0.8.0              # con las claves compiladas (-key-pub BASE64: con otra)
```

- Sin `-k` la release sale sin firmar y nadie la instala. Se firma después, offline, con
  `relnet release sign -key release.pem DIR`.
- Solo se firman versiones `vX.Y.Z`: `v0.8.0-test` compila, pero no genera manifiesto.
- Para cambiar de clave: publica una release con la siguiente clave compilada, espera a que todos los agentes la
  tengan y firma con ella solo entonces.

**En el control**:

```sh
relnet control ... -update-source dir:/srv/relnet-releases/v0.8.0        # o https://espejo/manifest.json
relnet release status                                                    # latest, signature, stored, error
```

- No hay valor por defecto: sin `-update-source` no hay ninguna petición. No se puede usar junto a
  `-update-check-url` (M7), que solo avisa. `-update-check=false` apaga las dos.
- El control lee la fuente al arrancar y cada hora. Si un binario no se pudo guardar, lo reintenta a los 10 minutos.
- "La más nueva" es la del último manifiesto verificado de la fuente. Si retiras una release y la fuente vuelve a
  ofrecer la anterior, el control sigue a la fuente. Nadie baja de versión por eso.
- No republiques la misma versión con otro contenido: un agente a mitad de descarga fallará.
- **Espacio**: los binarios ocupan 22-24 MB cada uno, unos **92 MB por versión** (cuatro plataformas) en la base de
  datos, y van en sus copias. Se guardan las 2 últimas versiones y las que algún nodo tenga pendientes.

## 2. El agente como servicio

Solo se actualiza desde el control un agente instalado con `relnet service`. Un `relnet up` a mano sigue funcionando,
pero sale como `update_blocked: no_supervisor`.

```sh
sudo relnet service install -authkey-file key.txt -- -control https://ctl.empresa.com -advertise-routes 10.1.0.0/24
sudo relnet service install -- ...          # otra vez: argumentos nuevos y reinicio
sudo relnet set -exit-node db1              # cambia solo esa opción, conserva las demás y reinicia
relnet service status
sudo relnet service uninstall [-purge]
```

- Copia el binario a `/usr/local/libexec/relnet/relnet` (con un enlace en `/usr/local/bin/relnet` para la CLI),
  guarda los argumentos en `/etc/relnet/up.args` y la auth key en `/etc/relnet/authkey` (0600), y crea la unit de
  systemd o el daemon de launchd. Una instancia por máquina.
- **`/usr/local/libexec/relnet` y los directorios de encima tienen que ser solo de root**, o `install` se niega: el
  servicio corre como root lo que haya ahí. `/usr/local/bin` puede ser de un usuario (Homebrew en un Mac Intel).
- Un agente instalado con un instalador anterior (binario en `/usr/local/bin`) se mueve al volver a ejecutar el
  instalador: reinstala el servicio con los mismos argumentos.
- `install` revisa los flags de `up`, pero no ve un último flag sin valor ni dos flags incompatibles entre sí: esos
  errores salen en el log del servicio (`journalctl -u relnet`, o `/var/log/relnet.log` en macOS).
- `uninstall` conserva el binario y el estado. `-purge` los borra de la máquina, pero **no** quita el nodo del control:
  antes, `relnet down -leave`.
- En Linux, un nodo expulsado o con la clave reutilizada no se reinicia en bucle. launchd no tiene equivalente: en
  macOS se reintenta.

## 3. Actualizar los agentes

```sh
relnet network update lab -auto-update notify            # off | notify (por defecto) | auto
relnet nodes update -network lab db1 -version latest     # o vX.Y.Z; también para ir a una más vieja
relnet nodes update -network lab db1 -cancel
relnet nodes list -network lab                           # estado y motivo de bloqueo
```

| `auto_update` | Qué hace |
|---|---|
| `off` | ni avisa; un admin puede ordenar igual |
| `notify` | marca los nodos con una versión anterior; un admin da la orden |
| `auto` | un canario y, cuando termina, tandas del 10 % (mínimo uno). Se para en el primer fallo |

- **Qué es un fallo**: lo dice el agente, o pasan 10 minutos sin avanzar en `downloading` o `applying`. Un nodo apagado
  puede estar `pending` sin límite.
- El binario nuevo tiene 60 s para recibir un mapa, aplicarlo y que el control acepte su versión. Si no, la máquina
  vuelve sola al anterior y el nodo sale `failed` con `rolled_back: …`.
- **`auto` parado**: sigue con una release nueva o cuando un admin borra el fallo (`-cancel`). Las órdenes del propio
  escalonado que no han empezado se retiran solas; las de un admin, no.
- Cancelar una orden del escalonado con la red en `auto` no deja fuera al nodo: vuelve a ser candidato. Para eso, quita
  `auto`.
- Con `applying` no se puede cancelar ni cambiar de versión (`409 conflict`).
- Se puede repetir una orden de la misma versión sin esperar: cada una lleva su identificador.

| `update.error` empieza por | Qué mirar |
|---|---|
| `bad_signature:` | la firma no es de una clave compilada en **ese** agente, o el binario no casa con el manifiesto |
| `no_asset:` | la release no trae binario para su plataforma |
| `rolled_back:` | `crash_loop` = el binario nuevo no arranca; `deadline` = no llegó a estar sano en 60 s |
| `interrupted:` | la máquina se paró antes del cambio; sigue con el binario de antes |
| `timeout:` | 10 minutos sin noticias del agente |

## 4. Oficinas con IPv6

Como en M7, con prefijos IPv6 y solo en Linux. La red tiene que tener IPv6 (`relnet network update lab -ipv6 on`).

```sh
relnet up -advertise-routes 10.1.0.0/24,fd10:a::/64 -lan-ingress fd10:a::/64 ...
```

- Una oficina solo con direcciones ULA, sin IPv6 hacia Internet, también vale: reenviar IPv6 ya no exige salida.
- Los dos extremos necesitan un agente M8. Si uno es M7, la regla IPv6 no se aplica.
- Un nodo de salida siempre disfraza, también con `-snat-subnet-routes=false`.

## 5. Dos oficinas con la misma red (4via6)

Las dos tienen `192.168.1.0/24`. Cada router lleva el número de su oficina (de 1 a 4294967295):

```sh
relnet routes site -network lab r1 7
relnet routes site -network lab r2 8          # off = quitar el sitio
```

```json
{"hosts": {"host:impresora": "192.168.1.10/32"},
 "rules": [{"src": ["tag:soporte"], "dst": ["host:impresora@site:8"], "ports": [443]}]}
```

```sh
curl https://192-168-1-10-via-8.mesh/         # la impresora de la oficina 8
relnet access check -network lab -from node:portatil -to 192.168.1.10@site:8 -port 443
```

- **Al poner el segundo sitio, la IP normal deja de funcionar** para todos, agentes M7 incluidos, aunque solo una
  oficina esté encendida. Cambia antes la ACL a `@site:N`; `relnet routes site` avisa.
- **Excepción**: si otro router ofrece un prefijo más amplio (`192.168.0.0/16`), la IP normal va por él, como en M7, y
  no a ninguna de las dos oficinas. Lo avisan la ACL y `relnet routes site`.
- Varios routers de la misma oficina llevan el **mismo** número y se relevan entre sí. Actualiza todos a M8: si el
  primario no sabe 4via6, nadie llega a ese sitio aunque el otro sí sepa.
- Quien llega necesita agente M8, IPv6 y, en Linux, `-accept-routes`. Solo sirven sitios los routers Linux.
- Solo se llega desde nodos de la malla. Una LAN no puede ser origen hacia `@site:N`, y los accesos temporales
  (`relnet access create`) no lo admiten.
- La oficina ve la IP de su router, nunca la de quien llega.
- `409 site_conflict`: la ACL nombra ese sitio y este es su último router. Cambia antes la ACL.

## 6. Límites conocidos

- **`accept_ra=2` solo en la interfaz de la ruta por defecto.** Con el reenvío IPv6 encendido, Linux deja de aceptar
  anuncios de router en las demás: otra interfaz que coja su IPv6 por SLAAC la pierde al caducar. Ponle dirección
  estática, o a mano `sysctl net.ipv6.conf.<interfaz>.accept_ra=2`. Un router con sitio enciende ese reenvío aunque
  solo anuncie rutas IPv4.
- **Un ping IPv6 fragmentado** (más de 1232 bytes de datos) a una dirección de sitio no funciona. TCP, UDP y el ping
  normal sí.
- Un prefijo **IPv6** repetido en dos sitios no lo sirve nadie: `@site:N` es solo para IPv4. Tampoco entra en la malla
  nadie desde una LAN de origen repetida.
- `relnet routes check-return` al arrancar comprueba la ruta de vuelta solo para IPv4.
- Actualización con launchd (macOS) sin probar en una máquina real todavía (`scripts/spike-selfupdate-macos.sh`).
- El control no se actualiza solo: lo ordena un admin desde el panel (tarjeta "Update available", o Settings → Server) o
  volviendo a ejecutar el instalador. Desde el panel solo con SQLite e instalado con el instalador; con varias instancias,
  a mano. Cómo va: `journalctl -u relnet-control-update`.
  - El control no es root: solo deja la versión en `/var/lib/relnet-control/update.request`. La unit
    `relnet-control-update`, que sí lo es, comprueba la firma, copia la base de datos en
    `/var/lib/relnet-control/update-backup`, instala y, si la versión nueva no responde, vuelve a la anterior con su base
    de datos. Nunca baja de versión.
  - El instalador pone `-update-source` con las releases de GitHub, que se consultan cada hora; con `--no-update-check`
    pone `-update-check=false`. Un admin también la apaga y la enciende en Settings → Server; con `-update-check=false`
    no se puede encender desde ahí. Al volver a ejecutarlo en un servidor que no tenía ninguna de las dos, la añade.
  - Prueba completa, en Docker: `scripts/control-update-check.sh`.

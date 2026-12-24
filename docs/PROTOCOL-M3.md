# relnet M3 — protocolo de NAT traversal (congelado en F0)

Contrato de cable entre agentes y control para el relay, STUN y los probes. Lo citan
`api/openapi.yaml` (0.3.0, `GET /v1/relay`) y los `iface.go` de `internal/{relay,stun,probe,pathsel,pathbind}`.
Solo el integrador lo cambia. Todos los enteros multibyte van en **big endian**. Los vectores hex
del final son normativos: las implementaciones (A, P) los incluyen como tests.

## 1. Demux del datagrama UDP

Un único socket UDP por agente lleva WireGuard, STUN y probes. Cada datagrama recibido se clasifica
en este orden:

| Clase | Regla | Código |
|---|---|---|
| probe | empieza por `RLNP\x01` (`52 4c 4e 50 01`) | `probe.Is` |
| STUN | Binding success response: `stun.Is` (`len ≥ 20`, `b[0] & 0xC0 == 0`, cookie `21 12 a4 42` en `b[4:8]`) **y** tipo `0x0101` (`b[0:2] == 01 01`) | pathbind (B) |
| WireGuard | `len ≥ 4`, `b[0] ∈ {1,2,3,4}` y `b[1:4] == 00 00 00` | pathbind (B) |
| resto | drop + contador | pathbind (B) |

Con esa regla las clases son disjuntas: un probe empieza por `0x52` (ni 1-4 ni dos bits altos a 0);
una Binding response empieza por `01 01` (`b[1] ≠ 0`, no es WG). `stun.Is` **solo no basta**: un
mensaje WireGuard `01 00 00 00` cuyo índice de emisor sea `21 12 a4 42` también lo cumple (lo encontró
`FuzzDemux`). El socket del agente solo espera respuestas STUN; las requests (`0x0001`) solo las
atiende el servidor STUN del control, que usa `stun.Is` sobre un socket propio.

## 2. Probes

### 2.1 Claves

- Cada agente con NAT traversal genera al arrancar una clave X25519 **efímera** (`probe.Key`), solo
  en memoria (nunca en `state.json` ni en logs), y publica la pública como `probe_key` (base64
  estándar, 32 B) con `PATCH /v1/self` después de montar el dataplane. Debe ser distinta de la
  clave WireGuard. `probe_key: null` = peer legacy (kernel o agente M2): solo directo.
- Clave simétrica por par: `K = HKDF-SHA256(secret = X25519(priv, peerPub), salt = "relnet-probe/1",
  info = min(pubA, pubB) ‖ max(pubA, pubB), L = 32)`, con el orden lexicográfico de bytes de las
  dos públicas (ambos extremos derivan la misma `K`). Se cachea por peer.
- Cifrado: AES-256-GCM con `K`, nonce aleatorio de 12 B por mensaje.

### 2.2 Formato

```
probe = "RLNP\x01"(5) | sender probe pub(32) | nonce(12) | AES-256-GCM(K, nonce, plaintext, aad)
aad   = "RLNP\x01" | sender probe pub            (los 37 primeros bytes)
```

`probe.HeaderLen = 49`, `probe.Overhead = 65` (cabecera + tag de 16 B).

Plaintext:

```
plaintext = kind(1) | txid(12) | body
addr      = family(1: 4 | 6) | ip(4 | 16) | port(2)
```

| kind | Mensaje | body | Uso |
|---|---|---|---|
| 1 | `ping` | vacío | "¿me oyes por este camino?"; txid aleatorio del emisor |
| 2 | `pong` | `addr` = observed | respuesta a un ping: mismo txid; observed = `ip:port` de origen del ping tal como lo vio quien responde |
| 3 | `callme` | `count(1) ≤ 8` + `count × addr` | por el relay: "sondéame ya en estos candidatos"; txid aleatorio |

IPv4 siempre como `family 4` (nunca mapeada en v6). Cualquier otra longitud, `kind` o `family`
desconocidos, `count > 8` o bytes sobrantes → el mensaje se descarta. **Sin timestamps**: nada
depende del reloj entre nodos.

### 2.3 Reglas al abrir

- Solo se aceptan emisores cuya `probe_key` está en el netmap actual (`Box.SetPeers`); el resto,
  basura o tag inválido → drop.
- **Anti-replay**: un txid ya visto de ese emisor (LRU acotada por peer) → drop.
- **Promoción a directo**: solo con un `pong` autenticado cuyo txid sea un ping **propio pendiente**
  enviado a esa dirección. Un pong desconocido o repetido no cambia nada.
- **Peer-reflexivo**: un `ping` autenticado desde una `ip:port` desconocida añade esa dirección como
  candidato de ese peer y provoca un ping inmediato de vuelta (`pathsel.Selector.PingFrom`).
- **`observed` de un pong** es solo pista local: se publica en `discovered_endpoints` únicamente si
  su IP coincide con el mapeo STUN obtenido del control.
- **`callme`**: como mucho 8 candidatos; el receptor descarta los cuya IP no figure ya en la entrada
  de ese peer en el netmap (endpoints u observed): nunca se sondea una IP que el control no conozca
  (anti-reflexión).

### 2.4 Atribución en Receive (pathbind)

Para peers **con** `probe_key`, la `ReceiveFunc` del Bind devuelve **siempre** el endpoint virtual
del peer (nunca la dirección real), atribuyendo el paquete WireGuard por, en orden:

1. camino directo confirmado (pong) con esa `ip:port`,
2. `src` del frame `recv` del relay,
3. dirección peer-reflexiva aprendida de un ping autenticado.

Un paquete WG por UDP que no se atribuye así:

- origen que es candidato (en el netmap) de un peer con `probe_key`, sin camino confirmado → drop +
  contador (puede ser de ese peer: nunca se le da a WireGuard con la dirección real);
- origen ambiguo entre peers con `probe_key` (dos con la misma `ip:port` de LAN) → solo vale el
  camino confirmado por pong;
- mensaje con índice receptor (tipos 2, 3 y 4) igual a un índice de emisor que **nosotros** pusimos
  en un handshake (tipos 1 y 2) enviado a un peer con `probe_key` en los últimos 10 min → drop (es
  tráfico de ese peer desde un origen desconocido);
- sin ningún peer legacy en el netmap → drop (todo paquete sería de un peer con `probe_key`);
- en otro caso (candidato de un peer **legacy**, ambiguo entre legacy, u origen desconocido) → se
  entrega con el **endpoint real**, como el Bind por defecto: WireGuard lo empareja con su peer por
  criptografía y aplica su roaming y la rotación M2. Así un peer legacy (backend kernel o agente M2)
  tras un NAT que cambia de puerto sigue funcionando con un nodo userspace M3.

El roaming de wireguard-go nunca sustituye el endpoint virtual por tráfico de datos de un peer con
`probe_key` (spike SP1). El único hueco es una **initiation** (tipo 1, sin índice receptor) de un
peer con `probe_key` desde un origen desconocido en una red con peers legacy: no se puede atribuir
sin la clave estática, se entrega con la dirección real y WireGuard puede mover ese peer; la red de
seguridad del agente (reafirmar `endpoint = virtual` si el readback difiere) lo devuelve al virtual
sin perder la sesión.

### 2.4.1 Handshakes cruzados (pathbind)

Si los dos extremos de un par inician a la vez (WireGuard lo hace con el primer paquete que envía y
las idas y vueltas del relay ensanchan la ventana), cada uno consume la initiation del otro, ambos
descartan las respuestas y el par queda sin sesión hasta la retransmisión a los 5 s (SP1). Para
peers con `probe_key`, el extremo con la `probe_key` **menor** (orden lexicográfico de bytes,
"ganador") mantiene un solo handshake en vuelo por peer: descarta la initiation del peer mientras
la suya está en vuelo (< 1 s; el peer responde a la suya) y no envía la suya mientras la del peer
está en vuelo (responde a la del peer). El otro extremo se comporta como WireGuard normal. No cambia
el formato de cable ni afecta a peers legacy; un nodo que no conoce su propia `probe_key` no arbitra.

### 2.5 Endpoint virtual

Peer `idx` (1, 2, …, asignado al aparecer y estable mientras exista) → `[fd52:4c4e:6574::<idx>]:1`
(`pathbind.VirtualPrefix = fd52:4c4e:6574::/48`, `idx` en los 64 bits bajos). Una ULA con puerto 1
pasa la validación y el readback de `internal/wg` sin tocarlo.

### 2.6 Calendario y fallo de camino (`pathsel`, defaults de `pathsel.Config`)

- Al aparecer un peer o cambiar sus candidatos: pings a todos los candidatos en 0, 0,2, 0,5, 1, 2 y 4 s;
  después cada 25 s, o cada 2 s mientras haya tráfico WG con el peer.
- Arranque (P21, híbrido): peer con endpoint anunciado (`-endpoint`) → directo desde el primer
  paquete, y relay si no hay pong en 3 s; el resto → relay desde el principio y sube a directo con
  el primer pong válido.
- Fallo: con tráfico, ping cada 2 s; sin pong en 1 s → modo acelerado (ping cada 1 s); 3 pérdidas
  seguidas → relay (≤ ~5 s con tráfico; sin tráfico, ping cada 25 s → ≤ ~28 s).
- Entre directos: menor RTT, con histéresis del 20 % y un tiempo mínimo en el camino actual.
  Directo siempre que haya pong, aunque el relay tenga menos RTT (P10).

## 3. Relay

### 3.1 Transporte: WebSocket mínimo (RFC 6455)

`GET /v1/relay` sobre **HTTP/1.1** (HTTP/2 no admite Upgrade: el cliente ofrece solo `http/1.1` en
ALPN, o ninguno; `net/http` ya manda las peticiones con `Upgrade` por una conexión HTTP/1 sin ALPN,
spike SP3).

Petición:

```
GET /v1/relay HTTP/1.1
Authorization: Bearer rln_...
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: <base64 de 16 bytes aleatorios>
Sec-WebSocket-Protocol: relnet-relay.v1
```

Orden de comprobaciones del servidor:

1. relay apagado → `503` `relay_disabled`;
2. node key inválida, nodo borrado o caducado → `401` `unauthorized`, **nunca** `101`;
3. no es un Upgrade WebSocket v13 con subprotocolo `relnet-relay.v1` → `426` (`invalid_request`,
   cabecera `Upgrade: websocket`);
4. relay en su tope de conexiones (`MaxConns`, y el nodo no tiene ya una que reemplazar) → `503`
   `relay_full` (el agente reintenta con backoff, como cualquier 503);
5. `101 Switching Protocols` con `Upgrade: websocket`, `Connection: Upgrade`,
   `Sec-WebSocket-Accept = base64(SHA-1(key ‖ "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))` y
   `Sec-WebSocket-Protocol: relnet-relay.v1`; hijack de la conexión.

Subconjunto WebSocket tras el `101`:

- Cada frame relnet (§3.2) viaja en **un** mensaje binario (opcode `0x2`) con FIN, sin fragmentar,
  sin extensiones (ni compresión) y con los bits RSV a 0. Cliente → servidor **enmascarado**
  (máscara aleatoria por mensaje), servidor → cliente sin máscara (RFC 6455 §5.3).
- Longitud de payload WS ≤ 3 + 65535. Mensaje de texto, fragmentado, más largo o sin la máscara
  correcta → error de protocolo: se cierra la conexión.
- Frames de control WS: `ping` → se responde `pong`; `close` → se responde `close` y se cierra.
  El keepalive propio de relnet usa los frames `ping`/`pong` de §3.2 (independiente del transporte).

### 3.2 Frames relnet

```
frame = type(1) | len(2) | payload(len)        len ≤ 65535 (relay.MaxPayload)
```

| type | Nombre | Sentido | payload |
|---|---|---|---|
| 1 | `send` | c → s | `dst wgkey(32) | paquete` |
| 2 | `recv` | s → c | `src wgkey(32) | paquete` — `src` lo pone **el servidor** a partir de la node key autenticada |
| 3 | `ping` | ambos | 8 bytes opacos |
| 4 | `pong` | ambos | los mismos 8 bytes del ping |
| 5 | `peer_gone` | s → c | `key(32) | reason(1)`: 1 = `not_here` (sin conexión al relay), 2 = `denied` (no te ve) |
| 6 | `close` | s → c | `reason(1)`: 1 = `replaced`, 2 = `removed`, 3 = `idle`, 4 = `shutdown`, 5 = `denied` (fallo al autorizar: fail closed) |

Los paquetes de `send`/`recv` son datagramas WireGuard o probes, opacos para el relay. Tipo
desconocido o `len` incoherente → error de protocolo (cierre).

### 3.3 Semántica

- **Una conexión por nodo**: una nueva reemplaza a la anterior (`close{replaced}`).
- **Autorización** (P5): un `send` a `dst` se reenvía solo si `dst` es un nodo de la misma red que
  se ve con el emisor en el netmap, en cualquier sentido (`visibleTo` del control, la misma
  función que el netmap). El set de pares se lee de una caché por red (un `visibleTo` por cambio de
  mapa y red) y se recalcula en cada bump. Si no se puede calcular → se cierra la conexión
  (`close{denied}`). Tokens API no pueden usar el relay.
- Destino no autorizado → drop + contador `DropNotPeer` y `peer_gone{denied}`; destino sin conexión →
  drop y `peer_gone{not_here}`; como mucho **un aviso por destino cada 5 s**.
- Al borrar un nodo o su red, o al expirar, su conexión se cierra (`close{removed}`, < 1 s). Revocar
  un grant deja de reenviar entre ese par en < 1 s. La **caducidad** de un grant o de un nodo no es una
  escritura: la detecta el barrido del control (`-sweep`, 1 s por defecto), que hace el bump; hasta
  entonces el relay puede seguir reenviando ese par (retraso ≤ un periodo de barrido, igual que el
  network map). La barrera final sigue siendo el filtro del destino, que aplica la caducidad con su
  propio reloj.
- **Límites** (defaults P17/P22): token bucket por nodo 1 MiB/s con ráfaga de 4 MiB, bucket global
  64 MiB/s (`-relay-max-rate`), 10 000 conexiones, cola de salida de 256 paquetes por conexión
  (drop-tail: un receptor lento no frena a nadie). Lo que excede → drop + contador.
- **Keepalive**: el servidor manda `ping` cada 30 s; sin tráfico en 2 min → `close{idle}`.
- Relojes: rate, idle y ping del relay van con **reloj real**.
- El relay ve quién habla con quién, cuándo y cuánto; nunca contenido (WireGuard y probes van
  cifrados extremo a extremo).

### 3.4 Uso por el agente

- `NetMap.relays[]` (`{id, url, stun[]}`); `[]` = sin relay ni STUN (comportamiento M2).
- `url` relativa (`/v1/relay`) se resuelve contra la URL `-control` (`controlclient.ResolveURL`).
  El agente **solo** usa relays con el mismo host que `-control` (nunca manda `rln_` a otro origen) y
  rechaza `http://` fuera de loopback salvo `-insecure` (P18).
- `401` del relay = error permanente (`relay.ErrUnauthorized`); el resto → reconexión con backoff y
  jitter. Mientras el relay no está arriba al arrancar, el Bind guarda hasta 8 paquetes por peer
  durante 2 s.

## 4. STUN (subconjunto de RFC 5389)

- Solo **Binding**: request `0x0001`, success response `0x0101`, cookie `0x2112A442`, txid de 12 B.
- La respuesta lleva un único atributo `XOR-MAPPED-ADDRESS` (`0x0020`): v4 → 32 B, v6 → 44 B
  (`stun.ResponseLen4/6`). Al parsear se ignoran los atributos desconocidos.
- **Regla ratio-1** (anti-amplificación): el servidor responde solo si `len(request) ≥
  len(response)`. El cliente relnet rellena su request con un atributo `PADDING` (`0x0026`, RFC 5780)
  hasta **64 B** (`stun.RequestLen`). Un request genérico de 20 B no recibe nada: no somos un STUN
  público.
- Limiter del servidor: por IP de origen en una LRU de tamaño fijo (la IP es falsificable: memoria
  acotada) + tope global de paquetes por segundo.
- Servidor: el control en UDP `:3478` (`-stun-listen`, `""` = apagado), anunciado en
  `relays[].stun`. Regla de anuncio: si escucha en una IP concreta se anuncia `ip:puerto` tal cual;
  si escucha en todas (`:3478`, `0.0.0.0`, `[::]`) se anuncia `":puerto"` y el agente usa el host de
  su URL `-control`. Con `-relay=false` el STUN sigue sirviendo (p. ej. segundo STUN del lab NAT),
  pero `relays` va vacío y no se anuncia. El agente pregunta desde el **mismo socket que
  WireGuard** cada 25 s y al cambiar de red.

## 5. Vectores (hex)

### 5.1 Probe

Claves X25519 crudas (escalar de 32 B tal como lo acepta `crypto/ecdh`):

```
privA      0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
pubA       07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c
privB      4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60
pubB       64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d48466
X25519     26c2c17fdb82161cb21ad16e721315355b64d1763119b10bfc962530dc7cc163
K (HKDF)   d33620453682f4de370f7db0cafaddb48b98d7377dfc0275a837e718c7f8a5ab
```

`pong` de A a B, txid `a0…ab`, observed `203.0.113.7:41641`, nonce `909192939495969798999a9b`:

```
plaintext  02 a0a1a2a3a4a5a6a7a8a9aaab 04 cb007107 a2a9
packet     524c4e5001
           07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c
           909192939495969798999a9b
           fff03533dee2532b76ec1db3ec93f15a6db14f8e2502c4ca7ddca6b1ebe28bfec92ef5eb   (85 B)
```

`ping` de A a B, txid `b0…bb`, nonce `c0c1c2c3c4c5c6c7c8c9cacb`:

```
plaintext  01 b0b1b2b3b4b5b6b7b8b9babb
packet     524c4e5001
           07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c
           c0c1c2c3c4c5c6c7c8c9cacb
           3a062204b6fb08569dd50c0862eee36c35b575e1d86ca526a2ad8e1ada                 (78 B)
```

B abre ambos con `privB` (mismo `K`); cambiar un solo bit del paquete hace fallar el tag.

### 5.2 STUN (txid `0102030405060708090a0b0c`)

Request relnet (64 B, `PADDING` de 40 B):

```
0001 002c 2112a442 0102030405060708090a0b0c
0026 0028 00000000000000000000000000000000000000000000000000000000000000000000000000000000
```

Binding response, mapeo `192.0.2.3:51881` (32 B):

```
0101 000c 2112a442 0102030405060708090a0b0c
0020 0008 0001 ebbb e112a641
```

Además, los ejemplos de respuesta IPv4 e IPv6 de RFC 5769 §2.2-2.3 deben parsear a
`192.0.2.1:32853` y `[2001:db8:1234:5678:11:2233:4455:6677]:32853` (test en `internal/stun`).

### 5.3 Frames del relay

Paquete `deadbeef`, claves `11…11` y `22…22`:

```
send       01 0024 1111111111111111111111111111111111111111111111111111111111111111 deadbeef
recv       02 0024 2222222222222222222222222222222222222222222222222222222222222222 deadbeef
peer_gone  05 0021 1111111111111111111111111111111111111111111111111111111111111111 02
```

El mismo `send` como mensaje WebSocket del cliente con máscara `01020304`, y el `recv` como mensaje
del servidor:

```
cliente    82 a7 01020304 0002271510131215101312151013121510131215101312151013121510131215101312daacbcec
servidor   82 27 0200242222222222222222222222222222222222222222222222222222222222222222deadbeef
```

## 6. Spikes de F0 (resultado)

- **SP1** (`internal/pathbind/spike_test.go`): wireguard-go acepta un Bind propio con el peer en
  `[fd52:4c4e:6574::1]:1`; handshake por relay, conmutación a UDP sin nuevo handshake
  (`last_handshake` estable), TCP sin cortes (hueco máximo ~13 ms) y el endpoint sigue siendo el
  virtual tras recibir por UDP. El primer handshake tarda ~5 s (REKEY_TIMEOUT) porque los dos
  extremos inician a la vez; B lo mide con el Bind real (`wg.deferKeepalives` sigue activo).
- **SP2** (`scripts/spike-nat.sh`, root vía `scripts/dev-linux.sh`): `MASQUERADE` conserva el puerto
  (EIM), `--random-fully` asigna uno por destino (APDM); punch pr↔pr OK, pr↔sym KO. pr↔pr con el
  paquete del peer primero: OK si el router tira el UDP entrante (la entrada conntrack no se
  confirma); KO si lo acepta (colisión: el SNAT da otro puerto al flujo). netsim lo modela con
  `Router.SetConflictOnUnsolicited`; en la matriz de §8 del plan, pr↔pr = "direct o relay" según el
  router.
- **SP3** (`internal/relay/spike_test.go`): handshake WebSocket stdlib sobre TLS con h2 ofrecido;
  10 000 mensajes binarios ida y vuelta, con cliente fijado a `http/1.1` y con el cliente h2 por
  defecto (las peticiones con `Upgrade` van por HTTP/1 sin ALPN).
- **SP4** (`internal/probe/spike_test.go`): X25519 + HKDF + AES-256-GCM de stdlib; seal+open de
  200 B ≈ 0,4 µs en M4, derivación por peer ≈ 23 µs; `go mod tidy` sin cambios.

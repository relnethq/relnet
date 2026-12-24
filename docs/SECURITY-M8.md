# Seguridad de M8

Qué cambia en el modelo de amenazas con M8 y qué defiende cada pieza. El resumen está en el README
("Modelo de amenazas (M8)"); el protocolo, en [PROTOCOL-M8.md](PROTOCOL-M8.md); la operación, en
[OPERATIONS-M8.md](OPERATIONS-M8.md). Lo de [SECURITY-M7.md](SECURITY-M7.md) sigue en vigor salvo donde
esto lo amplía.

## 1. En quién se confía para cambiar el binario de un agente

Actualizar un agente desde el control es ejecutar código como root en esa máquina. La cadena es esta:

1. La **clave privada de release** (ed25519) está en un fichero offline, fuera del repositorio. Firma `manifest.json`, que
   lleva el tamaño y el sha256 de cada binario.
2. Las **claves públicas** (actual y siguiente) van compiladas en cada binario (`internal/buildinfo/releasekey.go`).
   Hoy solo está puesta la actual. Un binario `vX.Y.Z` sin ninguna no acepta ninguna firma.
3. El **control** verifica la firma antes de guardar o servir nada, y la vuelve a verificar al leerla de la base.
4. El **agente** la verifica otra vez con sus claves compiladas **antes de pedir un solo byte**, y después el
   tamaño y el sha256 de lo que baja. El control no es raíz de confianza.

| Quién está comprometido | Qué puede hacer | Qué no puede hacer |
|---|---|---|
| El control, o su base de datos | **Retener** actualizaciones. Ordenar una versión **vieja firmada**: `downgrade` lo dice el control, no la firma. Mentir en `sha256`, `size` o `version` del mapa (el agente no los usa) | Instalar nada que no firme la clave de release |
| El espejo (`-update-source`) o la red hasta él | No publicar, u ofrecer otra versión firmada | Colar un binario: no casaría con el manifiesto firmado |
| Un admin del control | Ordenar cualquier versión firmada que el control tenga guardada, también una más vieja. Queda en `node.update_requested` con `by` | Lo mismo que el control |
| La **clave privada de release** | **Todo, en todos los agentes con `self_update`** | — |

La **primera instalación** (`install.sh`) también verifica la firma: el control que sirve `/install.sh` y
`scripts/release.sh` (`relnet release install-script`) rellenan `RELEASE_KEYS` con las claves compiladas, y el script
comprueba `manifest.json.sig` con OpenSSL 3 (`pkeyutl -verify -rawin`) y el sha256 del binario contra el manifiesto, no
contra `SHA256SUMS`. Sin claves compiladas lo avisa y no lo presenta como verificado; sin OpenSSL 3 (macOS trae LibreSSL)
se niega salvo `--insecure-skip-signature`. Lo que no cubre: si la versión sale de `relnet/latest` (y no la fija el
control), el espejo puede ofrecer una versión firmada más vieja.

Por eso la clave privada no va a la máquina de CI ni al control. Para cambiarla: publicar una release con la clave
siguiente compilada, esperar a que los agentes la tengan y firmar con ella solo entonces.

## 2. Filas nuevas del modelo de amenazas

| Amenaza | Defensa | Tests |
|---|---|---|
| Binario o manifiesto manipulado, o firmado por otra clave | Firma sobre los bytes exactos del manifiesto y la versión; formato estricto; nada del JSON se lee antes de verificar. En el control, sin `verified_at` el fichero no existe para nadie | `TestSP1_OneByteChanged`, `TestSP1_OtherKey`, `TestSP1_VersionMismatch`, `TestSP1_Malformed`, `TestREL_BadManifests`, `TestREL_BadBinary`, `TestM8Red_R_BadSignature`, `TestUPD_ApplyRefuses`, `TestM8Red_U_BadSignature` |
| La clave de desarrollo acaba en una release | Va aparte (`devKey`, solo con `-X`) y un binario `vX.Y.Z` la ignora; `build-release.sh` se niega a compilar con ella | `TestSP1_DevKeyNeverInReleaseBuild`, `TestREL_BuildReleaseRefuses` |
| Llevar un agente a una versión vieja con un fallo conocido | Solo si un admin **nombra** la versión; el escalonado nunca lo ordena; el agente lo rechaza sin `downgrade`. Contra un control comprometido no defiende (§1) | `TestREL_Downgrade`, `TestREL_RolloutCandidates`, `TestUPD_ApplyRefuses` |
| Un binario nuevo que no arranca deja la máquina incomunicada | Vuelta atrás por el lanzador, que ninguna actualización cambia: más de 3 arranques o 60 s sin estar sano. Un corte en cualquier paso deja un binario arrancable | `TestUPD_KilledAtEachStep`, `TestUPD_LauncherCountsStarts`, `TestUPD_LauncherDeadline`, `TestUPD_InterruptedRollback`, `TestUPD_GuardIsBounded`, `TestUPD_ConfirmNeedsTheDataplane`, `TestPrivilegedSystemd` |
| Una release mala llega a toda la red | `auto` empieza por un canario, sigue en tandas del 10 % y se para en el primer fallo; por defecto (`notify`) no se actualiza nadie sin un admin | `TestREL_Rollout`, `TestREL_RolloutDisconnected`, `TestM8Red_R_RolloutStopsAtFirstFailure` |
| Un usuario local cambia el binario entre la verificación y el arranque | `self_update` solo se anuncia si el binario, el lanzador y **sus directorios** son de root y nadie más puede escribir en ellos (§3), y si el padre del proceso es el PID 1 | `TestUPD_Supervised`, `TestUPD_NotSupervised` |
| Un nodo pide el binario de otro, o agota el control a descargas | La descarga va por el canal autenticado del nodo y solo da el binario de **su** orden; 50 descargas y 2 lecturas de trozo a la vez por instancia; por encima, `503` con `Retry-After` | `TestREL_ServeBinary` |
| Un informe viejo o repetido cambia el estado de una orden nueva | Cada orden lleva su identificador y el control ignora los informes de otra | `TestREL_ReportOfAnOldOrder`, `TestUPD_RollbackAndNewOrder` |
| El control sale a Internet sin que nadie lo pida | Sin `-update-source` (no hay valor por defecto) no hay ninguna petición; solo lee el líder; los agentes nunca salen | `TestREL_NoRequests`, `TestREL_Redirects` |
| Auth key del servicio a la vista | En `/etc/relnet/authkey` (0600), nunca en los argumentos ni en la unit | `TestUPD_InstallUninstall`, `TestUPD_Units` |
| Dos oficinas con la misma red: el tráfico llega a la equivocada | Configurada en dos sitios, **nadie** la sirve por su IP normal, aunque solo uno esté vivo; un router de un sitio nunca releva al de otro. Excepción conocida: un prefijo más amplio de otro router (§4) | `TestVIA_SitesAndHA`, `TestVIA_ConfiguredNotAlive`, `TestM8Red_A_TwoSitesSamePrefix`, `TestVIA_ComputeTable` |
| El sitio A recibe tráfico del B | El traductor solo acepta su propia /96 y orígenes de la /64 de la red; el filtro solo abre esa /96; lo que no sabe traducir lo tira y lo cuenta | `TestVIA_SitesNeverCross`, `TestVIA_SIITStrict`, `FuzzSIIT`, `TestVIA_EngineOwnSite`, `TestM8Red_F_ForwardOwnSite`, `TestPrivilegedM8` |
| Llegar por 4via6 a la malla, a loopback o a los servicios del propio router | Destinos de malla, loopback, multicast y 0/8 se tiran en el traductor; lo que sale de `relnet-via` hacia el propio router se tira en `input` | `TestVIA_SIITStrict`, `TestVIA_ForwarderSetVia`, `TestPrivilegedM8` |
| Un equipo de la LAN entra en el traductor con un origen de malla falsificado | Solo entra en `relnet-via` lo que viene del interfaz de la malla | `TestVIA_ForwarderSetVia`, `TestPrivilegedM8` |
| Encender el reenvío IPv6 abre más de lo pedido | No abre nada sin regla: ni malla → LAN, ni malla → Internet, ni LAN → malla. Al parar se restaura, también tras un cierre brusco | `TestVIA_ForwardingOpensNothing`, `TestVIA_SetViaForwarding6`, `TestSITE6_ExitStillNeedsUplink`, `TestPrivilegedM8` |
| IPv6 de oficina (site-to-site, IP real) sin filtrar en algún camino | Mismas reglas que IPv4, por familia, en nft y en el engine; fuera el `accept` general de IPv6 de la tabla userspace; `lan_src6` en los dos extremos o no hay regla | `TestSITE6_KernelGolden`, `TestSITE6_OwnTableNoBlanketAccept`, `TestSITE6_EngineLANSource`, `TestSITE6_EngineSite`, `TestM8StripForCaps`, `TestPrivilegedM8` |
| Un agente M7 recibe algo que no entiende y abre de más | Todo lo nuevo va detrás de su capacidad; una regla que se queda sin `dst` o sin `src_lan` se quita entera; el mapa de M7 sale byte a byte | `TestM8ContractM7Map`, `TestM8StripForCaps`, `TestVIA_M7AgentsSeeNoDifference` |
| Los nombres `…-via-N` desvelan sitios o salen a Internet | Un sitio que el nodo no alcanza da NXDOMAIN; la zona inversa de la /64 via nunca se reenvía | `TestVIA_DNSServer`, `TestVIA_DNSOwnSite` |

## 3. Root solo ejecuta binarios de directorios que solo escribe root

El servicio ejecuta `/usr/local/libexec/relnet/relnet` (junto al lanzador); `/usr/local/bin/relnet` es solo un enlace
para la CLI, porque ese directorio puede ser de un usuario (Homebrew en un Mac Intel, Debian antiguo con
`root:staff 2775`) y quien lo escribe podría poner otro binario que root ejecutaría.

- `relnet service install` y el instalador se niegan a instalar si `/usr/local/libexec/relnet`, o cualquier directorio
  por encima, no es de root o lo puede escribir otro (salvo un directorio sticky como `/tmp`).
- Antes de cada actualización el agente vuelve a comprobar el dueño y los permisos del binario, del lanzador, de sus
  directorios y de los de encima. Si algo falla, sale como `update_blocked: no_supervisor` y su log dice qué fichero
  es y por qué.
- El instalador, como root, ejecuta siempre la ruta de `libexec`, nunca el enlace.

## 4. Riesgos aceptados

- **Rotar una clave no cierra la conexión de relay** (`Rekey`; decisión consciente). Antes, rotar obligaba a
  autenticarse otra vez. Ahora la conexión abierta pasa a la clave nueva. Si alguien robó la credencial del nodo y
  **ocupa su conexión de relay**, la conserva después de la rotación, también pasado el solape, hasta que se cierre o
  el nodo reconecte. **No puede leer el tráfico** (va cifrado por WireGuard con la clave nueva), pero **sí retener
  paquetes** que iban a ese nodo por el relay. Se corta borrando o deshabilitando el nodo. Se sigue cerrando al borrar
  el nodo, al caducar su clave o si el nodo reconecta.
- **Un prefijo más amplio de otro router atiende la IP normal de una red repetida** (p. ej. `192.168.0.0/16`), como en
  M7. Quien use la IP normal no llega a ninguna de las dos oficinas, sino a ese router, si la ACL lo permite. La ACL y
  `relnet routes site` lo avisan.
- **4via6 siempre disfraza**: la oficina ve la IP de su router, no quién le habla. Quién fue se sabe por la ACL.
- **La LAN sigue siendo frontera de confianza**, también con IPv6: un equipo puede usar la IP de otro de su misma LAN.
- **Los binarios viven en la base de datos**, así que entran en sus copias. No son secretos; su integridad la da la
  firma, no la base.

## 5. Cambios de comportamiento a conocer

- Al poner el segundo sitio a una red repetida, quien usaba la IP normal deja de llegar, incluidos los agentes M7.
- `access/check` de un nodo hacia un router contaba como acceso al propio router las reglas sobre lo que hay detrás.
  Decía "permitido" y el mapa no lo daba. Venía de M5 y está arreglado.
- Un nodo efímero que se actualiza no se da de baja.

# Migración Rust, fase 3b: decoders de aplicación y feeds (2026-12-24)

Esta fase porta dos cosas:

- Los decoders de aplicación de `app_decoders.py`: TLS, SSH, HTTP, NTP, FTP/SMTP/POP3/IMAP/IRC/NNTP, Redis, SIP, SSDP, BGP, Kerberos, LDAP, SMB, QUIC, STUN, ISAKMP, WireGuard, VXLAN, LLDP, EAPOL y CDP.
- Los parsers de `sniffer.py` que reclaman un paquete por puerto: DHCP, NBNS, SNMP, Syslog, TFTP, RADIUS, Modbus, DNP3 y MQTT.

Además añade los feeds en tiempo real (`/realtime/stream?feed=`), la suscripción `subscribe_protocol_snapshot` del canal principal y los listados HTTP que esos feeds reflejan.

## Qué cambia

- `rust/src/appdecode.rs`: los decoders y parsers.
  - Solo se guardan en `details_json` las claves de `DETAIL_KEYS`. Un test comprueba que la lista coincide con la de Python.
  - El resumen y el banner del decoder sustituyen al genérico «TCP a:1 → b:2», como en Python.
- `rust/src/facets.rs` y `rust/data/protocol_facets.json`: facetas y columnas por protocolo de la vista Protocolos.
  - Las tablas salen de `protocol_facets.py`.
  - Cada clave se valida contra las columnas de `packets` o contra `DETAIL_KEYS` antes de llegar al SQL.
- `rust/src/listings.rs`: los listados de `store.py` y los conformadores de filas de `app.py`.
  - Paquetes como puertos, payloads como banners, tags, sesiones, dominios, rutas y el catálogo de IPs con su desglose por ámbito.
  - También el snapshot de protocolo: totales, facetas agregadas sobre todo el filtro, línea temporal, filas, banners, tags y catálogo.
- Rutas HTTP: `GET /ports/` (y `/ports/{tcp,udp,icmp,sctp}/`), `/banners/`, `/tags/` (y por protocolo), `/targets/`, `/api/domains/`, `/api/paths/`, `/api/intel/ips/` (con `X-Scope-Counts`) y `/api/protocols/snapshot/`.
  - Paginan con `X-Total-Available`, `X-Returned` y `X-Truncated`.
  - `limit` vale de 1 a 20000; con 0 o un valor no numérico responden 400.
  - `since` admite `15m`, `1h`… y con otro valor responde 400.
- `rust/src/feeds.rs` y `realtime.rs`: los feeds `protocols`, `ips`, `ports`, `banners`, `tags`, `targets`, `domains`, `paths` e `ipcatalog`.
  - Cada stream recibe `feed_subscribed` (parámetros aceptados y `refresh_ms` acotado entre 1 y 300 s) y después `feed_data` en cada intervalo. Si la consulta falla, recibe `feed_error`.
  - Un único hilo reparte las entregas, así varias consolas abiertas no multiplican las consultas agregadas.
  - `subscribe_protocol_snapshot` y `unsubscribe_protocol_snapshot` funcionan en el canal principal.

## Validación ejecutada

- `cargo fmt --check` y `cargo clippy --all-targets -- -D warnings` sin avisos. `cargo test` da 89 tests unitarios y 17 de integración, todos en verde.
  - Hay un test por decoder con bytes sintéticos y uno que trunca cada muestra byte a byte en todos los decoders sin que ninguno falle.
  - Otro test decodifica las tramas completas de DHCP, Modbus, NTP y SSH por el camino del sniffer.
  - Las facetas no admiten claves fuera de la whitelist, aunque el protocolo pedido traiga SQL.
  - Las etiquetas de valores siguen a Python, la ventana `since`, `limit` y los ámbitos de IP también.
  - Del pusher se prueban el intervalo, que salte a un lector atascado (como mucho 4 eventos pendientes) y que los broadcasts no lleguen a los streams de feed.
  - Los tests de integración cubren:
    - Los listados: cabeceras de paginación, 400 y 401, el snapshot de DHCP con `dhcp_hostname` elevado, `X-Scope-Counts`, rutas y dominios.
    - Los feeds: `feed_subscribed` → `feed_data` con 2 filas; `ipcatalog` con `scope_counts`; 501, 404 y 400; `protocol_snapshot` del canal principal y su baja.
- Runtime real (`sniff4hound serve`, HTTPS, base temporal con filas sembradas):
  - `GET /ports/?limit=2` responde HTTP/2 200 con `x-total-available: 3` y `x-truncated: true`.
  - El snapshot de Modbus devuelve las facetas `modbus_function_code`, `modbus_is_write`, `modbus_unit_id` y `dst_ip`.
  - El SSE `feed=protocols&proto=dhcp` entrega `feed_data` cada segundo.
- Shell Electron real (`desktop-shell/`, xvfb, CDP 9223) contra ese runtime:
  - La vista Protocolos muestra Modbus con sus facetas (función 6, escritura «yes», unidad 1), la línea temporal y la tabla con las columnas de Modbus.
  - La vista IPs muestra las 5 direcciones y el desglose por ámbito.
- Captura real sin root (`unshare -rnm` + chroot sobre tmpfs, receta de la fase 3a) en `lo` con `persist_mode=all`:
  - `SSH SSH-2.0-OpenSSH_9.6 Debian`, con `ssh_version` 2.0 y `ssh_software` «OpenSSH_9.6 Debian».
  - `MQTT CONNECT client='dev' user='bob'`. La contraseña `secret` no aparece en ninguna fila: 0 coincidencias.
  - `Modbus write-single-register (write) unit=1`.
  - `Syslog facility=4 severity=critical: …`.
  - `SNMP v2c community='public'`.
  - `NTP private/monlist request (amplification vector)`.
  - `TFTP RRQ file='boot.cfg' mode=octet`.

## Tarjetas

```text
Title: [low] El resumen TFTP omitía el fichero cuando faltaba el modo
Owner: @jorgelsc-dev
Severity: low — en Python `summary += file='…'` estaba dentro de `if mode:`, así que una RRQ/WRQ sin modo se resumía como «TFTP RRQ» sin el fichero
Evidence:
- Python `Sniffer._parse_tftp` (sniffer.py en 5b40f96): la línea del fichero estaba indentada bajo `if mode`
Acceptance criteria:
- el fichero aparece en el resumen siempre que exista; test `snmp_syslog_tftp_radius`
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/436
Status: ready for review
Validation (when fixed): `cargo test` — verde; captura real «TFTP RRQ file='boot.cfg' mode=octet»
```

```text
Title: [low] Los sockets de feed de Python recibían todos los broadcasts
Owner: @jorgelsc-dev
Severity: low — `hub.register(ws)` metía cada `/ws/<feed>` en la difusión general, así que cada vista abierta recibía también cada paquete y cada `stats_update` que nunca lee
Evidence:
- Python `_make_feed_handler`: `hub.register(ws)` y `hub.broadcast` sin distinguir tipo de cliente
Acceptance criteria:
- un stream `?feed=` solo recibe su feed; test `subscriptions_are_due_on_their_interval` y `feeds_push_their_listing`
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/436
Status: ready for review
Validation (when fixed): `cargo test` — verde
```

```text
Title: [medium] Feeds dashboard, analytics, map y soc sin portar
Owner: @jorgelsc-dev
Severity: medium — `?feed=dashboard|analytics|map|soc` responde 501 y la vista cae a HTTP, que también responde 501; `scan_map_snapshot` sigue como `unsupported_action`
Evidence:
- rust/src/feeds.rs `DEFERRED_FEEDS`; Python `dashboard_snapshot`, `analytics_snapshot`, `map_snapshot` (con geolocalización) y `soc_analysis_snapshot` (711 líneas)
Acceptance criteria:
- cada feed entrega `feed_data` con la forma de Python y un test con App::dispatch
PR/commit: N/A — fase posterior (dependen de detección y geolocalización)
Status: new
```

```text
Title: [low] El catálogo de IPs no clasifica dispositivos
Owner: @jorgelsc-dev
Severity: low — Python añadía `device_type` y el perfil pasivo (`_enrich_ip_devices`); en Rust la columna Device muestra «Unknown / sin clasificar»
Evidence:
- rust/src/listings.rs `list_ip_catalog`; Python `store._enrich_ip_devices` y el clasificador de dispositivos
Acceptance criteria:
- las filas llevan el perfil del clasificador portado, con test
PR/commit: N/A — fase posterior
Status: new
```

```text
Title: [low] Faltan rutas de listados secundarias: grafo de IPs, conteos y borrados
Owner: @jorgelsc-dev
Severity: low — `/api/intel/ips/graph`, `/count/*`, `/protocols/` y los `DELETE` de `/ports/` y `/banners/` responden 501; la vista IPs muestra el mapa de relaciones vacío
Evidence:
- `curl /api/intel/ips/graph` → 501 `not_implemented`; Python `ip_catalog_graph`, `count_*`, `ports_all` (DELETE)
Acceptance criteria:
- cada ruta con la forma de Python y su test
PR/commit: N/A — fase posterior
Status: new
```

```text
Title: [low] «password=<present>» del resumen MQTT se guarda como «password=[REDACTED]»
Owner: @jorgelsc-dev
Severity: low — la redacción de credenciales del texto guardado también reescribe el marcador del parser, así que el resumen ya no dice que había contraseña (igual que en Python; nunca se guarda el valor)
Evidence:
- captura real: `MQTT CONNECT client='dev' user='bob' password=[REDACTED]`; rust/src/packets.rs `clean` → `redact_sensitive_text`
Acceptance criteria:
- decidir el marcador (p. ej. «with password») y que el resumen lo conserve, sin el valor
PR/commit: N/A — cosmético, sin cambio en esta fase
Status: new
```

```text
Title: [low] El multiplexor `/ws/` de Python no se porta
Owner: @jorgelsc-dev
Severity: low — la consola ya no abre WebSockets (Chromium no los lleva sobre HTTP/3); todo pasa por `/realtime/stream` y `/api/realtime/command`
Evidence:
- web/src/utils/realtimeChannel.js usa EventSource o el puente HTTP/3; no hay `new WebSocket` en web/src
Acceptance criteria:
- confirmar que ningún cliente (consola, móvil, scripts) necesita `/ws/`; si alguno lo necesita, portarlo
PR/commit: N/A — decisión de alcance
Status: new
```

# Migración Rust, fase 3a: captura y tiempo real (2026-12-23)

Esta fase porta la captura `AF_PACKET` y la decodificación L2–L4 con DNS, la línea HTTP con su Host y el SNI de TLS. También porta la caché y los jobs del pipeline, la persistencia de paquetes, el control del runtime y el canal en tiempo real SSE.

## Validación ejecutada

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` y `cargo test`: 60 tests unitarios y 14 de integración, todos en verde.
  - Los tests unitarios decodifican tramas sintéticas: HTTP sobre TCP, ClientHello con SNI y su continuación cifrada, consulta y respuesta DNS, ARP, VLAN, LLDP, IPv4 sin capa 2 e ICMP.
  - Otros tests cubren la persistencia en cada tabla, la whitelist, los ámbitos y las exclusiones, la caché acotada, los tickets y el consumidor lento.
  - Los tests de integración cubren `/api/runtime/`, `/api/pipeline/reset`, el stream sin ticket (`auth_required` + cierre 4401), el feed no portado (404), y `ping`, `runtime_snapshot` y `get` respondidos en el stream. También cubren la difusión de `runtime_mode` y el cierre 1001 al apagar.
- Captura real sin root, con el binario release dentro de `unshare -rnm`:
  - El namespace de red da `CAP_NET_RAW` sobre su `lo`.
  - Un chroot sobre un tmpfs propio supera la comprobación de la cadena de directorios, que fuera de él ve `/` como de nobody.
  - Con `persist_mode=all`, una petición HTTP y una consulta DNS producen 28 paquetes capturados y guardados.
    - Por protocolo: `http` 24, `dns` 2, `icmp` 2.
    - 0 filas del puerto propio 45999 (`own_traffic_skipped` 136 tramas).
    - Dominios `demo.example` (`http_host`, 8080) y `live.example` (`dns`, 53).
    - La ruta se guarda como `/?password=[REDACTED]`, sin la contraseña en la base ni en el stream.
  - El stream SSE recibió `session`, `welcome`, 28 `packet`, `stats_update` y 2 `runtime_mode`.
  - SIGTERM con el stream abierto: rc 0 en 0,17 s, cerrando el stream con `{"code":1001}`.
- Sin `CAP_NET_RAW`, `start` deja el sniffer `blocked` con `permission denied` por interfaz (test `start_without_privileges_reports_blocked`).

## Tarjetas

```text
Title: [medium] La ruta HTTP guardaba credenciales de la query en claro
Owner: @jorgelsc-dev
Severity: medium — `?password=…` o `?token=…` quedaban en `packets.http_path`, en `paths` y en el evento `packet` del stream; Python redactaba el payload pero no la ruta
Evidence:
- prueba en namespace: `paths` contenía `/?password=hunter2` y el stream SSE lo repetía dos veces
Acceptance criteria:
- `http_path` y `paths.path` pasan por `redact_sensitive_text`; ninguna tabla ni evento contiene el secreto
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/430
Status: ready for review
Validation (when fixed): test `packets::tests::register_writes_every_table` (`/login?token=[REDACTED]`) — ok; prueba en namespace: `leaked: (0,) (0,)`, 0 apariciones en el SSE
```

```text
Title: [medium] Un atacante esquivaba la captura usando el puerto del panel
Owner: @jorgelsc-dev
Severity: medium — el sniffer descartaba sin decodificar cualquier trama TCP o UDP con el puerto del panel en origen o destino; un host remoto que usara ese número de puerto (p. ej. `sport 9443`) no dejaba rastro (Python hacía lo mismo)
Evidence:
- revisión de seguridad automática del commit 5291209: `Sniffer::is_dashboard_port` en rust/src/sniffer.rs solo comparaba puertos
Acceptance criteria:
- solo se omite TCP cuyo extremo en el puerto del panel es una IP de este host; el resto se captura
- el snapshot cuenta las tramas omitidas (`own_traffic_skipped`)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/430
Status: ready for review
Validation (when fixed): test `sniffer::tests::dashboard_traffic_is_skipped` (tráfico local omitido en ambos sentidos, puerto remoto capturado) — ok; prueba en namespace: 0 filas del puerto 45999, 136 tramas omitidas, 28 paquetes guardados
```

```text
Title: [medium] Una trama Ethernet podía decodificarse como IPv6 sin capa 2
Owner: @jorgelsc-dev
Severity: medium — `looks_like_raw_ipv6` aceptaba cualquier trama de ≥ 40 bytes cuyo primer nibble fuese 6; una MAC destino `6x:…` hacía leer la trama como IPv6 y falsear direcciones, puertos y la omisión del panel
Evidence:
- revisión de seguridad automática del commit 5291209: rust/src/decode.rs `looks_like_raw_ipv6`
Acceptance criteria:
- el tipo de enlace sale de `/sys/class/net/<iface>/type` (`ARPHRD_*`), no de los bytes; en Ethernet nunca se prueba IP sin capa 2
- con tipo desconocido, IPv6 sin capa 2 exige que la longitud del payload cuadre con la trama
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/430
Status: ready for review
Validation (when fixed): test `decode::tests::link_type_decides_raw_ip` (MAC `60:…` en Ethernet sigue siendo Ethernet) — ok
```

```text
Title: [low] CodeQL: posible acceso a puntero inválido en getifaddrs
Owner: @jorgelsc-dev
Severity: low — `local_addresses` partía de un puntero nulo que solo `getifaddrs` rellena; CodeQL (`rust/access-invalid-pointer`) no ve esa escritura y marcó la desreferencia (alerta high en el PR)
Evidence:
- check CodeQL de #430: rust/src/netutil.rs:198 "Access of invalid pointer"
Acceptance criteria:
- la lista se lee de un `MaybeUninit` solo si la llamada tiene éxito y se libera solo si no es nula; CodeQL sin alertas nuevas
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/430
Status: ready for review
Validation (when fixed): `cargo test --locked` — ok; tras a7aca42, el check CodeQL de #430 queda sin alertas (`code-scanning/alerts?ref=refs/pull/430/merge&state=open` → 0)
```

```text
Title: [medium] El stream en tiempo real permitía lecturas cross-origin y faltaba la guarda de Origin
Owner: @jorgelsc-dev
Severity: medium — `/realtime/stream` respondía `Access-Control-Allow-Origin: *`, y el runtime Rust no había portado `_guard_request_origin`, así que un POST desde otro origen no se rechazaba. Hoy no es explotable: el token solo viaja por cabecera y el ticket exige un POST autenticado. Aun así, quita una defensa que Python tenía.
Evidence:
- revisión de seguridad automática de #430: `stream_headers` en rust/src/api.rs
- `git show 5b40f96:sniff4hound/app.py`: `_guard_request_origin` se aplicaba a POST/PUT/PATCH/DELETE en todas las rutas protegidas
Acceptance criteria:
- ninguna respuesta lleva `Access-Control-Allow-Origin`
- un POST/PUT/PATCH/DELETE autenticado con `Origin` (o `Referer`) de otro origen, `null` u http responde 403 `bad_origin`; sin `Origin` o con el propio (`https://<Host>`) pasa
- `/realtime/stream` con `Origin` ajeno responde 403 sin gastar el ticket
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/431
Status: ready for review
Validation (when fixed): tests `auth::tests::origin_tuples`, `auth::tests::origin_guard` y `foreign_origins_are_refused` — ok; binario release con curl por HTTP/2 y HTTP/1.1: origen propio 200, `https://evil.example` 403, `http://127.0.0.1:<puerto>` 403; stream ajeno 403 y luego el mismo ticket abre el stream sin cabecera CORS
```

```text
Title: [medium] Decoders de aplicación sin portar
Owner: @jorgelsc-dev
Severity: medium — DHCP, SNMP, Modbus, MQTT, NBNS, syslog, TFTP, RADIUS, DNP3 y los detalles SSH/TLS/HTTP (`app_decoders.py`) se nombran por puerto, pero sin sus campos (`dhcp_hostname`, `snmp_community`, `modbus_function_code`…)
Evidence:
- rust/src/decode.rs solo decodifica DNS, la línea HTTP y su Host, y el SNI de TLS; Python: `_parse_dhcp`, `_parse_snmp`, `_parse_modbus`… y `app_decoders.decode`
Acceptance criteria:
- cada decoder portado con un test de trama sintética y sus claves en `details_json`
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/436
Status: ready for review
Validation (when fixed): `cargo test` — 89 unitarios y 17 de integración en verde; captura real en `lo` (unshare) con SSH, MQTT, Modbus, Syslog, SNMP, NTP y TFTP decodificados
```

```text
Title: [medium] Feeds en tiempo real y snapshots de protocolo sin portar
Owner: @jorgelsc-dev
Severity: medium — las vistas que se suscriben con `?feed=` reciben 404; `subscribe_protocol_snapshot` responde `unsupported_action`; `/ws/` no existe
Evidence:
- rust/src/api.rs `realtime_stream` y `dispatch_action`; Python `WS_FEEDS` (protocols, ips, ports, banners, tags, targets, dashboard, analytics, map, domains, paths, ipcatalog)
Acceptance criteria:
- cada feed entrega `feed_subscribed` y luego sus `feed_data` con el intervalo pedido, y se prueba con App::dispatch
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/436
Status: ready for review
Validation (when fixed): test `feeds_push_their_listing` (feed_subscribed, feed_data cada 1 s, 501/404/400, protocol_snapshot del canal principal); curl SSE sobre HTTP/2; vista Protocolos en Electron. Quedan dashboard, analytics, map y soc (tarjeta en 3b)
```

```text
Title: [medium] El historial DNS/ARP no se registra desde la captura
Owner: @jorgelsc-dev
Severity: medium — Python pasaba cada paquete por `HistoryRecorder` antes de la detección; en Rust `dns_history`, `arp_bindings` y `arp_events` no crecen
Evidence:
- Python `Sniffer._store_packet`: `self._history.observe(packet)`; rust/src/sniffer.rs `process` no tiene ese paso
Acceptance criteria:
- consultas DNS y ARP vistas aparecen agregadas en las tres tablas, respetando `/api/history/config`
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/437
Status: ready for review
Validation (when fixed): `cargo test` — verde (recorder, listados y sniffer); captura real en `lo` y veth con `persist_mode=alerts`: 3 filas DNS, 3 vinculaciones y 5 eventos ARP (docs/qa/rust-migration-phase4a-2026-12-24.md)
```

```text
Title: [low] En lo cada trama se ve dos veces (salida y entrada)
Owner: @jorgelsc-dev
Severity: low — igual que en Python: un socket ETH_P_ALL en `lo` recibe la copia PACKET_OUTGOING y la entrante, así que `packets_seen` y lo guardado se duplican en loopback
Evidence:
- prueba en namespace: una petición HTTP dio 24 segmentos `http` en `lo`
Acceptance criteria:
- leer `sll_pkttype` con recvfrom y descartar PACKET_OUTGOING en loopback, con un test
PR/commit: N/A — pendiente
Status: new
```

```text
Title: [low] Cada consola conectada por HTTP/1.1 ocupa un worker de conexión
Owner: @jorgelsc-dev
Severity: low — el stream SSE mantiene su conexión; wsbuilder admite 64 workers (`max_connection_workers`), así que muchas consolas por HTTP/1.1 podrían agotar el pool. Por HTTP/2 cada stream tiene su propio hilo
Evidence:
- wsbuilder `server.rs` `ThreadPool::new("wsbuilder-http", 64, …)`; rust/src/realtime.rs `Stream`
Acceptance criteria:
- limitar las sesiones por cliente o subir `max_connection_workers` por encima de las consolas esperadas, con un test de carga
PR/commit: N/A — pendiente
Status: new
```

```text
Title: [low] El tope de paquetes solo se aplica en el barrido de retención
Owner: @jorgelsc-dev
Severity: low — Python recortaba las tablas cada 50 paquetes (`trim_oversized_tables`); en Rust lo hace el barrido cada `retention_interval_seconds` (60), así que con `persist_mode=all` la tabla puede pasar del tope durante un intervalo
Evidence:
- rust/src/retention.rs `spawn_sweeper`; Python `Sniffer._store_packet`
Acceptance criteria:
- el pipeline pide un recorte cuando la cuenta de paquetes supera el tope, o se documenta el margen
PR/commit: N/A — pendiente
Status: new
```

```text
Title: [low] Captura sin probar en una interfaz física bajo la unit de systemd
Owner: @jorgelsc-dev
Severity: low — se probó en el `lo` de un namespace de usuario; falta la unit real con `AmbientCapabilities=CAP_NET_RAW` en una interfaz Ethernet o Wi-Fi, con modo promiscuo
Evidence:
- sin sudo en la máquina de desarrollo; ver «Validación ejecutada»
- 2026-12-24, avance (docs/qa/install-e2e-2026-12-24.md): instalado con `install.sh` en contenedores Debian 13 y Ubuntu 24.04 con systemd. La unit real arranca con `CapEff`/`CapAmb` = NET_RAW, NET_ADMIN, NET_BIND_SERVICE. Captura en `lo` bajo la unit con `capture_state: running`, 168 paquetes guardados y 0 `errors`. Falta una interfaz física con modo promiscuo.
Acceptance criteria:
- en una VM, `sudo apt install sniff4hound`, `POST /api/runtime/ {"action":"start"}`: `capture_state` es `running` en todas las interfaces y sin `errors`
PR/commit: N/A — falta la prueba en una interfaz física
Status: in progress
```

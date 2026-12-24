# Migración Rust, fase 4b: detección (2026-12-24)

Esta fase porta la detección de `rulesets.py`, `monitors.py`, `anomaly.py` y la parte de `sniffer.py` que decide si un paquete es alerta, junto con las rutas de monitores, reglas y alertas de `app.py`.

Con esta fase el runtime vuelve a guardar alertas. Con `persist_mode=alerts` (el modo por defecto) se guardan las alertas y los paquetes silenciados. Los bytes crudos y el hex solo se guardan en las alertas, y solo si la retención raw está activa.

## Qué cambia

- `rust/src/rules.rs` normaliza y evalúa los criterios `match`, igual que Python:
  - las 42 claves, en el mismo orden;
  - `all`/`any`/`none` anidados;
  - flags TCP;
  - `group_by`.

  Las regex se compilan con `wsbuilder::regex`, que corre en tiempo lineal. Los literales con límite de palabra se buscan sin regex. `classify_packet` aplica los rulesets.
- `rust/src/ahocorasick.rs` es un autómata Aho-Corasick sobre los literales `payload_contains` del catálogo.
- `rust/src/monitors.rs` y `rust/data/builtin_monitors.json` contienen el catálogo integrado (29 465 monitores y 6 rulesets) y su seed:
  - Inserta lo que falta, actualiza las definiciones integradas sin tocar `enabled` y retira las integradas que ya no existen.
  - Python no lo saltaba nunca. Aquí se salta cuando el digest del catálogo coincide con el guardado.

  También incluye el CRUD de monitores y rulesets, `monitor_config` y `raw_retention_enabled`.
- `rust/src/detect.rs` evalúa el catálogo:
  - Construye un índice por literal (Aho-Corasick), por puerto y uno para el resto. Cada candidato se comprueba entero, así que el índice no cambia ningún veredicto.
  - `Detector` recompila el catálogo cuando cambia su sello (5 s). El primero se compila en línea; los siguientes, en un hilo, mientras los paquetes siguen usando el anterior. Los rulesets se recargan cada 2 s.
  - `filter_hits` aplica la severidad mínima y la supresión de señales generadas info/low.
- `rust/src/anomaly.rs` contiene los siete detectores fijos: ARP spoof, ICMP flood, port scan, SYN flood, fuerza bruta, DNS flood y DHCP rogue. También el umbral genérico para monitores `stateful` propios, con los mismos `SNIFF4HOUND_*` que Python. El estado está acotado.
- `rust/src/sniffer.rs` aplica la detección a cada paquete no silenciado:
  - Corre los rulesets. Corre el catálogo solo si el filtro está activo. Las anomalías corren siempre.
  - Un paquete con hits es una alerta.
  - Las métricas `alerts`/`clean` ya cuentan de verdad.
- `rust/src/packets.rs`:
  - `detection_tags` añade las etiquetas `rule`, `monitor`, `monitor_id` y `detail`.
  - `Pending` lleva `rule_hits` y si se guardan los bytes.
  - `sessions.rules_seen` vuelve a sumar.
- `rust/src/listings.rs` vacía el hex de los listados solo con la retención raw apagada, como `_sanitize_packet_forensic_fields`.
- `rust/src/alerts.rs` contiene `recent_alerts`, que correlaciona `monitor_id`/`detail` por ventana de tags como Python, y `monitor_packets`, que añade `matched_value`.
- `serve` siembra el catálogo al arrancar y devuelve a glibc la memoria del parseo (`malloc_trim`).
- Rutas:
  - `/api/monitors/` (GET/POST/PUT/DELETE)
  - `/api/monitors/stats` (caché de 5 s)
  - `/api/monitors/traffic/`
  - `/api/monitors/toggle`
  - `/api/monitors/config`
  - `/api/monitors/packets/`
  - `/api/alerts/recent`
  - `/api/catalog/banner-rules/`

## Validación ejecutada

- `cargo fmt --check` y `cargo clippy --all-targets -- -D warnings` no dan avisos.
- `cargo test` pasa 133 tests unitarios y 20 de integración.
- Paridad con Python:
  - Las 29 465 filas del seed coinciden byte a byte con `builtin_monitor_seed_fields()` (SHA-256 `2992da26…8576`).
  - Los rulesets coinciden con su SHA-256 (`733eea42…ff86`).
- Tests unitarios:
  - El índice da los mismos hits que evaluar el catálogo entero.
  - El seed es idempotente y respeta lo que el operador activó o desactivó.
  - Las integradas son de solo lectura.
  - Los detectores port scan, fuerza bruta, SYN flood, DNS flood y ARP spoof funcionan, y el estado se mantiene acotado, también con una sola fuente.
  - Una petición desde el puerto 80 no se trata como respuesta, y un FIN suelto a un puerto con nombre casa con los criterios de flags.
  - En el pipeline, una alerta guarda el hex, `raw_packet` y `rule_hits_json`. Sin retención raw se guarda sin bytes. Bajo la severidad mínima, el paquete se descarta.
- Test de integración `monitors_rulesets_and_alerts_over_http`:
  - Crear, buscar, paginar y borrar monitores, con `enabled` inválido → 400, id desconocido → 404 y `toggle` sin `enabled` → 400.
  - `config`.
  - CRUD de rulesets.
  - `/api/alerts/recent` con filtro de severidad.
  - `/api/monitors/packets/` con `matched_value` y sin `raw_packet`.
  - `traffic` y `stats`.
- Captura real en un namespace de red (`unshare -rnm`, `lo`) con el binario release y una base nueva:
  - El seed inicial tardó 632 ms en tmpfs y 2,0 s en disco. El catálogo, con 18 032 monitores activos, se compiló en 212 ms.
  - 20 conexiones a puertos cerrados, una cadena EICAR por UDP, un handshake BitTorrent y tráfico limpio dieron 100 evaluados, 8 alertas y 92 limpios. Solo se guardaron las 8 alertas.
  - `/api/alerts/recent` devolvió `builtin-port-scan` con el detalle «127.0.0.1 touched 15 distinct ports within 10s», además de:
    - `builtin-tcp-rst-sweep`
    - `builtin-eicar-test-string`
    - `builtin-p2p-bittorrent`
    - `builtin-plaintext-payload`
    - las señales generadas high
  - `/api/monitors/packets/?monitor_id=builtin-eicar-test-string` devolvió `matched_value` igual a la cadena, con hex y sin `raw_packet`.
  - Tras desactivar EICAR con `toggle`, un paquete enviado a los 6 s aún casó: la recompilación en segundo plano seguía en curso. Uno enviado a los 14 s ya no casó.
- Memoria (VmRSS), medida con el binario release:
  - primer arranque: pico de 329 MB durante el seed y 75 MB tras `malloc_trim`;
  - arranques siguientes: 49 MB;
  - capturando con el catálogo compilado: 172 MB.

## Cards

```text
Title: [medium] 82 regex del catálogo no compilan con wsbuilder y nunca casan
Owner: sin asignar
Severity: medium — 80 monitores activos pierden una de sus regex respecto a Python; el resto del catálogo no cambia
Evidence:
- cargo test --release --lib unsupported_catalog -- --nocapture → "unsupported: 82 patterns in 97 monitors (80 enabled), 76 with backreferences"
- rust/src/monitors.rs `unsupported_catalog_regexes_are_known`; rust/src/rules.rs `compiled` → `Pattern::Never`
- 76 usan retroreferencias `(?P=q)`; el resto, repeticiones posesivas o de más de 1000
Acceptance criteria:
- las retroreferencias de un solo carácter (`(?P<q>['"])…(?P=q)`) se reescriben como alternativas y casan como en Python, o se documenta qué monitores quedan sin cobertura
- el test fija el nuevo número
PR/commit: N/A — seguimiento; esta fase solo lo mide y lo fija en un test
Status: new
```

```text
Title: [medium] El catálogo compilado ocupa ~100 MB de RSS
Owner: sin asignar
Severity: medium — de 75 MB en reposo a 172 MB al capturar; en equipos pequeños pesa
Evidence:
- captura en namespace, binario release: VmRSS 171 844 kB con 18 032 monitores activos, frente a 74 808 kB antes de compilar
- rust/src/detect.rs `Catalog::load` / `Matcher::compile`
Acceptance criteria:
- medir qué parte pesa más (regex, listas normalizadas o índice) y bajar el RSS capturando, o documentar el coste por monitor
PR/commit: N/A — seguimiento de rendimiento
Status: new
```

```text
Title: [medium] El seed del primer arranque llega a 329 MB de pico
Owner: Claude (fase 4b)
Severity: medium — parsear el catálogo de 24 MB a `Json` multiplica su tamaño; solo pasa en la instalación y cuando cambia el catálogo
Evidence:
- VmHWM 329 096 kB y VmRSS 331 832 kB sin `malloc_trim`; 74 808 kB con él
- rust/src/main.rs `seed_catalog` / `release_freed_memory`
Acceptance criteria:
- tras el seed el RSS vuelve a menos de 100 MB (hecho)
- seguimiento: parsear el catálogo en streaming para bajar el pico
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/439
Status: ready for review
Validation (when fixed): captura en namespace — VmRSS 75 MB tras el seed
```

```text
Title: [medium] Los detectores de Python miraban `proto` y no veían los puertos con nombre
Owner: Claude (fase 4b)
Severity: medium — en Python un SYN al 22 es "ssh" y al 80 es "http", así que port scan, SYN flood y fuerza bruta solo contaban puertos sin nombre; el DNS flood no veía las consultas decodificadas y DHCP rogue comparaba números con "OFFER"/"ACK"
Evidence:
- rust/src/anomaly.rs (doc del módulo); tests `port_scan_brute_force_and_syn_flood` y `dns_flood_counts_decoded_queries`
- captura en namespace: `builtin-port-scan` salta con 15 puertos
Acceptance criteria:
- los detectores usan `transport` y `dhcp_msg_type`, y saltan con puertos con nombre (hecho)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/439
Status: ready for review
Validation (when fixed): cargo test --lib anomaly — 3 passed
```

```text
Title: [medium] El estado de las anomalías de Python crecía sin límite
Owner: Claude (fase 4b)
Severity: medium — un flood desde IPs falsas llenaba memoria por clave; y, según la revisión de seguridad del commit, una sola fuente también: cada paquete añadía un evento a su ventana, y el port scan recorría todos los eventos en cada paquete (CPU cuadrática)
Evidence:
- rust/src/anomaly.rs `Windows` (MAX_KEYS = 50 000; poda las claves viejas y, si no basta, vacía y cuenta un reset)
- `Windows::record` guarda como mucho `threshold` eventos por clave; el port scan guarda por fuente como mucho `scan_ports` puertos y su último aviso (`ScanSource`), así que el cooldown comparte el tope de la tabla (segunda revisión: el mapa de avisos y los puertos por fuente aún podían crecer)
- tests `disabled_or_absent_detectors_stay_quiet_and_state_is_bounded`, `one_source_cannot_grow_a_window` (10 000 SYN de una fuente: ventanas ≤ umbral, 1 puerto) y `a_source_keeps_at_most_its_threshold_of_ports` (5000 puertos: 15 guardados, una alerta)
Acceptance criteria:
- el número de claves no pasa de MAX_KEYS y ninguna ventana pasa de su umbral (hecho)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/439
Status: ready for review
Validation (when fixed): cargo test --lib anomaly — 9 passed
```

```text
Title: [medium] Llenar la tabla ARP con IPs falsas borraba las vinculaciones conocidas
Owner: Claude (fase 4b)
Severity: medium — con 50 000 IPs falsas el detector vaciaba `arp_bindings`, y un spoof del gateway justo después pasaba por primera vez visto (revisión de seguridad del commit)
Evidence:
- rust/src/anomaly.rs `arp_spoof` / `arp_make_room`: con la tabla llena solo expulsa las IPs vistas una vez en el último minuto (el flood) y las que llevan 24 h sin verse, como mucho una pasada por segundo; las antiguas se conservan aunque se vieran una sola vez. Si sigue llena no aprende IPs nuevas. Cuenta `arp_saturated` y avisa («ARP table full», con cooldown) en cuanto expulsa o rechaza
- si eso no basta (un flood más lento que un minuto), expulsa las no confirmadas más nuevas hasta el 90 %, así los hosts tranquilos vistos hace tiempo siguen
- iteraciones de la revisión: (2) rechazar sin más dejaba ciego al detector para IPs nuevas; (3) expulsar todo lo visto una vez dejaba al atacante borrar hosts tranquilos, y la pasada O(n) corría con cada IP nueva; (4) un flood lento envejecía más allá del minuto y llenaba la tabla
- riesgo restante: no se limita cuántas IPs puede reclamar una misma MAC o fuente Ethernet
- tests `arp_spoof_reads_the_claimed_mac_and_keeps_its_baseline`, `a_full_arp_table_of_confirmed_bindings_reports_saturation`, `an_old_one_off_binding_survives_a_flood` y `rotating_macs_on_one_address_is_budgeted_and_slow_floods_lose_their_newest`
Acceptance criteria:
- tras inundar la tabla, un cambio de MAC del gateway da alerta, y una tabla llena de vinculaciones confirmadas avisa de la saturación (hecho)
- seguimiento: exponer `arp_saturated` en las métricas
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/439
Status: ready for review
Validation (when fixed): cargo test --lib anomaly — 9 passed
```

```text
Title: [medium] El ARP spoof leía la MAC Ethernet y solo las respuestas
Owner: Claude (fase 4b)
Severity: medium — la caché ARP aprende la MAC del cuerpo ARP, también de las peticiones; un atacante que envía con su MAC Ethernet real pero reclama otra en el cuerpo, o que envenena con peticiones, no saltaba (revisión de seguridad del commit; igual en Python)
Evidence:
- rust/src/anomaly.rs `arp_spoof` usa `arp_sender_mac` (o `eth_src` si falta) y los opcodes 1 y 2
- test `arp_spoof_reads_the_claimed_mac_and_keeps_its_baseline` (misma MAC Ethernet, distinta MAC en el cuerpo → alerta)
- la discrepancia Ethernet/ARP ya la registra el historial como evento `mac_mismatch`
- segunda revisión: una MAC de broadcast o cero reclamada para una IP conocida se descartaba en silencio; ahora avisa y no se aprende
- tercera revisión: ese aviso compartía cooldown con la IP y silenciaba un cambio real justo después; el cooldown es ahora por (IP, MAC reclamada)
- cuarta revisión: con el cooldown por MAC, rotar MACs sobre una IP daba una alerta por paquete; ahora hay un presupuesto de 3 alertas por IP y cooldown (`ARP_ALERTS_PER_ADDRESS`)
Acceptance criteria:
- un cambio de la MAC reclamada en el cuerpo ARP da alerta, también hacia una MAC centinela (hecho)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/439
Status: ready for review
Validation (when fixed): cargo test --lib anomaly — 9 passed
```

```text
Title: [medium] Una petición enviada desde el puerto 80 se saltaba las firmas generadas
Owner: Claude (fase 4b)
Severity: medium — `is_http_response` daba por respuesta cualquier segmento con origen 80/8000/8008/8080/8081/8888 hacia otro puerto, y las firmas `builtin-signal-*` no se evalúan en respuestas; el puerto de origen lo elige el atacante (revisión de seguridad del commit; igual en Python)
Evidence:
- rust/src/rules.rs `is_http_response`: una carga que empieza por un método HTTP nunca es respuesta
- test `a_request_from_port_80_is_not_a_response`
Acceptance criteria:
- `GET /admin` desde el puerto 80 pasa por las firmas generadas (hecho)
- riesgo restante: una carga que no es HTTP enviada desde el puerto 80 sigue tratándose como cuerpo de respuesta (solo para las firmas generadas; los monitores curados sí la ven). Cerrarlo pide estado de flujo (quién envió el SYN)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/439
Status: ready for review
Validation (when fixed): cargo test --lib rules — 7 passed
```

```text
Title: [medium] Los criterios de flags TCP no veían los puertos con nombre
Owner: Claude (fase 4b)
Severity: medium — Python exigía `proto == "tcp"`, así que los monitores NULL, FIN, XMAS, SYN+FIN, URG y «all flags» (critical/high) nunca saltaban contra 22, 80, 443… (revisión de seguridad del commit)
Evidence:
- rust/src/rules.rs `Matcher::matches` / `flags_need_ack`: sin ACK los criterios miran `transport`; con ACK conservan el ámbito de Python
- test `rules_match_header_and_content`: un FIN suelto al 80 casa con `["FIN"]`; un FIN+ACK al 80 no casa con `["FIN,ACK"]`
- 8 monitores usan flags: 6 sin ACK (ahora ven todos los puertos) y 2 con umbral y ACK (Maimon FIN+ACK ×20, RST sweep RST+ACK ×20), que con todos los puertos saltarían al navegar
Acceptance criteria:
- un escaneo FIN/NULL/XMAS a un puerto con nombre da alerta (hecho)
- seguimiento: Maimon y RST sweep sobre todos los puertos, con estado de flujo para no contar los cierres normales
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/439
Status: ready for review
Validation (when fixed): cargo test --lib rules — 7 passed
```

```text
Title: [low] `matched_value` de una regex se aproxima
Owner: sin asignar
Severity: low — wsbuilder no expone `find`; se busca el final más temprano y el inicio más largo con `is_full_match`, que puede diferir de `group(0)` de Python en patrones raros
Evidence:
- rust/src/detect.rs `matched_span`; test `describes_the_matching_value`
Acceptance criteria:
- igual que Python en los casos del catálogo, o un `find` en wsbuilder
PR/commit: N/A — limitación conocida
Status: new
```

```text
Title: [low] El binario pasa de 6 MB a 32 MB
Owner: sin asignar
Severity: low — el catálogo (24 MB de JSON) va embebido con include_str!
Evidence:
- ls -la target/release/sniff4hound → 31 781 872 bytes (main: 6 099 856)
Acceptance criteria:
- se comprime el catálogo o se instala como dato del paquete, con el seed por digest igual
PR/commit: N/A — seguimiento de empaquetado
Status: new
```

```text
Title: [low] `/api/monitors/packets/` de Python devolvía `raw_packet`
Owner: Claude (fase 4b)
Severity: low — `SELECT DISTINCT packets.*` enviaba todos los bytes capturados en un listado
Evidence:
- store.py `list_packets_by_monitor`; rust/src/alerts.rs `monitor_packets` quita la clave
- test de integración: `row.get("raw_packet").is_none()`
Acceptance criteria:
- ningún listado lleva `raw_packet` (hecho)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/439
Status: ready for review
Validation (when fixed): cargo test --test api monitors_rulesets — 1 passed
```

```text
Title: [low] En loopback cada paquete se captura dos veces
Owner: sin asignar
Severity: low — AF_PACKET en `lo` entrega la copia saliente y la entrante; pasaba ya en Python y en las fases 3a/3b
Evidence:
- captura en namespace: 20 conexiones dan 100 paquetes; la cadena EICAR a :9999 sale dos veces en /api/monitors/packets/
- rust/src/capture.rs no mira `sll_pkttype`
Acceptance criteria:
- en `lo` se ignora PACKET_OUTGOING y cada paquete cuenta una vez
PR/commit: N/A — previo a esta fase
Status: new
```

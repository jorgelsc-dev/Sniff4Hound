# Migración Rust, fase 4a: historial DNS/ARP (2026-12-24)

Esta fase porta el historial de `history.py`, `history_recorder.py` y `history_store.py`, junto con las dos ayudas que lo enriquecen: `mac_vendor.py` y `domain_names.py`.

El historial guarda lo que la red dijo aunque no haya alerta. El sniffer pasa cada paquete al recorder antes de la detección, los silencios, las exclusiones y la decisión de guardar. Solo la whitelist del operador lo deja fuera.

## Qué cambia

- `rust/src/history.rs`:
  - `dns_observations` y `arp_observation` reciben un `Packet` decodificado.
    - Una respuesta correcta con registros no repite la pregunta.
    - Las preguntas sin respuesta y los NXDOMAIN se guardan sin `answer`.
    - Un probe ARP desde 0.0.0.0 no afirma nada y se ignora.
  - `HistoryRecorder` agrega por clave: `(dominio, tipo, respuesta)` para DNS e `(ip, mac)` para ARP.
    - Un hilo propio fusiona lo pendiente cada 2 s en una sola transacción, y antes si se llega a la mitad de `max_pending` (5000).
    - Un lote que falla se reintenta en el siguiente.
    - Lee `/api/history/config` cada 5 s.
    - Poda cada hora.
  - Eventos ARP:
    - `new_device`
    - `mac_new_ip`
    - `ip_mac_changed`
    - `mac_mismatch`, como mucho uno por hora por par.
  - Al arrancar, el recorder aprende las vinculaciones guardadas, así un reinicio no da por nuevos a los dispositivos conocidos.
  - Los listados `list/count` de `dns_history`, `arp_bindings`, los dispositivos (una fila por MAC) y `arp_events` usan los mismos filtros que Python.
- `rust/src/macvendor.rs`: fabricante IEEE (MA-S, MA-M y luego MA-L) desde `data/mac_vendors.json`, más el tipo de dirección (global, local, multicast…).
  - Python buscaba el fabricante con una función SQLite. wsbuilder no puede registrar funciones, así que Rust calcula los prefijos que casan con la búsqueda y los pasa como arrays JSON (`json_each`).
  - Conserva la regla del prefijo más largo: un bloque MA-S delegado a otro dueño no casa por el fabricante de su OUI padre.
- `rust/src/domains.rs`: dominio base y subdominio según la Public Suffix List empaquetada, con reglas exactas, comodín y excepción. Las etiquetas Unicode pasan a Punycode.
- `rust/src/sniffer.rs`: `process` llama a `observe` tras la whitelist. `stop` vacía lo pendiente.
- Rutas: `GET /api/history/dns/`, `/api/history/arp/`, `/api/history/arp/devices/` y `/api/history/arp/events/`.
  - Paginan con `X-Total-Available`, `X-Returned` y `X-Truncated`.
  - Admiten `search`, `type`, `rcode`, `domain`, `parent`, `ip`, `mac`, `kind`, `since`, `limit` (1–20000, 200 por defecto) y `offset`.

## Validación ejecutada

- `cargo fmt --check` y `cargo clippy --all-targets -- -D warnings` no dan avisos. `cargo test` pasa 102 tests unitarios y 18 de integración.
  - Las observaciones DNS cubren pregunta, respuesta completa (sin repetir la pregunta), NXDOMAIN y el sentido cliente/resolver. Las ARP cubren normalización, respuesta gratuita y probe.
  - Del recorder se prueba:
    - la agregación y la fusión con lo guardado;
    - `parent` con límite de punto (`ample.com` no casa con `example.com`);
    - los cuatro eventos en orden, sin eventos nuevos tras un reinicio;
    - la configuración desactivada;
    - el tope de claves pendientes y el tope de memoria ARP, también con una sola MAC que reclama muchas IPs;
    - que tras reiniciar la memoria siga saliendo `ip_mac_changed` para una IP guardada y que un dispositivo guardado no vuelva a ser nuevo;
    - la recarga de las vinculaciones más recientes.
  - Las pruebas de fabricante cubren el prefijo más largo, `LIKE` con `%` y `_`, y la búsqueda por fabricante en vinculaciones, dispositivos y eventos.
  - La Public Suffix List y Punycode se compararon con `domain_names.py` de Python, nombre a nombre:
    - `example.co.uk`
    - `_tcp.local`
    - `*.ck` / `!www.ck`
    - `xn--bcher-kva`
    - `xn--r8jz45g`
  - Test de integración `history_listings_over_http`:
    - `parent`, `ip`, `type` y `rcode`;
    - `mac_vendor` «XEROX CORPORATION»;
    - `current_ip`;
    - el tipo de la MAC previa;
    - 400 y 401.
  - Test del sniffer: con `persist_mode=alerts` una consulta DNS no se guarda en `packets`, pero aparece en `dns_history`.
- Captura real sin root, con `unshare -rnm` y chroot sobre tmpfs (receta de la fase 3a). El runtime capturó en `lo` y en un par veth (`v0`→`v1`), con el modo por defecto `alerts`:
  - DNS:
    - `www.example.co.uk A 192.0.2.80`, con TTL 300, base `example.co.uk` y subdominio `www`;
    - la pregunta sin respuesta, aparte;
    - `missing.example AAAA` con `NXDOMAIN` y `error_count`.
  - ARP:
    - tres vinculaciones con fabricante: XEROX CORPORATION y Cisco Systems, Inc;
    - el contador gratuito y el de mismatch;
    - dos dispositivos, uno con `ips` `10.9.0.5` y `10.9.0.6` y `current_ip` `10.9.0.6`;
    - cinco eventos: `new_device`, `mac_new_ip`, `new_device`, `ip_mac_changed` («10.9.0.5 moved from 00:00:00:11:22:33 to 00:00:0c:44:55:66») y `mac_mismatch` («02:aa:aa:aa:aa:aa announces 00:00:0c:44:55:66»).
  - `/api/history/config` devuelve `dns_history 3`, `arp_bindings 3`, `arp_events 5` y `arp_devices 2`.
  - `/ports/` quedó vacío: el historial no depende de que se guarde el paquete.

## Tarjetas

La tarjeta «[medium] El historial DNS/ARP no se registra desde la captura» de la fase 3a queda en `ready for review` con este PR. La de «[low] En lo cada trama se ve dos veces» sigue abierta: también duplica los contadores del historial en loopback (3 consultas dieron `query_count` 6).

```text
Title: [medium] La memoria ARP del recorder crecía sin límite
Owner: @jorgelsc-dev
Severity: medium — Python guardaba en `_ip_mac`/`_mac_ips` cada IP y MAC vistas, sin tope; un flood de ARP con remitentes falsos (hasta 5000 claves nuevas por vaciado) la hacía crecer sin fin. La revisión de seguridad del PR señaló además dos fallos de la primera corrección: el tope contaba IPs y MACs en vez de pares (una MAC con muchas IPs lo esquivaba), y vaciar la memoria abría una ventana para suplantar una IP conocida sin `ip_mac_changed`
Evidence:
- Python `HistoryRecorder._add_arp`: `self._ip_mac[obs.ip] = obs.mac` sin límite; `ARP_STATE_LIMIT` solo acotaba la carga inicial
- revisión de seguridad automática del commit de la fase 4a (resource-bound-bypass y fail-open-state-reset en rust/src/history.rs)
Acceptance criteria:
- el tope (`ARP_STATE_LIMIT`, 100000) cuenta pares (ip, mac); al pasarlo, la memoria se rehace con lo aún no escrito y queda «parcial»: desde entonces, una IP o MAC ausente se busca en `arp_bindings` antes de dar nada por nuevo, así que un reinicio no oculta el cambio de una vinculación guardada; `arp_state_resets` lo cuenta y se avisa en el log
- tests `arp_memory_is_bounded_and_reloads_the_newest` y `a_reset_still_sees_the_bindings_on_record`
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/437
Status: ready for review
Validation (when fixed): `cargo test` — verde (102 + 18); captura real: los 5 eventos ARP siguen saliendo igual
```

```text
Title: [low] Al arrancar se cargaban las vinculaciones ARP más antiguas
Owner: @jorgelsc-dev
Severity: low — `arp_known_pairs` hacía `ORDER BY last_seen ASC LIMIT 100000`: con más filas que el límite (posible con `max_arp_bindings` hasta 1000000) se aprendían las más viejas y se perdía la última MAC de cada IP
Evidence:
- Python `HistoryStoreMixin.arp_known_pairs`
Acceptance criteria:
- se cargan las `limit` más recientes, aplicadas de la más vieja a la más nueva, y si la carga llena el límite la memoria queda «parcial» y consulta la base; test `arp_memory_is_bounded_and_reloads_the_newest`
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/437
Status: ready for review
Validation (when fixed): `cargo test` — verde
```

```text
Title: [low] Los nombres Unicode no pasan por nameprep antes de Punycode
Owner: @jorgelsc-dev
Severity: low — Python usaba el códec `idna` (IDNA 2003: NFKC y case folding antes de Punycode); Rust solo pasa a minúsculas, así que una etiqueta no normalizada puede dar otro `base_domain`. Los nombres que llegan por DNS ya son ASCII, y el caso solo aparece con mDNS/LLMNR en Unicode
Evidence:
- rust/src/domains.rs `ascii_name`; Python `domain_names._ascii_name`
Acceptance criteria:
- normalizar NFKC sin dependencias, o documentar que los nombres de la red ya llegan en forma A
PR/commit: N/A — sin cambio en esta fase
Status: new
```

```text
Title: [low] Pasar una IP a la whitelist no purga su historial DNS/ARP
Owner: @jorgelsc-dev
Severity: low — `POST /api/whitelist/ip` borra paquetes, flujos, tags, payloads, dominios y rutas de la IP, pero sus filas de `dns_history`, `arp_bindings` y `arp_events` quedan (igual que en Python), y lo que el recorder tenga pendiente se escribe después de la purga
Evidence:
- rust/src/lists.rs `purge_ip_data`; Python `SniffStore.purge_ip_data` (store.py en 5b40f96) tampoco tocaba el historial
- revisión de seguridad automática del commit de la fase 4a (incomplete-data-purge en rust/src/sniffer.rs)
Acceptance criteria:
- decidir si «dejar de seguir este host» incluye su historial; si sí, purgar las filas donde aparece (ip/previous_ip, answer/last_client/last_resolver/clients_json/resolvers_json), descartar sus pendientes en el recorder y probarlo
PR/commit: N/A — cambia el contrato de Python; queda para decidir
Status: new
```

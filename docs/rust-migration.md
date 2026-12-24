# Migración a Rust

El runtime Python (`sniff4hound/`, unas 35.000 líneas y 114 rutas HTTP) se
retiró del repositorio el 2026-12-23 (desde el commit `5b40f96` queda solo en el historial de git).
Se reescribe en Rust en `rust/` con una única dependencia,
[`wsbuilder`](https://crates.io/crates/wsbuilder) `=0.1.1`, que a su vez no
tiene ninguna. HTTP/1.1, HTTP/2, TLS 1.3, la PKI local, WebSocket, JSON, el ORM
SQLite y la criptografía vienen de esa crate. No se añaden más crates.

## Arquitectura de destino

```text
sniff4hound.service (root, capacidades de red)      sniff4hound-desktop (operador)
┌──────────────────────────────────────────┐        ┌──────────────────────────────┐
│ /usr/bin/sniff4hound  (Rust, wsbuilder)   │ HTTPS  │ Electron: bandeja + ventana  │
│  API /api/*, WS, captura, honeypot        │◀──────▶│ fija la CA local, añade      │
│  consola Vue en /usr/share/sniff4hound/web│ 45678  │ Bearer <código>              │
│  CA local /var/lib/sniff4hound/tls        │        └──────────────────────────────┘
└──────────────────────────────────────────┘
```

- **Un solo proceso privilegiado**, gestionado por systemd. Mantiene solo
  `CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE` y `CAP_CHOWN`, con
  `ProtectSystem=strict` y el resto del endurecimiento de la unit.
- **La consola Vue no cambia.** Ya funciona en un navegador normal: usa
  `location.origin`, hash history y `Authorization: Bearer`. Rust sirve
  `web/dist`.
- **Electron solo es cliente.** No arranca el backend ni corre como root.
  Recupera el sandbox de Chromium (`chrome-sandbox` 4755), que era el
  endurecimiento pendiente en `AGENTS.md`.
- **Mismo contrato HTTP que Python.** Cada ruta portada conserva la forma de
  su respuesta. Las rutas `/api/*` sin portar responden `501 not_implemented`
  después de autenticar, no un 404 silencioso.

## Fases

| Fase | Alcance | Estado |
| --- | --- | --- |
| 1 | Crate, HTTPS con CA persistente, código de seguridad con backoff, consola estática, `/api/auth/session`, `/publicca`, `/api/hello`, `/api/echo`, `/api/endpoints/`; paquetes `.deb`, shell Electron, repo APT e `install.sh` | hecho |
| 2a | Persistencia en el ORM de wsbuilder (`store.rs`): esquema completo de Python sobre el mismo `Sniff4Hound.db`, `runtime_config`, contrato de errores (`error.rs`), blacklist/whitelist (`lists.rs`), ubicación declarada, ámbitos de detección, configuración del historial y `/api/data/storage` | hecho |
| 2b | Ciclo de vida de los datos (`retention.rs`): política de retención con barrido periódico, `/api/data/clear/`, `/compact/`, `/api/history/clear` y conversión al arrancar de bases `auto_vacuum=NONE`; ajustes de captura (`settings.rs`): límites, pipeline y exclusiones | hecho |
| 2c | Exportación CSV/JSON de alertas, endpoints, flujos y dominios (`export.rs`, `/api/export/*`) y registro propio del runtime en NDJSON con rotación (`logs.rs`, `/api/logs/config`, `/api/logs/tail`). Un solo proceso reparte por módulo entre `web.ndjson` y `capture.ndjson`; stderr sigue yendo al journal | hecho |
| 3a | Captura `AF_PACKET` por interfaz (`capture.rs`), decodificación L2–L4 con DNS, línea HTTP + Host y SNI TLS (`decode.rs`), caché acotada y jobs de proceso con whitelist, ámbitos y exclusiones (`sniffer.rs`), persistencia de paquetes, flujos, tags, payloads y catálogos de dominios/rutas (`packets.rs`), `/api/runtime/`, `/api/pipeline/reset` y canal en tiempo real SSE con ticket (`realtime.rs`) | hecho |
| 3b | Decoders de aplicación (`appdecode.rs`: TLS, SSH, HTTP, NTP, SMB, LDAP, LLDP… y DHCP, SNMP, Modbus, MQTT, NBNS, Syslog, TFTP, RADIUS, DNP3), facetas por protocolo (`facets.rs`), listados (`/ports/`, `/banners/`, `/tags/`, `/targets/`, `/api/domains/`, `/api/paths/`, `/api/intel/ips/`, `/api/protocols/snapshot/`) y feeds en tiempo real (`?feed=`, `subscribe_protocol_snapshot`). Quedan los feeds dashboard, analytics, map y soc; `/ws/` no se porta (la consola no usa WebSocket) | hecho |
| 4a | Historial DNS/ARP (`history.rs`): recorder agregado que ve cada paquete antes de la detección, eventos ARP, fabricante IEEE (`macvendor.rs`) y dominio base por la PSL (`domains.rs`), y `/api/history/{dns,arp,arp/devices,arp/events}/` | hecho |
| 4b | Detección: rulesets (`rules.rs`), catálogo integrado y su seed (`monitors.rs`), evaluación indexada con Aho-Corasick (`detect.rs`, `ahocorasick.rs`), los siete detectores de anomalías (`anomaly.rs`), alertas guardadas con sus tags y bytes crudos (`packets.rs`, `alerts.rs`) y `/api/monitors/*`, `/api/alerts/recent` y `/api/catalog/banner-rules/` | hecho |
| 5 | Honeypot y listeners, stream móvil, mDNS, IA (`wsbuilder::llm`) | pendiente |
| — | Retirada de Python (`sniff4hound/`, `tests/`) y del Electron antiguo (`desktop/`); la consola pasa a `web/` | hecho |
| 6 | Paridad: publicar `v1.0.0` en `stable` | pendiente |

Cada fase va en su propio PR. Cada ruta se marca en
`rust/src/api.rs::PORTED_ENDPOINTS` y se prueba con `App::dispatch` en
`rust/tests/`. `GET /api/migration/status` muestra el progreso en el runtime.

## Desarrollo

```bash
cd rust && cargo test && cargo clippy --all-targets -- -D warnings
SNIFF4HOUND_DATA_DIR=/tmp/s4h SNIFF4HOUND_PORT=45999 cargo run -- serve
curl --cacert /tmp/s4h/tls/ca.pem https://127.0.0.1:45999/api/health
cd desktop-shell && npm ci && npm test
packaging/deb/build.sh          # dist/apt/*.deb
```

Variables: `SNIFF4HOUND_HOST`, `SNIFF4HOUND_PORT` (45678),
`SNIFF4HOUND_DATA_DIR`, `SNIFF4HOUND_WEB_DIR`, `SNIFF4HOUND_REQUIRE_AUTH`,
`SNIFF4HOUND_SECURITY_CODE`, `SNIFF4HOUND_LOG_DIR` (`<data>/logs`), `SNIFF4HOUND_DB_PATH` (por defecto
`<data>/Sniff4Hound.db`; una ruta relativa cuelga del directorio de datos) y
`SNIFF4HOUND_RETENTION_DAYS` (7), `_ALERT_DAYS` (30), `_MAX_PACKETS` (200000) e
`_INTERVAL_SECONDS` (60), que la consola puede sobrescribir. Captura:
`SNIFF4HOUND_RUNTIME_MODE` (`sniffer`), `SNIFF4HOUND_CAPTURE_AUTO_START` (0),
`SNIFF4HOUND_CAPTURE_INTERFACES` (todas), `SNIFF4HOUND_PROMISCUOUS` (1),
`SNIFF4HOUND_CAPTURE_BUFFER_BYTES` (524288), `SNIFF4HOUND_POLL_TIMEOUT` (0.5),
`SNIFF4HOUND_CAPTURE_SOCKET_ERROR_LIMIT` (5),
`SNIFF4HOUND_CAPTURE_REOPEN_ATTEMPTS` (24) y
`SNIFF4HOUND_INTERFACE_VERIFY_SECONDS` (0.5).

Para probar la captura real sin root, `unshare -rnm` da `CAP_NET_RAW` sobre el
`lo` de un namespace propio; la comprobación de la cadena de directorios exige
además un chroot sobre un tmpfs propio (ver
`docs/qa/rust-migration-phase3a-2026-12-23.md`).

## Decisiones

- Guarda de origen como en Python: un cambio con `Origin`/`Referer` distinto de `https://<Host>` responde 403 `bad_origin`; nunca se confía en `X-Forwarded-*`. Sin cabeceras CORS: la consola y el shell Electron cargan desde el mismo origen.
- **Versión `1.0.0~next.<fecha>`**: queda por encima de todo `0.x` de Python y
  por debajo de `1.0.0`, así que `apt upgrade` pasa de Python a Rust y de
  `next` a `stable` sin pinning.
- **`sniff4hound-desktop` aparte**: el `.deb` combinado de Python pesa 111 MB y
  no cabe en Pages. Por eso el paquete de escritorio declara `Breaks`/`Replaces`
  contra `sniff4hound (<< 1.0.0~)`.
- **El código de seguridad se renueva en cada arranque**. Se escribe en
  `/var/lib/sniff4hound/security-code` (0640, grupo `sniff4hound`), y el shell
  vigila el archivo y recarga.
- **La app de escritorio y el CLI piden el código al socket local**
  `/run/sniff4hound/local.sock` (0666). Cada conexión se comprueba por
  `SO_PEERCRED` contra `/etc/passwd` y `/etc/group`: el grupo vale sin volver a
  iniciar sesión. `pair` emite códigos de un solo uso (10 min) que
  `/api/auth/session` cambia por un token de sesión. Se descartó confiar en
  loopback sin código, porque cualquier proceso local leería el tráfico
  capturado.
- **La CA local dura 10 años** y se guarda (`ca.key` 0600). wsbuilder rota la
  hoja en memoria cada día.
- **Mismo archivo y esquema SQLite que Python** (`Sniff4Hound.db`): una
  instalación que pasa de 0.x a 1.0.0~next conserva sus datos. La base nueva
  se crea 0600, con `auto_vacuum=INCREMENTAL` antes de activar WAL, porque
  WAL escribe la cabecera y fija el modo.
- **Errores con la forma de Python**: `{"status":"error","code","message"}`,
  con `invalid_request`/`invalid_json` (400), `not_found` (404),
  `internal_error` (500), `auth_required` (401 + `WWW-Authenticate`) y
  `auth_rate_limited` (429 + `retry_after`).
- **Diferencia deliberada con Python**: durante el bloqueo por intentos
  fallidos se rechaza también el código correcto. En Python seguía valiendo,
  así que adivinar durante el bloqueo no costaba nada.
- **Las regex de listas se validan con `wsbuilder::regex`** (tiempo lineal,
  sin lookaround ni retroreferencias). El patrón exacto de dominio/ruta que se
  guarda en `monitors` mantiene el lookaround de Python; el motor de
  detección lo reconoce como un literal con límites y lo busca sin regex.
- **El barrido de retención corre en su propio hilo** cada
  `retention_interval_seconds`, también al arrancar y aunque no haya captura.
  En Python solo lo disparaba el hilo de captura. Aplica la ventana temporal
  (las alertas high/critical duran `retention_alert_days`), los topes de filas,
  la retención del historial DNS/ARP y una recuperación acotada de páginas.
- **Detección como en Python**: con `persist_mode=alerts` (por defecto) se
  guardan las alertas y los silenciados; con `all`, todo. El hex y
  `raw_packet` solo se guardan en las alertas, y solo con la retención raw
  activa. El catálogo integrado se siembra al arrancar y se salta cuando su
  digest coincide. Se recompila en un hilo cuando cambia su sello, así que un
  cambio tarda entre 5 y 10 s en aplicarse. Las regex usan `wsbuilder::regex`
  (tiempo lineal); las 82 que este motor no admite, con retroreferencias o
  repeticiones posesivas, nunca casan. Los detectores de anomalías miran
  `transport`, no `proto`, y su estado está acotado. Detalle y tarjetas en
  `docs/qa/rust-migration-phase4b-2026-12-24.md`.
- **La búsqueda por fabricante del historial ARP no usa una función SQLite**:
  wsbuilder no puede registrarlas, así que los prefijos IEEE que casan se
  calculan en Rust y se pasan como arrays JSON, conservando la regla del
  prefijo más largo.
- **La memoria ARP del recorder está acotada** (100.000 IPs o MACs) y al
  arrancar se cargan las vinculaciones más recientes. Python no tenía tope y
  cargaba las más antiguas.
- **Una fila de `sessions` por arranque de captura**. Python creaba una por
  paquete guardado, porque su `session_id` siempre era 0.
- **La ruta HTTP también se redacta** (`?password=…` → `[REDACTED]`) en
  `packets.http_path` y en `paths`. Python solo redactaba el texto del payload.
- **`stats_update` se limita a uno por segundo**. Python mandaba uno tras cada
  paquete guardado.
- **`/realtime/stream` usa un ticket de un solo uso** (15 s, ligado a la IP) o
  el `Authorization` que añade el shell. Las acciones aún sin portar responden
  `unsupported_action` en el stream, y un `?feed=` sin portar responde 404.
- **Al apagar, primero se cierran los streams y la captura**, y luego se
  espera a las conexiones: SIGTERM termina en menos de un segundo aunque
  haya consolas conectadas.
- **`/api/data/compact/` responde en línea** y no como job diferido: la consola
  ya acepta la respuesta directa. Una base `auto_vacuum=NONE` de hasta 512 MiB
  de datos vivos se convierte sola al arrancar, si hay sitio para la copia.

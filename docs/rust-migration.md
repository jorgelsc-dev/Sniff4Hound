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
| 2c | Exportación (`/api/export/*`) y logs (`/api/logs/*`): dependen de los listados de las fases 3 y 4 y del registro del runtime | pendiente |
| 3 | Captura `AF_PACKET` (`sniffer.py`, `packet_pipeline.py`, decoders) y WebSocket/tiempo real | pendiente |
| 4 | Monitores, anomalías, rulesets, historial DNS/ARP | pendiente |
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
`SNIFF4HOUND_SECURITY_CODE`, `SNIFF4HOUND_DB_PATH` (por defecto
`<data>/Sniff4Hound.db`; una ruta relativa cuelga del directorio de datos) y
`SNIFF4HOUND_RETENTION_DAYS` (7), `_ALERT_DAYS` (30), `_MAX_PACKETS` (200000) e
`_INTERVAL_SECONDS` (60), que la consola puede sobrescribir.

## Decisiones

- **Versión `1.0.0~next.<fecha>`**: queda por encima de todo `0.x` de Python y
  por debajo de `1.0.0`, así que `apt upgrade` pasa de Python a Rust y de
  `next` a `stable` sin pinning.
- **`sniff4hound-desktop` aparte**: el `.deb` combinado de Python pesa 111 MB y
  no cabe en Pages. Por eso el paquete de escritorio declara `Breaks`/`Replaces`
  contra `sniff4hound (<< 1.0.0~)`.
- **El código de seguridad se renueva en cada arranque**. Se escribe en
  `/var/lib/sniff4hound/security-code` (0640, grupo `sniff4hound`), y el shell
  vigila el archivo y recarga.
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
  guarda en `monitors` mantiene el lookaround de Python, para el motor de la
  fase 4.
- **El barrido de retención corre en su propio hilo** cada
  `retention_interval_seconds`, también al arrancar y aunque no haya captura.
  En Python solo lo disparaba el hilo de captura. Aplica la ventana temporal
  (las alertas high/critical duran `retention_alert_days`), los topes de filas,
  la retención del historial DNS/ARP y una recuperación acotada de páginas.
- **`/api/data/compact/` responde en línea** y no como job diferido: la consola
  ya acepta la respuesta directa. Una base `auto_vacuum=NONE` de hasta 512 MiB
  de datos vivos se convierte sola al arrancar, si hay sitio para la copia.

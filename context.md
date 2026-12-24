# Sniff4Hound — contexto

## Qué es
Sniffer y honeypot de red para Linux con consola web (Vue 3 + Vuetify). El
runtime es Rust (`wsbuilder` como única dependencia) y se distribuye por un
repositorio APT firmado. El runtime Python se retiró el 2026-12-23 (está en el
historial, en `5b40f96`). La reimplementación avanza por fases.

## Estructura
- Python retirado: para portar, lee el original con `git show 5b40f96:sniff4hound/<archivo>.py` (114 rutas en `app.py`, el esquema en `store.py`).
- `rust/`: runtime Rust. `api.rs` (rutas, `PORTED_ENDPOINTS`), `auth.rs` (código de 8 caracteres y backoff), `tls_store.rs` (CA persistente), `web.rs` (SPA estática y CSP), `config.rs` (env `SNIFF4HOUND_*`), `error.rs` (contrato de errores), `store.rs` (SQLite `Sniff4Hound.db`, mismo esquema que Python), `lists.rs` (blacklist/whitelist), `retention.rs` (retención y barrido, limpieza, compactación), `settings.rs` (límites, pipeline, exclusiones), `capture.rs` (AF_PACKET por FFI), `decode.rs` (tramas → `Packet`), `sniffer.rs` (motor y pipeline), `packets.rs` (persistencia de paquetes), `runtime.rs` (modo/motores/interfaces), `appdecode.rs` (decoders de aplicación, `DETAIL_KEYS`), `facets.rs` (facetas por protocolo de `data/protocol_facets.json`), `listings.rs` (listados y snapshot de protocolo), `feeds.rs` (feeds `?feed=`), `history.rs` (historial DNS/ARP), `rules.rs`/`monitors.rs`/`detect.rs`/`anomaly.rs`/`alerts.rs` (detección), `local.rs` (socket de control para shell y CLI), `macvendor.rs` (fabricante IEEE), `domains.rs` (PSL), `realtime.rs` (hub, tickets, SSE, suscripciones y su hilo repartidor), `netutil.rs`, `text.rs`. Tests en `rust/tests/api.rs` con `App::dispatch`.
- `web/`: SPA Vue que sirve Rust (hash history, `location.origin`, Bearer). Antes estaba en `desktop/frontend/`.
- `rust/data/`: catálogos JSON empaquetados (monitores, reglas, registro IP, fabricantes MAC, PSL).
- `desktop-shell/`: Electron delgado para Rust (bandeja, ventana, pinning de la CA e inyección del Bearer). `lib/runtime.js` es lógica pura con tests.
- `packaging/deb/`: `build.sh` y los scripts y la unit de cada paquete. `packaging/apt/`: `build_repo.sh`, `fetch_release_debs.sh` e `install.sh`.
- Docs: `docs/rust-migration.md` (fases), `docs/install.md` (APT), `docs/qa/` (tarjetas por fase).

## Cómo correr y probar
- Rust: `cd rust && cargo test && cargo clippy --all-targets -- -D warnings`.
- Runtime local: `SNIFF4HOUND_DATA_DIR=/tmp/s4h SNIFF4HOUND_PORT=45999 cargo run -- serve`; después `curl --cacert /tmp/s4h/tls/ca.pem https://127.0.0.1:45999/api/health`.
- Shell: `cd desktop-shell && npm ci && npm test`. Para abrirlo, `SNIFF4HOUND_DATA_DIR=... SNIFF4HOUND_PORT=... npm run dev`. `npm ci` no descarga el binario de Electron (npm 12 bloquea install scripts); Usa `npm rebuild electron` o un Electron ya instalado.
- Para verificarlo por CDP, usa `SNIFF4HOUND_DESKTOP_DEBUG_PORT=9224`.
- Captura real sin sudo: `unshare -rnm` (CAP_NET_RAW en el `lo` del namespace) más un chroot sobre tmpfs, porque la cadena de directorios de la base no puede incluir dirs de "nobody". Receta en `docs/qa/rust-migration-phase3a-2026-12-23.md`.
- Paquetes: `packaging/deb/build.sh` genera `dist/apt/` (`SKIP_FRONTEND=1` reutiliza `dist/`).
- Repo APT de prueba: `ALLOW_UNSIGNED=1` o una clave desechable con `APT_SIGNING_KEY`, más `APT_CONFIG` para un apt aislado.
- Web: `cd web && npm ci && npm test && npm run build`.
- Docs (lo único que queda en Python): MkDocs con `requirements-docs.txt`.

## Decisiones
- El barrido de retención es un hilo propio (`spawn_sweeper` en `main.rs`), no depende de la captura.
- Guarda de origen (`auth::guard_origin`, en `guarded`): un cambio desde otro origen da 403 `bad_origin`. Sin CORS, porque la consola es del mismo origen.
- `runtime_config.capture_resume` guarda si el operador dejó la captura activa, y el arranque la reanuda (`apt upgrade` reinicia el servicio). El escritorio solo se instala con un display manager o sesiones X11/Wayland, nunca solo por `graphical.target`.
- Feeds: un stream `?feed=` lleva solo su feed (no los broadcasts); un único hilo reparte las entregas y salta a quien tenga ≥4 eventos sin leer. Las tablas de facetas salen de Python a `rust/data/protocol_facets.json`; un test exige que `DETAIL_KEYS` coincida.
- Historial DNS/ARP: `Sniffer::process` llama a `history.observe` tras la whitelist y antes de todo lo demás; un hilo fusiona cada 2 s. La búsqueda por fabricante pasa prefijos IEEE como JSON (`json_each`) porque wsbuilder no registra funciones SQLite.
- Detección (fase 4b): `Detector` en `Sniffer::process`; el catálogo se siembra en `serve` (se salta si el digest coincide; pico de 329 MB solo esa vez, `malloc_trim` después) y se recompila en un hilo al cambiar su sello. 82 regex sin soporte en wsbuilder nunca casan (test `unsupported_catalog_regexes_are_known`). Una fila de `sessions` por arranque de captura (Python creaba una por paquete). `main.rs` cierra streams y captura al recibir la señal, antes de esperar conexiones.
- Logs (fase 2c): `logs.rs` escribe NDJSON en `<data>/logs/` (o `SNIFF4HOUND_LOG_DIR`) repartido por módulo entre `web` y `capture`, más stderr para el journal; usar `log_info!`/`log_warn!`/`log_error!` en vez de `eprintln!` (salvo salida de la CLI). `ApiError` no implementa Display: en tests, `format!("{e:?}")`.
- Errores con forma Python (`code`). Durante el bloqueo de auth se rechaza también el código correcto (Python lo aceptaba).
- Solo `wsbuilder` en Rust, fijado `=0.1.1`. Nada de libc ni de otras crates: FFI mínima con `extern "C"` (geteuid).
- Runtime: servicio systemd como root con capacidades mínimas. Escucha HTTPS en 127.0.0.1:45678 (`/etc/default/sniff4hound`).
- Código de seguridad nuevo en cada arranque, en `/var/lib/sniff4hound/security-code` (0640, grupo `sniff4hound`).
- Escritorio y CLI sin código: lo piden al socket `/run/sniff4hound/local.sock` (0666, SO_PEERCRED contra `/etc/group`, sin re-login). `sniff4hound pair` emite códigos de un uso (10 min) que `/api/auth/session` cambia por `session_token`, solo en memoria. No hay confianza en loopback.
- Las versiones `next` son `1.0.0~next.<fecha>` (más que cualquier 0.x de Python y menos que 1.0.0). `stable` empieza en `v1.0.0`.
- Un `.deb` no puede pasar de 99 MB: Pages no admite archivos de más de 100 MB. Por eso el escritorio va en un paquete aparte.
- Clave de firma APT: huella `66CB567A…8F10E9` (ed25519, caduca el 2031-12-23), en el secret `APT_SIGNING_KEY` del entorno `apt-signing` (solo `main`). La copia de respaldo y el certificado de revocación están fuera del repo, en `~/.local/share/sniff4hound-apt-signing/` de la máquina del mantenedor.
- Repo APT sin dominio propio: repos flat como assets de las releases `apt-next` y `apt-stable`, regenerados en cada despliegue de docs-pages a partir de las releases `next-*` y `v*`. Los firma el job `apt` (aislado, sin npm ni pip, secret del entorno `apt-signing`) y los sube `apt-release`. `install.sh` sale de raw.githubusercontent.com y lleva dentro la clave pública; Pages conserva la copia antigua y el postinst migra los sources viejos.

## Pendientes
- Seguimiento de la 2c: `slow_ms` sin aplicar (no hay hook SQL) e índice de alertas del export en memoria (`docs/qa/rust-migration-phase2c-2026-12-24.md`). Feeds dashboard/analytics/map/soc, perfil de dispositivo del catálogo de IPs y `/api/intel/ips/graph` (tarjetas en `docs/qa/rust-migration-phase3b-2026-12-24.md`). Seguimiento de la 4b: regex con retroreferencias, RSS del catálogo (~100 MB) y tamaño del binario (`docs/qa/rust-migration-phase4b-2026-12-24.md`). Fases 5–6: honeypot y móvil, y paridad (v1.0.0 en stable).
- `install.sh` está probado en contenedores Debian 13 y Ubuntu 24.04 con systemd (`docs/qa/install-e2e-2026-12-24.md`). Falta probarlo en una VM con escritorio real y en una interfaz física.

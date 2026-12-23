# Migración Rust, fase 2a: persistencia (2026-12-23)

Esta fase añade SQLite con el ORM de `wsbuilder`, sobre el esquema de Python. Con esa base se portan las rutas de configuración y de listas: ubicación, ámbitos de detección, blacklist/whitelist, historial y almacenamiento. Los errores vuelven a tener la forma de Python.

## Validación ejecutada

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` y `cargo test --locked`: 22 tests unitarios y 8 de integración, todos en verde.
- Runtime real sobre una copia de un `Sniff4Hound.db` de 42 MB creado por Python: las seis rutas GET responden 200. `POST /api/blacklist/` crea la entrada y su monitor (`source='blacklist'`). `/api/whitelist/ip` sin confirmar devuelve `confirm_required`, y un cuerpo inválido da `invalid_json`. `journal_mode` queda en `wal`.
- Una base nueva queda en 0600 con `auto_vacuum=2` (test `settings_persist_in_the_database`).

## Tarjetas

```text
Title: [medium] auto_vacuum=INCREMENTAL no se aplicaba en bases nuevas
Owner: @claude-agent
Severity: medium — sin modo incremental, la recuperación de espacio de la retención no hace nada y el archivo solo crece
Evidence:
- test settings_persist_in_the_database: `/api/data/storage` devolvía auto_vacuum 0. `DatabaseOptions.enable_wal` pone journal_mode=WAL antes que los PRAGMA propios, y WAL escribe la cabecera
Acceptance criteria:
- una base creada por el runtime informa `auto_vacuum: 2` e `incremental_reclaim: true`
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/427
Status: verified
Validation (when fixed): cargo test --locked — 8/8 integración; curl /api/data/storage sobre una base nueva — auto_vacuum 2
```

```text
Title: [medium] La base de datos se creaba con el umask (0644 con capturas dentro)
Owner: @claude-agent
Severity: medium — guarda payloads capturados; con 0644, cualquier usuario local que llegue al directorio puede leerlos
Evidence:
- SQLite crea el archivo con 0666 menos el umask; el directorio de datos de un usuario no es necesariamente 0700
- revisión de seguridad automática del primer commit de #427: una base que ya existía (las de Python son 0644) mantenía su modo
- segunda revisión: comprobar por ruta y luego hacer chmod deja una carrera (TOCTOU) con enlaces simbólicos
Acceptance criteria:
- una base nueva se crea 0600 y SQLite hereda ese modo en -wal y -shm
- al abrir, cada archivo se abre una sola vez con O_NOFOLLOW, y las comprobaciones (archivo normal, del usuario efectivo, un solo enlace) y el chmod 0600 se hacen sobre ese descriptor; si una falla, el arranque se detiene
- el directorio debe ser del usuario o de root. Si es propio y tiene escritura de grupo u otros (umask 002), se le quita; si es de root y la tiene (p. ej. /tmp), el arranque se detiene. Los directorios que faltan se crean 0700
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/427
Status: verified
Validation (when fixed): tests settings_persist_in_the_database y open_tightens_existing_files_and_refuses_symlinks (enlace simbólico, enlace duro, directorio 0777) — ok; copia de una base Python 0644 — pasa a 0600 con -wal/-shm en 0600
```

```text
Title: [medium] Python aceptaba el código correcto durante el bloqueo por intentos fallidos
Owner: @claude-agent
Severity: medium — durante el bloqueo, los intentos erróneos devolvían 429 sin contar y el correcto devolvía 200, así que adivinar no costaba nada
Evidence:
- `git show 5b40f96:sniff4hound/app.py`, `_guard_request_auth`: autentica antes de consultar RATE_LIMITER
Acceptance criteria:
- en Rust, una fuente bloqueada recibe 429 `auth_rate_limited` también con el código correcto
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/427
Status: verified
Validation (when fixed): test auth_errors_follow_python_contract — 429 con el código correcto tras 5 fallos
```

```text
Title: [medium] Los patrones de blacklist exactos usan lookaround, y wsbuilder::regex no lo admite
Owner: @jorgelsc-dev
Severity: medium — el motor de monitores de la fase 4 no podrá compilar `(?<!…)…(?!…)` tal cual
Evidence:
- lists.rs::literal_packet_text_pattern reproduce el patrón de Python; la documentación de wsbuilder/src/regex.rs dice: "No hay capturas ni lookaround"
Acceptance criteria:
- la fase 4 traduce ese patrón a una comprobación de límites propia, o wsbuilder añade lookaround; un test confirma que "evil.com" no coincide con "notevil.com"
PR/commit: N/A — depende del motor de la fase 4
Status: new
```

```text
Title: [low] Los datos de una instalación Python no pasan solos al servicio Rust
Owner: @jorgelsc-dev
Severity: low — Python guardaba en ~/.local/share/sniff4hound del operador; el servicio Rust usa /var/lib/sniff4hound
Evidence:
- `git show 5b40f96:sniff4hound/settings.py`, `default_data_dir()`
Acceptance criteria:
- documentar la copia manual de Sniff4Hound.db, o importarla en postinst cuando /var/lib/sniff4hound no tenga base
PR/commit: N/A — decisión pendiente
Status: new
```

```text
Title: [low] Las bases antiguas con auto_vacuum=NONE no se convierten
Owner: @jorgelsc-dev
Severity: low — solo afecta a las bases que vienen de Python antiguo; `/api/data/storage` lo indica con `incremental_reclaim: false`
Evidence:
- Python lo resolvía con `_vacuum_to_incremental` desde `POST /api/data/compact/`, que todavía no está portado
Acceptance criteria:
- en la fase 2b, `/api/data/compact/` deja la base en auto_vacuum 2
PR/commit: N/A — fase 2b
Status: new
```

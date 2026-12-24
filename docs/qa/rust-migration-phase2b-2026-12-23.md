# Migración Rust, fase 2b: ciclo de vida de los datos (2026-12-23)

Esta fase porta la retención y su barrido, la limpieza, la compactación y la conversión de bases antiguas. También porta los ajustes de captura que se guardan en `runtime_config`: límites, pipeline y exclusiones.

## Validación ejecutada

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` y `cargo test --locked`: 31 tests unitarios y 11 de integración, todos en verde.
- Binario release sobre una copia de una base Python de 43 MB:
  - las rutas GET devuelven los valores por defecto, y el `limit_state` que dejó la captura Python se lee tal cual;
  - con 300 paquetes de enero y 5 de hoy insertados, el barrido del arranque deja 5 y devuelve páginas libres;
  - SIGTERM cierra el servidor y el hilo de retención (rc 0).
- Una base creada con `auto_vacuum=NONE` sale del arranque en modo 2 (test `old_databases_are_converted_to_incremental_vacuum`).

## Tarjetas

```text
Title: [medium] /api/logs/config y /api/logs/tail sin portar: el runtime Rust no tiene registro propio
Owner: @jorgelsc-dev
Severity: medium — el panel de logs de Ajustes recibe 501; el runtime escribe en stderr, que systemd lleva al journal
Evidence:
- Python rotaba sus propios archivos (`log_setup.py`); en Rust no hay equivalente
Acceptance criteria:
- decidir journal o archivo propio; /api/logs/config aplica el nivel y /api/logs/tail devuelve las últimas líneas con el filtro de nivel
- decisión (fase 2c): archivo NDJSON propio (`rust/src/logs.rs`) además de stderr para el journal
PR/commit: PR de la fase 2c — docs/qa/rust-migration-phase2c-2026-12-24.md
Status: ready for review
Validation (when fixed): cargo test --test api log_settings_and_tail — ok; Electron, Ajustes → Logs lista logs/web.ndjson
```

```text
Title: [low] La limpieza total no emite progreso (data_clear_progress)
Owner: @jorgelsc-dev
Severity: low — la barra de progreso del diálogo «Borrar datos» vivía de difusiones WebSocket, que llegan en la fase 3
Evidence:
- Python: `hub.broadcast({"type": "data_clear_progress", ...})` en `clear_detections_api`
Acceptance criteria:
- con el hub WebSocket de la fase 3, `purge_capture_data` emite las fases deleting, compacting y done
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/430
Status: ready for review
Validation (when fixed): `retention::purge_capture_data_with` difunde `data_clear_progress` por el hub en `/api/data/clear/` con `scope=everything`; test `retention::tests::purge_and_history_clear` (deleting → done con rows_done = rows_total) — ok
```

```text
Title: [low] /api/data/compact/ bloquea la petición mientras dura el VACUUM
Owner: @jorgelsc-dev
Severity: low — en una base grande la petición tarda; el resto del servidor sigue atendiendo, pero la escritura queda bloqueada durante la reescritura
Evidence:
- Python podía devolver un job diferido (`/api/jobs/`); el port responde en línea
Acceptance criteria:
- portar /api/jobs/ y diferir compact cuando pase de la ventana en línea
PR/commit: N/A — pendiente con /api/jobs/
Status: new
```

```text
Title: [low] statvfs se declara con la estructura glibc de 64 bits
Owner: @jorgelsc-dev
Severity: low — vale para amd64 y arm64 (los paquetes que se publican); en 32 bits mediría mal el espacio libre y la conversión del arranque podría intentarse sin sitio (VACUUM falla sin dañar la base)
Evidence:
- rust/src/retention.rs, `StatVfs`
Acceptance criteria:
- si se publican paquetes de 32 bits, usar la estructura de esa arquitectura o saltar la comprobación
PR/commit: N/A — no hay paquetes de 32 bits
Status: new
```

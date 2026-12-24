# Migración Rust, fase 2c: exportación y logs (2026-12-24)

Esta fase porta `export.py` y `log_setup.py` junto con sus rutas de `app.py`.
Con ella vuelven las descargas IOC de Investigar y SOC y el panel «Logs» de
Ajustes.

## Qué cambia

- `rust/src/export.rs` exporta cuatro datasets en CSV o JSON, con los mismos campos que Python:
  - `alerts`: agrupa por monitor, origen, destino, puerto y protocolo, y conserva la peor severidad, los hits y el primer y último avistamiento;
  - `endpoints`: añade el número de alertas, la peor severidad y las reglas de cada IP;
  - `flows`;
  - `domains`.

  El CSV sigue RFC 4180 con `\r\n`. Una celda que empieza por `=`, `+`, `-` o `@` (también tras espacios), o por tabulador o salto de línea, lleva delante un `'` para que la hoja de cálculo no la ejecute como fórmula. También lo lleva una fórmula que sigue a `,`, `;`, tabulador, `|` o salto de línea dentro de la celda, porque una hoja que separa por `;` (la opción por defecto en muchos idiomas) o un lector que ignora las comillas empieza ahí otra celda. La descarga lleva `Content-Disposition` y `Access-Control-Expose-Headers`.
- La búsqueda de `alerts` es por entidad exacta, como en Python tras el hallazgo 1.21:
  - una IP casa con el origen o el destino en sus formas cruda y canónica;
  - un dominio casa con `domain` o con `http_host` sin el puerto;
  - un dominio no válido da 400.
- `rust/src/listings.rs` añade el filtro de flujos de `_flow_filter`: ventana sobre `last_seen`, protocolo y búsqueda en cinco columnas.
- `rust/src/logs.rs` es el registro del runtime:
  - escribe NDJSON en `<data>/logs/web.ndjson` y `capture.ndjson` (o en `SNIFF4HOUND_LOG_DIR`), con los mismos campos que Python;
  - el runtime Rust es un solo proceso, así que reparte por módulo: captura, decodificación, historial y detección van a `capture`, y el resto a `web`;
  - rota por tamaño, conserva N copias y borra las que superan la retención;
  - los archivos se crean con modo 0640 y `O_NOFOLLOW`, y la carpeta con 0750;
  - stderr sigue recibiendo la línea `[sniff4hound] …` para el journal.

  Los `eprintln!` del runtime pasan a `log_info!`, `log_warn!` y `log_error!`. Antes de `init` (CLI y tests) solo escriben en stderr.
- Rutas:
  - `/api/export/` y `/api/export/{alerts,endpoints,flows,domains}`;
  - `/api/logs/config` (GET/POST), que valida como `coerce_log_settings` y aplica sin reiniciar;
  - `/api/logs/tail` (`source`, `lines` hasta 2000 y `level`).
- Un `get` por el stream en tiempo real a una ruta `/api/*` sin migrar responde ahora 501, como por HTTP. Antes respondía 404 «no such route».

## Validación ejecutada

- `cargo fmt --check` y `cargo clippy --all-targets -- -D warnings` no dan avisos.
- `cargo test` pasa 138 tests unitarios y 21 de integración.
- Tests unitarios:
  - `csv_is_rfc4180_and_formula_safe`: comillas, comas, saltos de línea, las fórmulas `=`, ` -1` y `\t`, y fórmulas tras separador (`x;=1+1`, `y\t @SUM(1)`, `a, -b|+c`, `z\n=x`); `a-b;c=d` no se toca;
  - `formats_and_filenames`;
  - `config_validation_matches_python`;
  - `sink_rotates_and_prunes_by_count`;
  - `records_split_by_source`.
- Tests de integración:
  - `monitors_rulesets_and_alerts_over_http` exporta la alerta guardada:
    - en CSV, la busca por su IP exacta y comprueba las cabeceras de descarga;
    - una IP parcial no casa;
    - `bad..domain` y `format=xml` dan 400;
    - los datasets `endpoints`, `flows` y `domains` tienen su forma, y el endpoint remoto lleva `alert_count=1` y `max_severity=high`.
  - `log_settings_and_tail`:
    - `/api/logs/config` con sus valores por defecto y la validación;
    - el tail separa `capture` y `web` y filtra por nivel;
    - `source=bad` y `level=TRACE` dan 400.
  - `realtime_commands_answer_on_the_stream`: un `get` de `/api/charts/analytics` da 501 y uno de `/nope` da 404.
- Runtime release con la consola en Electron (CDP):
  - Ajustes → Logs mostró la configuración. El cambio a DEBUG se guardó, y «Actualizar» listó el seed del catálogo y la URL desde `logs/web.ndjson` (modo 0640).
  - Investigar → «Exportar indicadores» → Alertas (CSV) descargó el archivo.
  - `/api/export/flows?format=csv` respondió `text/csv; charset=utf-8` con `filename="sniff4hound-flows-20261224T223220+0000.csv"`.
  - El código de seguridad no aparece en el log, solo la ruta de su archivo.

## Cards

La tarjeta de la fase 2b «[medium] /api/logs/config y /api/logs/tail sin portar» se actualiza en [rust-migration-phase2b-2026-12-23.md](rust-migration-phase2b-2026-12-23.md), sin duplicarla.

```text
Title: [low] slow_ms se guarda pero no se aplica: no hay hook de tiempo SQL
Owner: sin asignar
Severity: low — el panel promete «por encima de este tiempo se registra como WARNING» y en DEBUG «sentencias SQL»; el runtime Rust no registra sentencias
Evidence:
- rust/src/logs.rs `LogConfig::slow_ms`: se valida (10–60000) y se guarda en `runtime_config`, nadie lo lee
- Python: `logger.py` envolvía el cursor de sqlite3; `wsbuilder::orm::Database` no expone hook de ejecución
- web/src/views/SettingsView.vue: textos «Sentencia SQL lenta» y «DEBUG registra … sentencias SQL»
Acceptance criteria:
- una consulta del store más lenta que slow_ms deja un WARNING con su duración, o la consola deja de ofrecer el ajuste
PR/commit: N/A — seguimiento; esta fase conserva el ajuste para no romper el contrato
Status: new
```

```text
Title: [low] El índice de alertas del export de endpoints carga todas las alertas de la ventana en memoria
Owner: sin asignar
Severity: low — paridad con Python (`_alert_index`); con muchas alertas en la ventana, la exportación de endpoints usa memoria proporcional
Evidence:
- rust/src/export.rs `alert_index` → `all_alerts(store, &q, "")` sin límite
Acceptance criteria:
- el índice se calcula con un GROUP BY en SQL o con un tope, y la exportación marca `partial` si lo alcanza
PR/commit: N/A — seguimiento de rendimiento
Status: new
```

```text
Title: [low] Un get por el stream a una ruta sin migrar respondía 404 «no such route»
Owner: Claude (fase 2c)
Severity: low — Investigar mostraba «no such route» para `/api/charts/analytics` en vez de decir que el endpoint aún no está migrado
Evidence:
- Electron (CDP), vista Investigar: texto «no such route» en el panel
- rust/src/api.rs `get_result`
Acceptance criteria:
- una ruta `/api/*` sin registrar responde 501 por el stream, como por HTTP; una ruta desconocida fuera de la API sigue dando 404 (hecho)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/440
Status: ready for review
Validation (when fixed): cargo test --test api realtime_commands_answer_on_the_stream — ok
```

```text
Title: [medium] El CSV solo neutralizaba fórmulas al principio de la celda
Owner: Claude (fase 2c)
Severity: medium — paridad con Python; un valor capturado como `x;=1+1` en un banner o dominio se abre como fórmula en una hoja que separa por `;` (o por tabulador), aunque la celda vaya entre comillas para el lector con `,`
Evidence:
- revisiones de seguridad de los commits 21d16c8 y 3b748da: rust/src/export.rs `cell` / `guard_after_separators`
- Python `export.py` `_csv_cell` solo miraba el primer carácter tras los blancos
Acceptance criteria:
- un `'` va justo tras `,`, `;`, tabulador, `|` o salto de línea cuando le sigue `= + - @`, saltando blancos, caracteres de control y comillas (`x;"=1+1`, `x;""=1+1`); al principio de la celda se saltan también las comillas (`"=1`); el resto del valor no cambia (hecho)
- releído con `csv` de Python con `,`, `;`, tabulador y `|` como separador, ninguna celda ni línea empieza por fórmula (hecho)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/440
Status: ready for review
Validation (when fixed): cargo test --lib export — csv_is_rfc4180_and_formula_safe ok
```

```text
Title: [low] CodeQL rust/cleartext-logging: las rutas de la CA y del código de seguridad llegaban al log de archivo
Owner: Claude (fase 2c)
Severity: low — solo rutas, no el código ni la clave (la CA es pública en /publicca); pero el log de archivo se lee por /api/logs/tail
Evidence:
- CodeQL alerta 25 en el PR 440: rust/src/logs.rs:387, con origen en `config.security_code_path().display()` y después en `ca_files(..).cert.display()` (SARIF del análisis de df0d33b, main.rs:114), ambos en rust/src/main.rs `serve`
Acceptance criteria:
- esos dos mensajes solo van a stderr, como antes de la fase 2c; CodeQL no abre alertas nuevas en logs.rs (hecho)
- seguimiento del dueño: las alertas 21, 22 y 24 de main.rs (ruta de la CA en stderr, salida de `sniff4hound code` y errores de la CLI), ya abiertas en main, son por diseño; descartarlas con su motivo en code scanning
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/440
Status: ready for review
Validation (when fixed): gh pr checks 440 — CodeQL
```

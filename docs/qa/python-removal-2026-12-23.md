# Retirada de Python (2026-12-23)

PR #416 deja el repositorio con un solo runtime: Rust sobre `wsbuilder`. Se borran el paquete Python, sus tests y el Electron antiguo; la consola Vue pasa a `web/` y los datos de referencia a `rust/data/`.

## Validación ejecutada

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` y `cargo test --locked`: 15/15.
- `web`: lint correcto, 135/135 tests unitarios y build correcto, antes y después de actualizar vite.
- `node scripts/check-lockfile-registries.mjs`: los tres lockfiles pasan. Un lockfile v1 y casos sintéticos v3 fallan como se espera.
- `mkdocs build --strict`: sale con 0.
- `SKIP_DESKTOP=1 build.sh` con `web/dist` genera un `.deb` de 3,1 MB con la consola.

## Tarjetas

```text
Title: [high] vite 8.3.5 con aviso crítico (GHSA-p4f5-76q4-ffq7) en el lockfile de la consola
Owner: @claude-agent
Severity: high — dependency-review lo marca como crítico; renombrar desktop/frontend a web/ hace que el lockfile cuente como nuevo
Evidence:
- check dependency-review del PR #416, antes de 81e81f3: falla por vite 8.3.5
Acceptance criteria:
- web/package-lock.json fija vite ≥ 8.4.5 y dependency-review pasa
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/416 (81e81f3)
Status: verified
Validation (when fixed): npm audit fix en web, landing y desktop-shell; dependency-review — pass
```

```text
Title: [medium] El comprobador de registros npm podía saltarse entradas (falla en abierto)
Owner: @claude-agent
Severity: medium — un lockfile v1, una entrada sin `resolved` o con `link`/`inBundle` y URL externa pasaban sin aviso
Evidence:
- revisiones de seguridad automáticas de bd150db y 81e81f3 sobre scripts/check-lockfile-registries.mjs
Acceptance criteria:
- solo acepta lockfileVersion 2/3; cualquier `resolved` con esquema debe empezar por https://registry.npmjs.org/; un `link` con URL falla; `inBundle` sin URL solo vale anidado en otro paquete
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/416
Status: verified
Validation (when fixed): 7 casos sintéticos con el resultado esperado; los tres lockfiles reales — ok
```

```text
Title: [medium] Avisos de npm en las herramientas de build del shell (electron-builder)
Owner: @jorgelsc-dev
Severity: medium — minimatch (moderate), semver (moderate), plist y tar (high) llegan vía electron-builder; solo en build, `npm audit --omit=dev` da 0
Evidence:
- `npm audit` en desktop-shell; `npm audit fix` sin --force no los resuelve
Acceptance criteria:
- electron-builder publica una versión que los corrige y `npm audit` en desktop-shell da 0, o se documenta la excepción
PR/commit: N/A — requiere una versión nueva de electron-builder o un cambio mayor con --force
Status: new
```

```text
Title: [high] `wsbuilder==1.3.0` ya no existe en PyPI (tarjeta de la fase 1)
Owner: @claude-agent
Severity: high — dejaba en rojo los jobs Python
Evidence:
- tarjeta original en qa/rust-migration-phase1-2026-12-22.md
Acceptance criteria:
- ningún workflow instala el runtime Python
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/416
Status: closed — el runtime Python se retira; solo MkDocs usa Python
Validation (when fixed): grep de `pip install -e` en .github/workflows — sin resultados
```

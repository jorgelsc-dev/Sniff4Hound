# Migración Rust, fase 1 (2026-12-22)

Hallazgos de la fase 1 de la [migración a Rust](../rust-migration.md): crate
`rust/`, shell `desktop-shell/`, paquetes `.deb`, repositorio APT e `install.sh`.
Cada hallazgo tiene su tarjeta, como pide `CLAUDE.md`, aunque se haya
corregido en el mismo cambio.

## Validación ejecutada

- `cd rust && cargo test --locked`: 15 pruebas, todas pasan (10 unitarias y 5 de integración con `App::dispatch`).
- `cargo clippy --locked --all-targets -- -D warnings` y `cargo fmt --check`: limpios.
- `cd desktop-shell && npm test`: 6/6 con `SNIFF4HOUND_SHELL_TLS_FIXTURE`. Incluye fijar la CA con la hoja real del runtime, que `openssl verify` también acepta.
- Runtime real (`sniff4hound serve`): `curl --cacert ca.pem` sobre HTTP/2 y HTTP/1.1 devuelve `/api/health` 200, `/api/hello` 200 con Bearer, `/api/dashboard/` 501 y `/` con CSP. `ca.key` queda en 0600 y `security-code` en 0640.
- Electron real (CDP en 9224):
  - la ventana carga `https://127.0.0.1:45997/#/` con la CA fijada y el SPA se monta;
  - `fetch('/api/hello')` sin cabecera explícita devuelve 200, porque el shell inyecta el Bearer;
  - con el runtime detenido aparece la página offline, y «Reintentar» vuelve a la consola;
  - la navegación a `https://example.com/` se bloquea y `window.open` se deniega.
- `packaging/deb/build.sh`: `sniff4hound` pesa 3,1 MB y `sniff4hound-desktop` 86 MB.
- Repositorio APT probado con una clave desechable y un `apt` aislado (`APT_CONFIG`) por HTTP local:
  - `apt-get update` acepta el repositorio firmado;
  - el candidato es `1.0.0~next.202612221930`;
  - con `InRelease` manipulado, apt responde «Message has been manipulated» y «is not signed».
- `dpkg --compare-versions`: `1.0.0~next.<fecha>` es mayor que `0.94.6` y menor que `1.0.0`.

No verificado: `install.sh` y los scripts del mantenedor en una instalación
real con root (`dpkg -i`, systemd, polkit). Hacen falta `sudo` y una VM limpia.

## Tarjetas

```text
Title: [high] El .deb de Python (111 MB) no cabe en GitHub Pages
Owner: @claude-code (fase 1)
Severity: high — bloquea servir el paquete actual por APT desde Pages (máx. 100 MB por archivo)
Evidence:
- gh release view v0.94.6: sniff4hound_0.94.6_amd64.deb 111182802 bytes
Acceptance criteria:
- ningún .deb publicado en /apt supera 99 MB (build.sh y fetch_release_debs.sh lo comprueban)
- runtime y escritorio van en paquetes separados (3,1 MB + 86 MB)
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/412 (squash c4f06df)
Status: verified
Validation (when fixed): packaging/deb/build.sh — 3.1M y 86M; fetch_release_debs.sh descarta 0.94.6 por tamaño
```

```text
Title: [medium] build.sh no restauraba desktop-shell/package.json tras empaquetar
Owner: @claude-code (fase 1)
Severity: medium — dejaba package.json con la versión del build y podía pisar cambios locales
Evidence:
- `trap ... EXIT` dentro de `( ... )`: bash ejecuta `npm run pack` con exec como último comando y el trap nunca se dispara
Acceptance criteria:
- después de build.sh, `git diff desktop-shell/package.json` está vacío
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/412 (squash c4f06df)
Status: verified
Validation (when fixed): restauración explícita tras `npm run pack` (sin trap)
```

```text
Title: [medium] Lockfile del shell resuelto contra registry.npmmirror.com
Owner: @claude-code (fase 1)
Severity: medium — check_lockfile_registries.py (ci.yml) lo rechaza; integridad de la cadena de suministro
Evidence:
- python3 scripts/check_lockfile_registries.py desktop-shell/package-lock.json — FAIL, 284 entradas en npmmirror
Acceptance criteria:
- desktop-shell/.npmrc fija registry.npmjs.org y el script devuelve ok
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/412 (squash c4f06df)
Status: verified
Validation (when fixed): check_lockfile_registries.py desktop-shell/package-lock.json — ok
```

```text
Title: [low] El puente IPC del shell se exponía también a la consola remota
Owner: @claude-code (fase 1)
Severity: low — main.js ya rechazaba las llamadas que no venían de offline.html; es superficie innecesaria
Evidence:
- CDP sobre https://127.0.0.1:45997/: typeof window.sniff4houndShell === "object"
Acceptance criteria:
- en la consola https: typeof window.sniff4houndShell === "undefined"; en offline.html sigue disponible
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/412 (squash c4f06df)
Status: verified
Validation (when fixed): CDP — offline "object", consola "undefined"
```

```text
Title: [low] build_repo.sh abortaba con una suite vacía
Owner: @claude-code (fase 1)
Severity: low — `grep -v` sin coincidencias + pipefail mataba el script antes de publicar `stable` vacía
Evidence:
- bash -x packaging/apt/build_repo.sh ... stable=<vacío>: sale tras `grep -v '^all$'`
Acceptance criteria:
- una suite vacía genera Packages/Release firmados y apt la lee
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/412 (squash c4f06df)
Status: verified
Validation (when fixed): build_repo.sh stable=<vacío> next=<debs> — «stable: 0 paquetes», «next: 2 paquetes», firmado
```

```text
Title: [high] Paridad funcional pendiente: 107 de 114 rutas sin portar a Rust
Owner: @jorgelsc-dev (decide el orden de las fases 2–6)
Severity: high — la consola en `next` muestra «No se pudieron cargar todos los datos» (501)
Evidence:
- GET /api/migration/status — ported_count 7
- captura CDP de la consola en el canal next: panel vacío con el error de carga
Acceptance criteria:
- todas las rutas de ENDPOINTS (sniffer/app.py) portadas y probadas en rust/tests
- release v1.0.0 en la suite stable; sniff4hound/ y desktop/ retirados
PR/commit: N/A — trabajo de las fases 2–6 (docs/rust-migration.md)
Status: new
```

```text
Title: [medium] install.sh y los scripts del mantenedor sin probar con root real
Owner: @jorgelsc-dev
Severity: medium — systemd, polkit, el grupo y el sandbox setuid solo se ejercitan al instalar como root
Evidence:
- sudo pide contraseña en el entorno del agente; solo se validaron la sintaxis (sh -n) y apt en una raíz aislada
Acceptance criteria:
- en una VM Debian/Ubuntu limpia: install.sh --channel next instala, el servicio queda activo, el escritorio abre la consola, `apt upgrade` reinicia el servicio y `apt purge` limpia /var/lib/sniff4hound y el grupo
PR/commit: N/A — requiere VM con root
Status: new
```

```text
Title: [medium] La clave de firma APT compartía job con código de build de terceros
Owner: @claude-code (fase 1)
Severity: medium — un paquete npm/pip comprometido del build de la landing o de mkdocs podía dejar un `gpg` o un script alterado en el runner y robar APT_SIGNING_KEY
Evidence:
- revisión de seguridad automática de 20a7ba2: el paso «Build APT repository» de docs-pages.yml estaba en el mismo job que `npm ci` y `pip install`
Acceptance criteria:
- la firma corre en un job propio (`apt`), sin npm ni pip y solo desde main, con el secret en el entorno `apt-signing`
- el job `publish` une los artefactos sin checkout; solo `deploy` tiene permisos de Pages
- la landing instala con `npm ci --ignore-scripts`
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/412 (squash c4f06df)
Status: verified
Validation (when fixed): yaml válido; landing `npm ci --ignore-scripts && npm run lint && npm run build` pasan
Remaining risk: el entorno `apt-signing` debe limitarse a `main` en Settings (@jorgelsc-dev)
```

```text
Title: [medium] publish aceptaba /apt e install.sh del job de build si el job apt no los aportaba
Owner: @claude-code (fase 1)
Severity: medium — el job build ejecuta código npm/pip de terceros; si apt se saltaba o no tenía clave, un install.sh plantado en su artefacto se habría publicado
Evidence:
- revisión de seguridad automática del push de 8d5daea: `needs.apt.result != 'failure'` y un `continue-on-error` en la descarga
Acceptance criteria:
- publish borra public-site/apt y public-site/install.sh antes de superponer el artefacto firmado
- publish y deploy solo corren en main y exigen que apt termine bien; apt-site solo se descarga si apt informa `built=true`, sin continue-on-error
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/412 (squash c4f06df)
Status: verified
Validation (when fixed): yaml válido; revisión de las condiciones de los jobs
```

```text
Title: [high] `wsbuilder==1.3.0` ya no existe en PyPI: falla la instalación del runtime Python
Owner: @jorgelsc-dev
Severity: high — `pip install -e .` falla en todas las ramas; ci.yml «Python install (3.12)» está en rojo (no es un check obligatorio)
Evidence:
- run 51197603999: "No matching distribution found for wsbuilder==1.3.0 (from versions: none)"
- curl https://pypi.org/pypi/wsbuilder/json — 404
Acceptance criteria:
- republicar wsbuilder (Python) en PyPI o fijar la dependencia a una fuente reproducible (git+https con hash); o retirar el runtime Python al terminar la migración a Rust
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/416 — retira el runtime Python
Status: closed
Validation (when fixed): grep de `pip install -e` en .github/workflows — sin resultados
```

## Estado tras la mezcla (2026-12-23)

- #412 entró en `main` como `c4f06df`. Antes de mezclar pasaron todos los checks obligatorios y CodeQL quedó en 0 alertas abiertas: la alerta `js/bad-tag-filter` del test de `offline.html` se resolvió sin expresión regular.
- En `main`, `rust.yml` publicó la prerelease `next-202612230147-c4f06df`, con `sniff4hound` de 3,2 MB y `sniff4hound-desktop` de 89 MB.
- `docs-pages.yml` desplegó el sitio, pero el job `apt` lo omitió porque falta `APT_SIGNING_KEY`: `/install.sh` sigue en 404. La tarjeta de la clave de firma queda con riesgo residual para @jorgelsc-dev.
- `Package Debian` (Python) falla porque `wsbuilder==1.3.0` ya no está en PyPI. Esa tarjeta se cierra con #416, que retira el runtime Python.

# App de escritorio sin código y `sniff4hound pair` (2026-12-24)

En GNOME, la app de escritorio pedía el código de seguridad aunque el usuario ya estaba en el grupo `sniff4hound`. El grupo lo añade `install.sh` con `usermod`, pero la sesión gráfica, que empezó antes, no lo hereda. Así, el shell no podía leer `/var/lib/sniff4hound/security-code` (0640) y la consola mostraba «Código de seguridad requerido». Además, `sniff4hound` en la terminal ejecutaba el script de la antigua instalación con pip y fallaba con `ModuleNotFoundError`.

## Qué cambia

- `rust/src/local.rs`: socket de control `/run/sniff4hound/local.sock` (systemd `RuntimeDirectory`), con permisos 0666.
  - Cada conexión se identifica por `SO_PEERCRED`.
  - Responde a root, al usuario del propio runtime y a quien figure en el grupo `sniff4hound` según `/etc/passwd` y `/etc/group`, leídos en cada conexión. No usa los grupos del proceso, así que no hace falta volver a iniciar sesión.
  - A cualquier otro le responde `forbidden` con la orden para añadirse al grupo.
  - Comandos, una línea cada uno: `code`, `pair` y `status`.
  - Admite como mucho 8 conexiones a la vez, con 2 s de plazo. Un archivo que no sea un socket nunca se sustituye.
- `rust/src/auth.rs`: códigos de vinculación.
  - Son de un solo uso, duran 10 min y caben 16 vivos a la vez. Tienen 8 caracteres, así que valen en el diálogo actual.
  - Solo `GET /api/auth/session` los acepta: allí se canjean por un `session_token` de 40 caracteres.
  - El token vale hasta que el runtime se reinicia; caben 256, y al pasar el tope sale el más antiguo.
  - En cualquier otra ruta, un código de vinculación cuenta como fallo, con el mismo backoff.
- `rust/src/main.rs`: `sniff4hound` sin argumentos abre un menú en una terminal, o muestra la ayuda si no hay terminal.
  - Comandos nuevos: `pair` (`vincular`), `code`, `status` y `open`. `url` pregunta al servicio.
  - `pair` muestra las URL con `?code=`, la ruta de la CA y, si el runtime solo escucha en loopback, cómo exponerlo.
- `desktop-shell`: el shell pide el código al socket y, si no puede, lo lee del archivo.
  - Si el servicio lo rechaza, avisa una sola vez con la orden `usermod`.
  - Al reiniciar el servicio, recoge el código nuevo y recarga la consola.
- `web/src/state/appStore.js`: si `/api/auth/session` devuelve `session_token`, la consola lo usa en las peticiones siguientes. Sigue solo en memoria, sin storage.
- `packaging/apt/install.sh`: avisa si queda `~/.local/bin/sniff4hound` del paquete Python, sin borrarlo, y ya no pide cerrar sesión.

Se descartó confiar en loopback sin código: cualquier proceso local de cualquier usuario podría leer el tráfico capturado.

## Validación ejecutada

- `cargo fmt --check` y `cargo clippy --all-targets -- -D warnings` sin avisos. `cargo test`: 106 unitarios y 19 de integración, todos pasan.
  - Tests nuevos:
    - `operators_come_from_the_account_files`: miembro listado, grupo primario, ajeno, uid desconocido y root.
    - `serves_commands_to_the_same_user`: permisos 0666, comando desconocido, socket viejo sustituido y archivo normal intacto.
    - `pairing_code_is_spent_once_for_a_session` y `pairing_codes_are_bounded_and_off_without_auth`.
    - Integración: `local_socket_pairs_a_browser_without_the_code`.
- `cd desktop-shell && npm test`: 7 pasan y 1 se omite (fixture TLS). Tests nuevos con un socket falso: código desde el socket, `forbidden` y la vuelta al archivo.
- `cd web && npm test`: 136 pasan. Test nuevo: un `?code=` de vinculación se cambia por el token, y `/api/runtime/` lleva `Bearer <token>`.
- Runtime real (`sniff4hound serve` en el puerto 45991, sin archivo `security-code`):
  - `status`, `code` y `pair` responden. El menú aparece en una terminal y la ayuda sin ella.
  - Con curl, el código de vinculación da 401 en `/api/runtime/` y canjeado da `session_token`. Con el token, `/api/runtime/` da 200. Un segundo canje da «Código de seguridad incorrecto».
  - Al parar el runtime se borra el socket.
- Electron real (CDP en 9223, otro `--user-data-dir`): la ventana abre el panel sin diálogo, aunque el archivo del código no existe, y `/api/auth/session` da `authenticated: true`.
- Chrome headless con `https://127.0.0.1:45991/?code=<pair>`: la consola entra sin diálogo, la URL queda limpia y el código queda gastado.

No se probó el servicio empaquetado con systemd (`RuntimeDirectory`, root y otro usuario fuera del grupo), porque sudo pide contraseña en esta máquina. El caso de otro uid lo cubre el test de `is_operator`.

## Tarjetas

```text
Title: [high] La app de escritorio pide el código de seguridad tras instalar
Owner: @jorgelsc-dev
Severity: high — tras `install.sh`, abrir la app desde GNOME mostraba «Código de seguridad requerido»; el usuario no tenía forma clara de obtenerlo sin sudo ni reiniciar sesión
Evidence:
- captura del usuario: diálogo «Código de seguridad» en la app de escritorio
- `id` sin el grupo 114 en la sesión, aunque `getent group sniff4hound` → `sniff4hound:x:114:jlhack`; `security-code` es 0640 root:sniff4hound
- desktop-shell/main.js: `readSecurityCode(settings.codePath)` devolvía null
Acceptance criteria:
- con el usuario en `/etc/group` pero no en los grupos de su sesión, la app abre la consola sin diálogo (socket local con SO_PEERCRED)
- un usuario fuera del grupo recibe `forbidden` y la app le dice cómo añadirse
- el código sigue siendo obligatorio para cualquier navegador o equipo que no sea la app
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/438
Status: ready for review
Validation (when fixed): Electron real sin archivo de código → panel sin diálogo; `cargo test`, `npm test` (shell y web) verdes
```

```text
Title: [medium] No hay forma de vincular otro equipo sin leer el archivo como root
Owner: @jorgelsc-dev
Severity: medium — para abrir la consola desde otro equipo había que copiar el código maestro con `sudo cat`, y ese código vale para todo hasta el siguiente reinicio
Evidence:
- install.sh y docs/install.md: «Código acceso: sudo cat /var/lib/sniff4hound/security-code»
Acceptance criteria:
- `sniff4hound pair` emite un código de un solo uso (10 min) que `/api/auth/session` cambia por un token de sesión; fuera de esa ruta el código no vale
- la salida da las URL (`?code=`) y explica cómo exponer el runtime si solo escucha en loopback
- `sniff4hound` sin argumentos muestra un menú con esta opción
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/438
Status: ready for review
Validation (when fixed): `local_socket_pairs_a_browser_without_the_code`; curl 401 → session_token → 200 → segundo canje rechazado; Chrome headless con `?code=`
```

```text
Title: [low] `sniff4hound` ejecuta el script de la antigua instalación con pip
Owner: @jorgelsc-dev
Severity: low — `~/.local/bin/sniff4hound` (pip, runtime Python retirado) va antes que /usr/bin en PATH y falla con `ModuleNotFoundError: No module named 'sniff4hound'`
Evidence:
- traza del usuario: File "/home/jlhack/.local/bin/sniff4hound", line 3 … ModuleNotFoundError
- `which -a sniff4hound` → ~/.local/bin/sniff4hound antes de /usr/bin/sniff4hound
Acceptance criteria:
- install.sh detecta el script (contiene `from sniff4hound`) y avisa cómo quitarlo, sin borrar archivos del usuario
- docs/install.md lo documenta
PR/commit: https://github.com/jorgelsc-dev/Sniff4Hound/pull/438
Status: ready for review
Validation (when fixed): `sh -n packaging/apt/install.sh`; falta probar install.sh real (requiere sudo)
```

```text
Title: [low] La vinculación de un navegador se pierde al recargar la pestaña
Owner: @jorgelsc-dev
Severity: low — la consola guarda el token solo en memoria (decisión previa de seguridad, test «startup URL security code stays in memory only»), así que tras recargar pide otro `sniff4hound pair`
Evidence:
- web/src/state/appStore.js: `persistAuthToken` limpia sessionStorage/localStorage
Acceptance criteria:
- decidir si el token de sesión (no el código maestro) puede vivir en sessionStorage, o mantenerlo en memoria y documentarlo
PR/commit: N/A — decisión de producto pendiente
Status: new
```

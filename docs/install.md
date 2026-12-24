# Instalar con APT

Sniff4Hound publica un repositorio APT firmado, servido por el propio GitHub.
Un script lo configura una vez; después las actualizaciones llegan con `apt`
como cualquier otro paquete. Nada depende de un dominio propio:

- el script se descarga de `raw.githubusercontent.com` (rama `main`);
- el repositorio es la release `apt-<canal>` del proyecto
  (`https://github.com/jorgelsc-dev/Sniff4Hound/releases/download/apt-next/`), un
  repositorio *flat* con los paquetes, los índices y las firmas como assets.

## Instalación

```bash
curl -fsSL https://raw.githubusercontent.com/jorgelsc-dev/Sniff4Hound/main/packaging/apt/install.sh | sudo sh
```

El script:

1. escribe la clave pública del repositorio, que viaja dentro del propio
   `install.sh` (huella `66CB567A…8F10E9`), en
   `/usr/share/keyrings/sniff4hound-archive-keyring.asc`. No la descarga, así
   que nada servido por la release puede añadir otra clave de confianza;
2. escribe `/etc/apt/sources.list.d/sniff4hound.sources` (deb822, `Suites: ./`, con `Signed-By`);
3. ejecuta `apt-get update` e instala `sniff4hound`;
4. instala también `sniff4hound-desktop` si la máquina tiene escritorio gráfico,
   es decir, un gestor de sesiones (GDM, LightDM, SDDM…), sesiones X11/Wayland en
   `/usr/share/xsessions` o `/usr/share/wayland-sessions`, o una sesión
   gráfica abierta. `graphical.target` no cuenta, porque Debian lo usa también
   en servidores;
5. añade tu usuario al grupo `sniff4hound` (lee el código de seguridad y controla
   el servicio desde la bandeja). Cierra sesión y vuelve a entrar para que se aplique;
6. con el escritorio instalado, deja un acceso directo en tu carpeta de
   escritorio (`Escritorio`/`Desktop`, según `xdg-user-dir`), marcado como de
   confianza para que GNOME lo abra sin preguntar.

Accesos que quedan:

- menú de aplicaciones → **Sniff4Hound** (y su acción "Iniciar solo en la bandeja");
- icono en la bandeja al iniciar sesión (`/etc/xdg/autostart`);
- acceso directo en el escritorio;
- sin escritorio, la consola web en `https://127.0.0.1:45678/` con el código
  temporal de `sniff4hound pair`.

La app de escritorio no pide código. Lo pide el socket local del servicio
(`/run/sniff4hound/local.sock`), que solo responde a root y a los miembros del
grupo `sniff4hound`. La pertenencia se lee de `/etc/group` en cada conexión,
así que no hace falta cerrar sesión después de instalar. El código solo se
escribe en un navegador o en otro equipo.

Opciones: `--channel stable|next`, `--desktop`, `--no-desktop`, `--no-shortcut`,
`--no-install`, `--uninstall`, `--yes`. Se pasan tras `sh -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/jorgelsc-dev/Sniff4Hound/main/packaging/apt/install.sh | sudo sh -s -- --channel next
```

## Actualizar

```bash
sudo apt update && sudo apt upgrade
```

El paquete reinicia el servicio con el binario nuevo. Si la captura estaba
activa, se reanuda sola, en las mismas interfaces (si alguna aún no existe, espera hasta 2 minutos y nunca amplía a todas). Si la habías detenido, sigue detenida. El código de acceso se renueva en cada arranque: el escritorio lo vuelve a leer solo, y en un navegador hay que volver a introducirlo. Tus datos en
`/var/lib/sniff4hound` (CA local y bases de datos) se conservan.

## Canales

| Suite | Contenido |
| --- | --- |
| `next` | Cada push a `main` del runtime Rust (`1.0.0~next.<fecha>`). Vista previa de la migración, todavía sin todas las vistas. |
| `stable` | Releases `v*` del runtime Rust, a partir de `1.0.0`. Vacía hasta completar la migración (ver [Migración a Rust](rust-migration.md)). |

Para cambiar de canal, vuelve a ejecutar el script con `--channel`.

## Paquetes

- **`sniff4hound`**: binario Rust (`/usr/bin/sniff4hound`), consola web en
  `/usr/share/sniff4hound/web`, servicio `sniff4hound.service` y ajustes en
  `/etc/default/sniff4hound`. Sirve la consola por HTTPS (TLS 1.3) en
  `https://127.0.0.1:45678/` con una CA local (`/var/lib/sniff4hound/tls/ca.pem`).
- **`sniff4hound-desktop`**: shell Electron que solo hace de cliente. Pone el
  icono en el menú y en la bandeja (iniciar, detener y reiniciar el servicio)
  y abre una ventana bloqueada contra la consola local. Confía únicamente en
  la CA del runtime y añade el código de seguridad a sus peticiones. No corre
  como root.

## Servicio

```bash
systemctl status sniff4hound
journalctl -u sniff4hound -f
sudo systemctl restart sniff4hound     # tras editar /etc/default/sniff4hound
sniff4hound                            # menú: vincular, código, estado, abrir
sniff4hound pair                       # código temporal (10 min, un uso) para otro equipo
sniff4hound code                       # código de seguridad actual
```

Para vincular otro equipo, el servicio tiene que escuchar en la red: pon
`SNIFF4HOUND_HOST=0.0.0.0` (o la IP de la interfaz) en
`/etc/default/sniff4hound` y reinícialo. `sniff4hound pair` muestra entonces
las URL a abrir con el código ya puesto (`?code=`). Al canjearlo, la pestaña
recibe un token de sesión que solo guarda en memoria. Vale mientras siga
abierta y el servicio no se reinicie; tras recargar, pide otro código.

Si `sniff4hound` falla con `ModuleNotFoundError: No module named 'sniff4hound'`,
es el `~/.local/bin/sniff4hound` de la antigua instalación con pip, que tapa a
`/usr/bin/sniff4hound`. Quítalo con `pip uninstall sniff4hound` (o
`rm ~/.local/bin/sniff4hound`).

## Desinstalar

```bash
curl -fsSL https://raw.githubusercontent.com/jorgelsc-dev/Sniff4Hound/main/packaging/apt/install.sh | sudo sh -s -- --uninstall
sudo apt purge sniff4hound    # además borra /var/lib/sniff4hound
```

`--uninstall` quita los paquetes, el source de APT, la clave y el acceso
directo del escritorio.

## Probar el instalador sin tocar la máquina

`install.sh` se prueba en contenedores con systemd, contra un repositorio
firmado con una clave de usar y tirar. Receta y resultados en
[QA del instalador (2026-12-24)](qa/install-e2e-2026-12-24.md):

```bash
FLAT_DIR=/tmp/flat packaging/apt/build_repo.sh /tmp/legacy next=debs/next   # con APT_SIGNING_KEY de prueba
mkdir -p /tmp/gh/releases/download && ln -s /tmp/flat/next /tmp/gh/releases/download/apt-next
python3 -m http.server 8765 --bind 127.0.0.1 --directory /tmp/gh
# install.sh con RELEASES_URL=http://127.0.0.1:8765/releases/download y la clave pública de prueba
docker run -d --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --network host --tmpfs /run --tmpfs /run/lock <imagen debian/ubuntu con systemd>
```

## Mantenimiento del repositorio

- `rust.yml` construye los dos `.deb` en cada push a `main` y los publica como
  prerelease `next-*`. Después lanza `docs-pages.yml`.
- `docs-pages.yml` descarga los `.deb` de las releases
  (`packaging/apt/fetch_release_debs.sh`) y los firma con
  `packaging/apt/build_repo.sh`, conservando las 3 versiones más recientes por
  paquete y suite. Con `FLAT_DIR` genera un repositorio flat por suite, y el
  job `apt-release` lo sube como assets de la release `apt-<suite>`: primero
  los `.deb`, luego los índices y por último `InRelease`, y borra los paquetes
  que ya no figuran. Ese job no tiene la clave ni hace checkout.
- El job `apt` falla si el bloque de clave de `install.sh` no contiene
  exactamente una clave, o si esa clave no es la que firma.
- Copia heredada: Pages sigue sirviendo `/apt` e `/install.sh` en
  `sniff4hound.jorgelsc.dev` mientras queden máquinas antiguas. El postinst de
  `sniff4hound` reescribe un `sniff4hound.sources` que aún apunte a esa
  dirección para que use la release del mismo canal (misma clave).
- La firma se hace en un job aparte (`apt`): runner limpio, sin npm ni pip,
  solo desde `main`. Usa el secret `APT_SIGNING_KEY` del entorno
  `apt-signing` (clave privada en ASCII armor; `APT_SIGNING_PASSPHRASE` es
  opcional). En Settings → Environments → `apt-signing`, limita las ramas de
  despliegue a `main`. Sin el secret, el repositorio no se publica. Para crear
  la clave:

  ```bash
  export GNUPGHOME="$(mktemp -d)"
  gpg --batch --passphrase '' --quick-gen-key "Sniff4Hound APT <apt@sniff4hound.jorgelsc.dev>" ed25519 sign 5y
  gpg --armor --export-secret-keys | gh secret set APT_SIGNING_KEY --env apt-signing --repo jorgelsc-dev/Sniff4Hound
  rm -rf "$GNUPGHOME"
  ```

  Si la clave rota, sustituye el bloque de clave pública de `install.sh` en el
  mismo cambio, y las máquinas ya configuradas deben volver a ejecutar el
  script. El respaldo de la clave actual está fuera del repositorio (ver
  `context.md`).
- GitHub Pages (copia heredada) no acepta archivos de más de 100 MB. `packaging/deb/build.sh`
  falla si un `.deb` pasa de 99 MB, y los paquetes Python antiguos (111 MB) no
  entran en el repositorio.

# Empezar

## Requisitos

- Linux con systemd y APT (Debian, Ubuntu, Kali…), `amd64`.
- Para la captura en vivo, el servicio necesita `CAP_NET_RAW`, que ya le da su unit.
- Para desarrollar: Rust estable (MSRV 1.75), Node `22.12.0+` y `libsqlite3`.

## Instalar

```bash
curl -fsSL https://raw.githubusercontent.com/jorgelsc-dev/Sniff4Hound/main/packaging/apt/install.sh | sudo sh -s -- --channel next
```

El script configura el repositorio APT firmado y, si hay entorno gráfico,
instala también el shell de escritorio. Las actualizaciones llegan con
`sudo apt update && sudo apt upgrade`. Ver [Instalar con APT](install.md).

## Arranque

El paquete deja el servicio habilitado y en marcha:

```bash
systemctl status sniff4hound
```

- **Con escritorio:** abre «Sniff4Hound» desde el menú o desde el icono de la
  bandeja. No pide código: la app lo obtiene del servicio.
- **Con un navegador:** importa `/var/lib/sniff4hound/tls/ca.pem` como
  autoridad, abre `https://127.0.0.1:45678/` y escribe el código temporal que
  da `sniff4hound pair`.

`sniff4hound` sin argumentos muestra un menú: vincular otro equipo, ver el
código, el estado o abrir la app.

Los ajustes están en `/etc/default/sniff4hound` (host, puerto y
autenticación). Aplícalos con `sudo systemctl restart sniff4hound`.

## Desde el repositorio

```bash
git clone https://github.com/jorgelsc-dev/Sniff4Hound.git
cd Sniff4Hound/web && npm ci && npm run build && cd ..
cd rust
SNIFF4HOUND_DATA_DIR=/tmp/s4h SNIFF4HOUND_PORT=45999 cargo run -- serve
```

Abre `https://127.0.0.1:45999/` confiando en `/tmp/s4h/tls/ca.pem` y usa el
código de `/tmp/s4h/security-code`.

Para construir los paquetes, ejecuta `packaging/deb/build.sh`: deja
`dist/apt/sniff4hound_*.deb` y `dist/apt/sniff4hound-desktop_*.deb`.

## Documentación local

```bash
python3 -m venv .venv-docs && .venv-docs/bin/pip install --require-hashes -r requirements-docs.txt
.venv-docs/bin/mkdocs serve
```

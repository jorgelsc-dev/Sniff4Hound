# Sniff4Hound

`Sniff4Hound` es un capturador y analizador de tráfico de red para Linux, escrito en Rust sobre [`wsbuilder`](https://crates.io/crates/wsbuilder), su única dependencia. Un solo binario sirve la API y la consola web por HTTPS con TLS 1.3 y una CA local. El `sniffer` y el `honeypot` son motores independientes.

Sitio oficial: [https://sniff4hound.jorgelsc.dev](https://sniff4hound.jorgelsc.dev)<br>
Repositorio: [https://github.com/jorgelsc-dev/Sniff4Hound](https://github.com/jorgelsc-dev/Sniff4Hound)<br>
Instalación: repositorio APT firmado, servido por GitHub Releases (`apt-next`, `apt-stable`)<br>
Comando: `sniff4hound`

## Autoria, licencia y proteccion

- Autor y mantenedor principal: `JorgelSC Dev`
- Licencia del codigo: `MIT`
- Aviso legal y de identidad del proyecto: [`NOTICE`](NOTICE)
- Reglas de contribucion y trazabilidad: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Politica de seguridad y manejo responsable: [`SECURITY.md`](SECURITY.md)
- Gobernanza y protecciones del repositorio: [`docs/governance.md`](docs/governance.md)

Punto importante:

- La licencia MIT concede permisos sobre el codigo del repositorio, pero no concede derechos de marca sobre el nombre `Sniff4Hound`, sus logos, ni el dominio oficial.
- Las contribuciones humanas deben llevar `Signed-off-by:` y completar la declaracion de autoria/procedencia en cada PR.
- `CODEOWNERS` y el workflow `contribution-guard` refuerzan la revision y la trazabilidad.

> **Estado:** el runtime Python se retiró. La reimplementación en Rust avanza
> por fases ([docs/rust-migration.md](docs/rust-migration.md)), y las rutas aún
> no portadas responden `501`.

## Instalar

```bash
curl -fsSL https://raw.githubusercontent.com/jorgelsc-dev/Sniff4Hound/main/packaging/apt/install.sh | sudo sh -s -- --channel next
# después, para actualizar:
sudo apt update && sudo apt upgrade
```

Detalles, canales y desinstalación: [docs/install.md](docs/install.md).

## Componentes

| Ruta | Qué es |
| --- | --- |
| `rust/` | Runtime: binario `sniff4hound`, solo `wsbuilder`. Sirve la API, el WebSocket y la consola, con TLS 1.3 y una CA local. Persistencia SQLite con el ORM de wsbuilder. |
| `rust/data/` | Catálogos empaquetados: reglas, monitores, registro IP, fabricantes MAC y Public Suffix List. |
| `web/` | Consola Vue 3 + Vuetify. Rust la sirve desde `/usr/share/sniff4hound/web`. |
| `desktop-shell/` | Cliente Electron delgado: bandeja, control del servicio y una ventana que fija la CA del runtime. No corre como root. |
| `packaging/` | Paquetes `.deb` (`sniff4hound`, `sniff4hound-desktop`), repositorio APT e `install.sh`. |
| `landing/`, `docs/` | Sitio público y documentación (MkDocs). |

## Desarrollo

Requisitos: Rust estable (MSRV 1.75), Node 22 y `libsqlite3`.

```bash
# Runtime
cd rust && cargo test && cargo clippy --all-targets -- -D warnings
SNIFF4HOUND_DATA_DIR=/tmp/s4h SNIFF4HOUND_PORT=45999 cargo run -- serve
curl --cacert /tmp/s4h/tls/ca.pem https://127.0.0.1:45999/api/health

# Consola web
cd web && npm ci && npm test && npm run build

# Shell de escritorio
cd desktop-shell && npm ci && npm test

# Paquetes .deb
packaging/deb/build.sh
```

Variables: `SNIFF4HOUND_HOST`, `SNIFF4HOUND_PORT` (45678), `SNIFF4HOUND_DATA_DIR`,
`SNIFF4HOUND_WEB_DIR`, `SNIFF4HOUND_REQUIRE_AUTH`, `SNIFF4HOUND_SECURITY_CODE`.

## Acceso

El servicio genera un código de seguridad de 8 caracteres en cada arranque,
en `/var/lib/sniff4hound/security-code` (grupo `sniff4hound`). La consola lo
envía como `Authorization: Bearer <código>`. La app de escritorio no lo pide:
lo obtiene del socket local del servicio. Para otro navegador o equipo,
`sniff4hound pair` da un código temporal de un solo uso. `sniff4hound` sin
argumentos muestra un menú con estas opciones. Varios intentos fallidos
bloquean temporalmente al origen.

## Documentación

- [Arquitectura](ARCHITECTURE.md)
- [Migración a Rust](docs/rust-migration.md)
- [Instalar con APT](docs/install.md)
- [Contrato HTTP de la API](docs/reference/api.md), que la reimplementación en Rust mantiene
- [Contribuir](CONTRIBUTING.md) · [Seguridad](SECURITY.md) · [Gobernanza](docs/governance.md)

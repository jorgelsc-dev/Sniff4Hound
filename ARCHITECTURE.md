# Arquitectura

Sniff4Hound es un único binario Rust (`rust/`, solo `wsbuilder`), gestionado
por systemd, más dos clientes: la consola web y un shell de escritorio
opcional.

```text
                      sniff4hound.service  (root, CAP_NET_RAW/ADMIN/BIND_SERVICE)
┌──────────────────────────────────────────────────────────────────────────┐
│ /usr/bin/sniff4hound                                                     │
│   wsbuilder App ── HTTPS (TLS 1.3, h2/h1.1) en 127.0.0.1:45678           │
│     ├─ auth: código de seguridad (Bearer) + backoff por origen           │
│     ├─ /api/*  (contrato de docs/reference/api.md)                       │
│     ├─ consola web estática  /usr/share/sniff4hound/web                  │
│     └─ /publicca  (CA local, /var/lib/sniff4hound/tls)                   │
│   store ── SQLite (ORM de wsbuilder) /var/lib/sniff4hound/sniff4hound.db │
│   motores (fases 3–5): sniffer AF_PACKET, honeypot, monitores            │
└──────────────────────────────────────────────────────────────────────────┘
          ▲ HTTPS + Bearer                         ▲ HTTPS + Bearer
          │                                        │
   navegador (CA importada)         sniff4hound-desktop (Electron, operador)
                                    bandeja · ventana · CA fijada
```

## Principios

- **Un proceso privilegiado y nada más.** El servicio conserva solo las
  capacidades de red (`packaging/deb/sniff4hound/sniff4hound.service`, con
  `ProtectSystem=strict` y el resto del endurecimiento). La UI nunca corre como
  root.
- **Sin dependencias fuera de `wsbuilder`.** HTTP, TLS, PKI, JSON, SQLite,
  WebSocket y criptografía vienen de esa crate (`=0.1.1`). La FFI propia se
  limita a lo imprescindible (`geteuid`).
- **El contrato HTTP es el de siempre.** La consola Vue habla la misma API que
  hablaba con el runtime Python. Cada ruta portada conserva su forma, y las
  pendientes responden `501` después de autenticar.
- **Confianza local explícita.** La CA dura 10 años y la hoja se rota en
  memoria cada día. El shell confía únicamente en esa CA y solo para el origen
  del runtime.

## Módulos (`rust/src/`)

| Módulo | Responsabilidad |
| --- | --- |
| `config.rs` | Variables `SNIFF4HOUND_*` y rutas por defecto |
| `auth.rs` | Código de seguridad, `/api/auth/session`, backoff, códigos de vinculación y tokens de sesión |
| `local.rs` | Socket de control `/run/sniff4hound/local.sock` (SO_PEERCRED, grupo `sniff4hound`) para el shell y el CLI |
| `tls_store.rs` | CA persistente y opciones TLS |
| `api.rs` | Registro de rutas; `PORTED_ENDPOINTS` |
| `error.rs` | Contrato de errores de Python y lectura del cuerpo JSON |
| `store.rs` | SQLite (ORM de wsbuilder): esquema, `runtime_config`, ubicación, ámbitos, historial |
| `lists.rs` | Blacklist/whitelist, espejo en `monitors`, purga por IP |
| `retention.rs` | Retención y su barrido, limpieza, compactación, conversión `auto_vacuum` |
| `settings.rs` | Límites de recursos, pipeline y filtros de exclusión |
| `capture.rs` | Socket `AF_PACKET` por interfaz (FFI), timeout de lectura, modo promiscuo |
| `decode.rs` | Decodificación de tramas: Ethernet/VLAN/LLC, IPv4/IPv6, ARP, TCP/UDP/ICMP…, DNS, HTTP, SNI |
| `appdecode.rs` | Decoders de aplicación (TLS, SSH, HTTP, NTP, SMB, LDAP, LLDP…) y parsers por puerto (DHCP, SNMP, Modbus, MQTT…); `DETAIL_KEYS` |
| `facets.rs` | Facetas y columnas por protocolo (`data/protocol_facets.json`), con whitelist de claves |
| `listings.rs` | Listados de paquetes, payloads, tags, sesiones, dominios, rutas, catálogo de IPs y snapshot de protocolo |
| `feeds.rs` | Feeds del stream (`?feed=`): parámetros, intervalo y carga de cada entrega |
| `sniffer.rs` | Motor de captura: hilos por interfaz, caché acotada, jobs, whitelist, ámbitos, exclusiones y detección |
| `rules.rs` | Criterios `match` de reglas y monitores: normalización, regex y literales, flags TCP, `classify_packet` |
| `monitors.rs` | Catálogo integrado (`data/builtin_monitors.json`), seed por digest, CRUD de monitores y rulesets, configuración |
| `detect.rs` | Evaluación del catálogo con índice Aho-Corasick (`ahocorasick.rs`), `Detector` con recarga en segundo plano, `describe_match` |
| `anomaly.rs` | Detectores con estado: ARP spoof, ICMP/SYN/DNS flood, port scan, fuerza bruta, DHCP rogue y umbral genérico |
| `alerts.rs` | Alertas recientes (con búsqueda por entidad exacta) y paquetes por monitor |
| `export.rs` | Exportación CSV/JSON de alertas, endpoints, flujos y dominios, CSV a prueba de fórmulas |
| `logs.rs` | Registro NDJSON con rotación y retención, nivel en caliente, tail y macros `log_*!` |
| `history.rs` | Historial DNS/ARP: observaciones, recorder agregado con su hilo, eventos ARP y listados |
| `macvendor.rs` | Fabricante IEEE de una MAC (`data/mac_vendors.json`) y su predicado de búsqueda |
| `domains.rs` | Dominio base y subdominio por la Public Suffix List (`data/public_suffix_list.dat`) |
| `packets.rs` | Persistencia de paquetes, flujos, tags, payloads, sesiones, dominios y rutas |
| `runtime.rs` | Modo, motores e interfaces seleccionadas; difunde `runtime_mode` |
| `realtime.rs` | Hub, tickets, stream SSE, suscripciones periódicas y su hilo repartidor |
| `netutil.rs` | Clasificación de IPs (como `ipaddress`), CIDR, IPs e interfaces locales |
| `text.rs` | Texto imprimible del payload y redacción de credenciales |
| `web.rs` | Consola estática, resolución segura de rutas, CSP |

El progreso y el orden de las fases están en
[docs/rust-migration.md](docs/rust-migration.md).

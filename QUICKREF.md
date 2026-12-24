# Quick Reference

## Instalar y actualizar

```bash
curl -fsSL https://raw.githubusercontent.com/jorgelsc-dev/Sniff4Hound/main/packaging/apt/install.sh | sudo sh -s -- --channel next
sudo apt update && sudo apt upgrade
```

## Servicio

```bash
systemctl status sniff4hound
sudo systemctl restart sniff4hound      # tras editar /etc/default/sniff4hound
journalctl -u sniff4hound -f
sniff4hound                     # menú: vincular, código, estado, abrir
sniff4hound pair | code | status | open | version | url | ca-path
```

## Acceso

```bash
CODE="$(sniff4hound code)"     # grupo sniff4hound; o: sudo cat /var/lib/sniff4hound/security-code
CA=/var/lib/sniff4hound/tls/ca.pem
curl --cacert "$CA" https://127.0.0.1:45678/api/auth/session -H "Authorization: Bearer $CODE"
curl --cacert "$CA" https://127.0.0.1:45678/api/migration/status -H "Authorization: Bearer $CODE"
```

## Variables (`/etc/default/sniff4hound`)

| Variable | Por defecto |
| --- | --- |
| `SNIFF4HOUND_HOST` | `127.0.0.1` |
| `SNIFF4HOUND_PORT` | `45678` |
| `SNIFF4HOUND_REQUIRE_AUTH` | `1` |
| `SNIFF4HOUND_SECURITY_CODE` | se genera en cada arranque |
| `SNIFF4HOUND_DATA_DIR` | `/var/lib/sniff4hound` |
| `SNIFF4HOUND_WEB_DIR` | `/usr/share/sniff4hound/web` |

## Desarrollo

```bash
cd rust && cargo test && cargo clippy --all-targets -- -D warnings
cd web && npm ci && npm test && npm run build
cd desktop-shell && npm ci && npm test
packaging/deb/build.sh
node scripts/check-lockfile-registries.mjs
```

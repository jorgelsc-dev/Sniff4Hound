#!/usr/bin/env bash
# Builds the Debian packages of the Rust runtime:
#   dist/apt/sniff4hound_<v>_<arch>.deb          runtime + web console + systemd unit
#   dist/apt/sniff4hound-desktop_<v>_<arch>.deb  Electron shell (tray + window)
#
# VERSION (Debian version) defaults to 1.0.0~next.<UTC timestamp>: above
# every 0.x Python release, below the first stable Rust release.
# SKIP_DESKTOP=1 builds only the runtime package. SKIP_FRONTEND=1 reuses an
# existing web/dist.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-1.0.0~next.$(date -u +%Y%m%d%H%M)}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist/apt}"
BUILD_DIR="${BUILD_DIR:-$ROOT_DIR/build/apt}"
PKG_DIR="$ROOT_DIR/packaging/deb"
MAX_DEB_BYTES="${MAX_DEB_BYTES:-99000000}"  # GitHub Pages rejects files over 100 MB
ARCH="$(dpkg --print-architecture)"
MAINTAINER="JorgelSC Dev <noreply@jorgelsc.dev>"
HOMEPAGE="https://sniff4hound.jorgelsc.dev"

for cmd in cargo dpkg-deb sha256sum; do
  command -v "$cmd" >/dev/null || { echo "Falta el comando: $cmd" >&2; exit 1; }
done
if ! [[ "$VERSION" =~ ^[0-9][A-Za-z0-9.+~-]*$ ]]; then
  echo "VERSION no es una versión Debian válida: $VERSION" >&2
  exit 1
fi

rm -rf "$BUILD_DIR"
mkdir -p "$OUT_DIR" "$BUILD_DIR"

check_size() {
  local size
  size="$(stat -c %s "$1")"
  if (( size > MAX_DEB_BYTES )); then
    echo "$1 pesa $size bytes (> $MAX_DEB_BYTES): no cabe en GitHub Pages" >&2
    exit 1
  fi
}

build_deb() {
  local root="$1" file="$2"
  dpkg-deb --root-owner-group -Zxz -z9 --build "$root" "$file" >/dev/null
  check_size "$file"
  (cd "$(dirname "$file")" && sha256sum "$(basename "$file")" > "$(basename "$file").sha256")
  echo "[deb] $file ($(du -h "$file" | cut -f1))"
}

# ---------------------------------------------------------------- runtime
echo "[build] runtime Rust $VERSION"
SNIFF4HOUND_BUILD_VERSION="$VERSION" cargo build --release --locked --manifest-path rust/Cargo.toml
BIN="$ROOT_DIR/rust/target/release/sniff4hound"

if [[ "${SKIP_FRONTEND:-0}" != "1" ]]; then
  echo "[build] consola web (Vue)"
  (cd web && npm ci --no-audit --no-fund && npm run build)
fi
[[ -f web/dist/index.html ]] || { echo "Falta web/dist (npm run build)" >&2; exit 1; }

R="$BUILD_DIR/sniff4hound"
install -d "$R/DEBIAN" "$R/usr/bin" "$R/usr/share/sniff4hound/web" "$R/lib/systemd/system" \
  "$R/etc/default" "$R/usr/share/polkit-1/rules.d" "$R/usr/share/doc/sniff4hound"
install -m 0755 "$BIN" "$R/usr/bin/sniff4hound"
cp -a web/dist/. "$R/usr/share/sniff4hound/web/"
find "$R/usr/share/sniff4hound/web" -type d -exec chmod 0755 {} + -o -type f -exec chmod 0644 {} +
install -m 0644 "$PKG_DIR/sniff4hound/sniff4hound.service" "$R/lib/systemd/system/sniff4hound.service"
install -m 0644 "$PKG_DIR/sniff4hound/default" "$R/etc/default/sniff4hound"
install -m 0644 "$PKG_DIR/sniff4hound/50-sniff4hound.rules" "$R/usr/share/polkit-1/rules.d/50-sniff4hound.rules"
install -m 0644 LICENSE "$R/usr/share/doc/sniff4hound/copyright"
for script in postinst prerm postrm; do
  install -m 0755 "$PKG_DIR/sniff4hound/$script" "$R/DEBIAN/$script"
done
echo "/etc/default/sniff4hound" > "$R/DEBIAN/conffiles"
INSTALLED_KB="$(du -sk "$R" | cut -f1)"
cat > "$R/DEBIAN/control" <<EOF
Package: sniff4hound
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: $INSTALLED_KB
Depends: libc6, adduser
Recommends: libsqlite3-0, polkitd | policykit-1
Suggests: sniff4hound-desktop
Homepage: $HOMEPAGE
Description: Network sniffer and honeypot runtime (Rust, wsbuilder)
 Sniff4Hound captures and analyses local network traffic and serves its
 web console and API over HTTPS (TLS 1.3, local CA) from a single binary
 built on wsbuilder. Runs as the sniff4hound systemd service.
EOF
build_deb "$R" "$OUT_DIR/sniff4hound_${VERSION}_${ARCH}.deb"

[[ "${SKIP_DESKTOP:-0}" == "1" ]] && exit 0

# ---------------------------------------------------------------- desktop
command -v npm >/dev/null || { echo "Falta npm" >&2; exit 1; }
echo "[build] shell de escritorio (Electron)"
(
  cd desktop-shell
  npm ci --no-audit --no-fund
  npm test
  # The bundled app reports the package version; package.json is restored after.
  cp package.json "$BUILD_DIR/package.json.orig"
  npm pkg set version="${VERSION//\~/-}" >/dev/null
  rm -rf ../dist/desktop-shell
  status=0
  npm run pack || status=$?
  cp "$BUILD_DIR/package.json.orig" package.json
  exit "$status"
)
UNPACKED="$(find dist/desktop-shell -maxdepth 1 -type d -name 'linux*unpacked' | head -1)"
[[ -n "$UNPACKED" && -x "$UNPACKED/sniff4hound-desktop" ]] || { echo "electron-builder no produjo el binario" >&2; exit 1; }

D="$BUILD_DIR/sniff4hound-desktop"
install -d "$D/DEBIAN" "$D/usr/lib/sniff4hound-desktop" "$D/usr/bin" "$D/usr/share/applications" \
  "$D/etc/xdg/autostart" "$D/usr/share/doc/sniff4hound-desktop"
cp -a "$UNPACKED"/. "$D/usr/lib/sniff4hound-desktop/"
ln -sf ../lib/sniff4hound-desktop/sniff4hound-desktop "$D/usr/bin/sniff4hound-desktop"
install -m 0644 "$PKG_DIR/sniff4hound-desktop/sniff4hound.desktop" "$D/usr/share/applications/sniff4hound.desktop"
install -m 0644 "$PKG_DIR/sniff4hound-desktop/sniff4hound-tray.desktop" "$D/etc/xdg/autostart/sniff4hound-tray.desktop"
# Every size a menu, panel, dock or tray asks for, so none is scaled blurry.
install -D -m 0644 desktop-shell/assets/icon.png "$D/usr/share/icons/hicolor/512x512/apps/sniff4hound.png"
for icon in "$PKG_DIR"/sniff4hound-desktop/icons/sniff4hound-*.png; do
  size="${icon##*-}"; size="${size%.png}"
  install -D -m 0644 "$icon" "$D/usr/share/icons/hicolor/${size}x${size}/apps/sniff4hound.png"
done
install -D -m 0644 desktop-shell/assets/icon.png "$D/usr/share/pixmaps/sniff4hound.png"
install -m 0644 LICENSE "$D/usr/share/doc/sniff4hound-desktop/copyright"
for script in postinst postrm; do
  install -m 0755 "$PKG_DIR/sniff4hound-desktop/$script" "$D/DEBIAN/$script"
done
INSTALLED_KB="$(du -sk "$D" | cut -f1)"
# Breaks/Replaces: the Python package (<< 1.0.0~) shipped the Electron app,
# its launcher and desktop entry under the same paths.
cat > "$D/DEBIAN/control" <<EOF
Package: sniff4hound-desktop
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: $INSTALLED_KB
Depends: sniff4hound (= $VERSION), libgtk-3-0 | libgtk-3-0t64, libnss3, libnotify4, libxss1, libxtst6, libatspi2.0-0 | libatspi2.0-0t64, libsecret-1-0, libgbm1, libasound2 | libasound2t64, xdg-utils
Breaks: sniff4hound (<< 1.0.0~)
Replaces: sniff4hound (<< 1.0.0~)
Homepage: $HOMEPAGE
Description: Desktop shell for Sniff4Hound (tray icon and console window)
 Adds the Sniff4Hound launcher, a tray icon with service controls and a
 locked-down window that opens the local HTTPS console, trusting only the
 runtime's local CA. Installed only on machines with a graphical session.
EOF
build_deb "$D" "$OUT_DIR/sniff4hound-desktop_${VERSION}_${ARCH}.deb"

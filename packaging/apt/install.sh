#!/bin/sh
# Sniff4Hound: configures the APT repository and installs the packages.
#
#   curl -fsSL https://raw.githubusercontent.com/jorgelsc-dev/Sniff4Hound/main/packaging/apt/install.sh | sudo sh
#   curl -fsSL https://raw.githubusercontent.com/jorgelsc-dev/Sniff4Hound/main/packaging/apt/install.sh | sudo sh -s -- --channel next
#
# After this, updates are just: sudo apt update && sudo apt upgrade
#
# Options:
#   --channel stable|next   APT suite (default: stable)
#   --desktop | --no-desktop  force/skip the desktop shell (default: auto)
#   --no-shortcut           no launcher on the user's desktop
#   --no-install            only configure the repository
#   --uninstall             remove the packages and the repository
#   -y | --yes              do not ask before installing
set -eu

# Everything is served by GitHub itself, so no custom domain is involved:
# this script from raw.githubusercontent.com and the signed repository from
# the release `apt-<channel>` (a flat repository: packages, indexes and
# signatures as assets).
GITHUB_REPO="jorgelsc-dev/Sniff4Hound"
INSTALL_URL="https://raw.githubusercontent.com/$GITHUB_REPO/main/packaging/apt/install.sh"
RELEASES_URL="https://github.com/$GITHUB_REPO/releases/download"
KEYRING="/usr/share/keyrings/sniff4hound-archive-keyring.gpg"
SOURCES="/etc/apt/sources.list.d/sniff4hound.sources"
# Fingerprint of the repository signing key; a mismatching key is rejected.
# docs-pages.yml checks it against the key it signs with.
EXPECTED_FINGERPRINT="66CB567ACA0AAA6B008B22D6476DCB556A8F10E9"

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# A machine has a graphical desktop when it has a display manager or a
# desktop session to log into. `graphical.target` is not a sign: Debian makes
# it the default target on servers too.
machine_has_gui() {
  [ -e /etc/systemd/system/display-manager.service ] && return 0
  for sessions in /usr/share/xsessions /usr/share/wayland-sessions; do
    for entry in "$sessions"/*.desktop; do
      [ -e "$entry" ] && return 0
    done
  done
  if command -v loginctl >/dev/null 2>&1; then
    for session in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do
      case "$(loginctl show-session "$session" -p Type --value 2>/dev/null)" in
        x11|wayland|mir) return 0 ;;
      esac
    done
  fi
  [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]
}

# The user's desktop folder (Escritorio, Desktop…), or nothing.
user_desktop_dir() {
  home="$(getent passwd "$1" | cut -d: -f6)"
  [ -n "$home" ] && [ -d "$home" ] || return 0
  dir=""
  if command -v xdg-user-dir >/dev/null 2>&1; then
    dir="$(runuser -u "$1" -- xdg-user-dir DESKTOP 2>/dev/null || true)"
  fi
  if [ -z "$dir" ] || [ "$dir" = "$home" ] || [ ! -d "$dir" ]; then
    dir=""
    for candidate in Desktop Escritorio; do
      [ -d "$home/$candidate" ] && { dir="$home/$candidate"; break; }
    done
  fi
  printf '%s' "$dir"
}

SHORTCUT_NAME="sniff4hound.desktop"

# Puts the launcher on the user's desktop, marked trusted so GNOME and
# Nautilus run it without asking. The folder belongs to the user, so every
# step there runs as the user: root never follows a link the user planted.
add_desktop_shortcut() {
  [ -f /usr/share/applications/$SHORTCUT_NAME ] || return 0
  dir="$(user_desktop_dir "$1")"
  [ -n "$dir" ] || return 0
  target="$dir/$SHORTCUT_NAME"
  if ! runuser -u "$1" -- install -T -m 0755 /usr/share/applications/$SHORTCUT_NAME "$target" 2>/dev/null; then
    warn "No se pudo crear el acceso directo en $dir"
    return 0
  fi
  if command -v gio >/dev/null 2>&1; then
    runuser -u "$1" -- gio set "$target" metadata::trusted true >/dev/null 2>&1 || true
  fi
  say "Acceso directo creado en $target"
}

remove_desktop_shortcut() {
  dir="$(user_desktop_dir "$1")"
  [ -n "$dir" ] || return 0
  target="$dir/$SHORTCUT_NAME"
  # Only the launcher this script placed (it runs sniff4hound-desktop), and
  # only with the user's own permissions.
  if runuser -u "$1" -- grep -q '^Exec=sniff4hound-desktop' "$target" 2>/dev/null; then
    runuser -u "$1" -- rm -f -- "$target" || true
  fi
}

operator_user() {
  if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
    printf '%s' "$SUDO_USER"
  elif [ -n "${PKEXEC_UID:-}" ]; then
    getent passwd "$PKEXEC_UID" | cut -d: -f1
  fi
}

download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only -O "$2" "$1"
  else
    die "Necesito curl o wget: sudo apt-get install curl"
  fi
}

check_fingerprint() {
  case "$EXPECTED_FINGERPRINT" in
    @*@) warn "Este install.sh no trae huella fijada; se confía en HTTPS para la clave."; return 0 ;;
  esac
  command -v gpg >/dev/null 2>&1 || { apt-get install -y -qq gnupg >/dev/null || die "No se pudo instalar gnupg para verificar la clave"; }
  found="$(gpg --batch --with-colons --show-keys "$1" 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
  [ "$found" = "$EXPECTED_FINGERPRINT" ] || die "La clave del repositorio no coincide (esperada $EXPECTED_FINGERPRINT, recibida ${found:-ninguna})"
}

uninstall() {
  say "Eliminando paquetes de Sniff4Hound"
  user="$(operator_user || true)"
  [ -z "$user" ] || remove_desktop_shortcut "$user"
  apt-get remove -y sniff4hound-desktop sniff4hound || true
  rm -f "$SOURCES" "$KEYRING" /etc/apt/sources.list.d/sniff4hound.list
  apt-get update -qq || true
  say "Listo. Los datos siguen en /var/lib/sniff4hound (apt purge sniff4hound para borrarlos)."
}

main() {
  channel="stable"
  desktop="auto"
  shortcut=1
  install_packages=1
  assume_yes=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --channel) [ $# -ge 2 ] || die "--channel necesita stable o next"; channel="$2"; shift ;;
      --channel=*) channel="${1#*=}" ;;
      --desktop) desktop="yes" ;;
      --no-desktop) desktop="no" ;;
      --no-shortcut) shortcut=0 ;;
      --no-install) install_packages=0 ;;
      --uninstall) [ "$(id -u)" -eq 0 ] || die "Ejecuta como root: sudo sh install.sh --uninstall"; uninstall; return 0 ;;
      -y|--yes) assume_yes=1 ;;
      -h|--help) sed -n '2,18p' "$0" 2>/dev/null || true; return 0 ;;
      *) die "Opción desconocida: $1" ;;
    esac
    shift
  done
  case "$channel" in stable|next) ;; *) die "Canal inválido: $channel (stable o next)" ;; esac

  [ "$(id -u)" -eq 0 ] || die "Ejecuta como root: curl -fsSL $INSTALL_URL | sudo sh"
  REPO_URL="$RELEASES_URL/apt-$channel/"
  KEYRING_URL="${REPO_URL}sniff4hound-archive-keyring.gpg"
  command -v apt-get >/dev/null 2>&1 || die "Solo sistemas basados en Debian/Ubuntu (apt)."
  arch="$(dpkg --print-architecture)"
  case "$arch" in amd64) ;; *) die "Arquitectura $arch aún no publicada (solo amd64)." ;; esac

  say "Configurando el repositorio APT de Sniff4Hound ($channel)"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT INT TERM
  download "$KEYRING_URL" "$tmp/keyring.gpg"
  check_fingerprint "$tmp/keyring.gpg"
  install -D -m 0644 "$tmp/keyring.gpg" "$KEYRING"
  cat > "$SOURCES" <<EOF
# Sniff4Hound ($channel) — managed by $INSTALL_URL
Types: deb
URIs: $REPO_URL
Suites: ./
Architectures: $arch
Signed-By: $KEYRING
EOF
  chmod 0644 "$SOURCES"
  apt-get update -qq ||
    die "apt no pudo leer el repositorio $REPO_URL ($channel)"

  if [ "$install_packages" -eq 0 ]; then
    say "Repositorio listo. Instala con: sudo apt install sniff4hound"
    return 0
  fi

  packages="sniff4hound"
  if [ "$desktop" = "yes" ] || { [ "$desktop" = "auto" ] && machine_has_gui; }; then
    packages="$packages sniff4hound-desktop"
  fi
  if ! apt-cache policy sniff4hound 2>/dev/null | grep -q "releases/download/apt-$channel"; then
    die "El canal '$channel' aún no publica paquetes. Prueba: --channel next"
  fi

  if [ "$assume_yes" -eq 0 ] && [ -t 0 ]; then
    printf 'Se instalará: %s. ¿Continuar? [S/n] ' "$packages"
    read -r answer || answer=""
    case "$answer" in n|N|no|NO) say "Cancelado. El repositorio queda configurado."; return 0 ;; esac
  fi

  say "Instalando: $packages"
  # shellcheck disable=SC2086
  DEBIAN_FRONTEND=noninteractive apt-get install -y $packages

  user="$(operator_user || true)"
  if [ -n "$user" ] && getent group sniff4hound >/dev/null; then
    if ! id -nG "$user" | tr ' ' '\n' | grep -qx sniff4hound; then
      usermod -aG sniff4hound "$user"
      warn "$user añadido al grupo sniff4hound: cierra sesión y vuelve a entrar para usar el escritorio."
    fi
  fi
  if [ -n "$user" ] && [ "$shortcut" -eq 1 ]; then
    add_desktop_shortcut "$user"
  fi

  port="$(sed -n 's/^SNIFF4HOUND_PORT=//p' /etc/default/sniff4hound 2>/dev/null | head -1)"
  say "Sniff4Hound instalado."
  if [ -f /usr/share/applications/$SHORTCUT_NAME ]; then
    echo "    Abrir:          menú de aplicaciones → Sniff4Hound (o el icono de la bandeja)"
  fi
  echo "    Consola web:    https://127.0.0.1:${port:-45678}/"
  echo "    Código acceso:  sudo cat /var/lib/sniff4hound/security-code"
  echo "    CA local:       /var/lib/sniff4hound/tls/ca.pem"
  echo "    Servicio:       systemctl status sniff4hound"
  echo "    Actualizar:     sudo apt update && sudo apt upgrade"
}

main "$@"

#!/usr/bin/env bash
# Builds a signed APT repository from .deb files.
#
#   build_repo.sh OUT_DIR SUITE=DEB_DIR [SUITE=DEB_DIR ...]
#
# Example: build_repo.sh public-site/apt stable=debs/stable next=debs/next
#
# Layout (legacy copy on GitHub Pages, https://sniff4hound.jorgelsc.dev/apt):
#   pool/<suite>/<package>/<file>.deb
#   dists/<suite>/{InRelease,Release,Release.gpg}
#   dists/<suite>/main/binary-<arch>/Packages{,.gz,.xz}
#   sniff4hound-archive-keyring.gpg  (binary keyring for signed-by)
#   sniff4hound-archive-keyring.asc
#
# Signing key: APT_SIGNING_KEY (ASCII-armored private key) and optional
# APT_SIGNING_PASSPHRASE. With ALLOW_UNSIGNED=1 and no key, the repository is
# built unsigned (local tests only; apt refuses it without [trusted=yes]).
# KEEP_VERSIONS (default 3) newest versions of each package per suite are kept.
#
# FLAT_DIR=<dir> also writes one flat repository per suite, FLAT_DIR/<suite>/,
# for the GitHub release `apt-<suite>` (what install.sh points apt at, so the
# repository does not depend on any custom domain):
#   <file>.deb, Packages{,.gz,.xz}, Release, InRelease, Release.gpg, keyrings
# File names use only [A-Za-z0-9._-] (GitHub renames other characters in
# asset names, so `~` becomes `.`), and Packages points at those names.
set -euo pipefail

OUT_DIR="${1:?uso: build_repo.sh OUT_DIR SUITE=DEB_DIR...}"
shift
[[ $# -gt 0 ]] || { echo "Indica al menos una suite: stable=DIR" >&2; exit 1; }
KEEP_VERSIONS="${KEEP_VERSIONS:-3}"
ORIGIN="Sniff4Hound"
COMPONENT="main"

for cmd in apt-ftparchive dpkg-deb gpg gzip xz; do
  command -v "$cmd" >/dev/null || { echo "Falta el comando: $cmd" >&2; exit 1; }
done

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT
chmod 700 "$GNUPGHOME"

SIGN=0
if [[ -n "${APT_SIGNING_KEY:-}" ]]; then
  printf '%s\n' "$APT_SIGNING_KEY" | gpg --batch --quiet --import
  KEY_ID="$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10; exit}')"
  [[ -n "$KEY_ID" ]] || { echo "APT_SIGNING_KEY no contiene una clave privada" >&2; exit 1; }
  SIGN=1
elif [[ "${ALLOW_UNSIGNED:-0}" != "1" ]]; then
  echo "Falta APT_SIGNING_KEY (o ALLOW_UNSIGNED=1 para pruebas locales)" >&2
  exit 1
fi

gpg_sign() {
  local args=(--batch --yes --local-user "$KEY_ID" --digest-algo SHA512)
  if [[ -n "${APT_SIGNING_PASSPHRASE:-}" ]]; then
    args+=(--pinentry-mode loopback --passphrase-fd 0)
    printf '%s' "$APT_SIGNING_PASSPHRASE" | gpg "${args[@]}" "$@"
  else
    gpg "${args[@]}" "$@"
  fi
}

rm -rf "$OUT_DIR/dists" "$OUT_DIR/pool"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

# Copies the newest KEEP_VERSIONS of each package (by dpkg version order).
select_debs() {
  local src="$1" dest="$2"
  local listing
  listing="$(
    find "$src" -maxdepth 2 -type f -name '*.deb' -print0 |
      while IFS= read -r -d '' deb; do
        printf '%s\t%s\t%s\n' "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)" "$deb"
      done
  )"
  [[ -n "$listing" ]] || return 0
  local pkg
  for pkg in $(cut -f1 <<<"$listing" | sort -u); do
    if ! [[ "$pkg" =~ ^[a-z0-9][a-z0-9.+-]+$ ]]; then
      echo "Nombre de paquete inválido: $pkg" >&2
      exit 1
    fi
    # Sort versions with dpkg's own comparison, newest first.
    local versions=() line
    while IFS= read -r line; do versions+=("$line"); done < <(awk -F'\t' -v p="$pkg" '$1==p{print $2}' <<<"$listing" | sort -u)
    local sorted=() v placed i
    for v in "${versions[@]}"; do
      placed=0
      for i in "${!sorted[@]}"; do
        if dpkg --compare-versions "$v" gt "${sorted[$i]}"; then
          sorted=("${sorted[@]:0:$i}" "$v" "${sorted[@]:$i}")
          placed=1
          break
        fi
      done
      (( placed )) || sorted+=("$v")
    done
    for v in "${sorted[@]:0:$KEEP_VERSIONS}"; do
      awk -F'\t' -v p="$pkg" -v ver="$v" '$1==p && $2==ver{print $3}' <<<"$listing" | while IFS= read -r deb; do
        mkdir -p "$dest/$pkg"
        cp -f "$deb" "$dest/$pkg/"
      done
    done
  done
}

SUITES=()
for spec in "$@"; do
  suite="${spec%%=*}"
  src="${spec#*=}"
  [[ "$suite" =~ ^[a-z][a-z0-9-]*$ ]] || { echo "Suite inválida: $suite" >&2; exit 1; }
  [[ -d "$src" ]] || { echo "No existe $src" >&2; exit 1; }
  SUITES+=("$suite")
  select_debs "$src" "$OUT_DIR/pool/$suite"
  mkdir -p "$OUT_DIR/pool/$suite"

  ARCHES="$(find "$OUT_DIR/pool/$suite" -name '*.deb' -exec dpkg-deb -f {} Architecture \; | sort -u | { grep -v '^all$' || true; } | tr '\n' ' ')"
  ARCHES="${ARCHES:-amd64 }"
  for arch in $ARCHES; do
    bin_dir="$OUT_DIR/dists/$suite/$COMPONENT/binary-$arch"
    mkdir -p "$bin_dir"
    (cd "$OUT_DIR" && apt-ftparchive --arch "$arch" packages "pool/$suite") > "$bin_dir/Packages"
    gzip -9nkf "$bin_dir/Packages"
    xz -9kf "$bin_dir/Packages"
  done

  (
    cd "$OUT_DIR/dists/$suite"
    apt-ftparchive \
      -o "APT::FTPArchive::Release::Origin=$ORIGIN" \
      -o "APT::FTPArchive::Release::Label=$ORIGIN" \
      -o "APT::FTPArchive::Release::Suite=$suite" \
      -o "APT::FTPArchive::Release::Codename=$suite" \
      -o "APT::FTPArchive::Release::Architectures=${ARCHES% }" \
      -o "APT::FTPArchive::Release::Components=$COMPONENT" \
      -o "APT::FTPArchive::Release::Description=Sniff4Hound $suite" \
      release . > Release.tmp
    mv Release.tmp Release
    if (( SIGN )); then
      gpg_sign --clearsign --output InRelease Release
      gpg_sign --armor --detach-sign --output Release.gpg Release
    fi
  )
  echo "[apt] $suite: $(find "$OUT_DIR/pool/$suite" -name '*.deb' | wc -l) paquetes (${ARCHES% })"
done

if (( SIGN )); then
  gpg --batch --export "$KEY_ID" > "$OUT_DIR/sniff4hound-archive-keyring.gpg"
  gpg --batch --armor --export "$KEY_ID" > "$OUT_DIR/sniff4hound-archive-keyring.asc"
  echo "[apt] firmado con $KEY_ID"
fi

if [[ -n "${FLAT_DIR:-}" ]]; then
  mkdir -p "$FLAT_DIR"
  FLAT_DIR="$(cd "$FLAT_DIR" && pwd)"
  for suite in "${SUITES[@]}"; do
    flat="$FLAT_DIR/$suite"
    rm -rf "$flat"
    mkdir -p "$flat"
    while IFS= read -r -d '' deb; do
      name="$(basename "$deb" | sed 's/[^A-Za-z0-9._-]/./g')"
      cp -f "$deb" "$flat/$name"
    done < <(find "$OUT_DIR/pool/$suite" -type f -name '*.deb' -print0)
    (
      cd "$flat"
      # Flat layout: apt fetches <URI>/<Filename>, so no "./" prefix.
      apt-ftparchive packages . | sed 's|^Filename: \./|Filename: |' > Packages
      gzip -9nkf Packages
      xz -9kf Packages
      apt-ftparchive \
        -o "APT::FTPArchive::Release::Origin=$ORIGIN" \
        -o "APT::FTPArchive::Release::Label=$ORIGIN" \
        -o "APT::FTPArchive::Release::Suite=$suite" \
        -o "APT::FTPArchive::Release::Codename=$suite" \
        -o "APT::FTPArchive::Release::Description=Sniff4Hound $suite" \
        release . > Release.tmp
      mv Release.tmp Release
      if (( SIGN )); then
        gpg_sign --clearsign --output InRelease Release
        gpg_sign --armor --detach-sign --output Release.gpg Release
        cp "$OUT_DIR/sniff4hound-archive-keyring.gpg" "$OUT_DIR/sniff4hound-archive-keyring.asc" .
      fi
    )
    echo "[apt] flat $suite: $(find "$flat" -name '*.deb' | wc -l) paquetes en $flat"
  done
fi

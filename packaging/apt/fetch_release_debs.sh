#!/usr/bin/env bash
# Downloads the .deb assets the APT repository is built from, out of the
# repository's GitHub releases (the only durable store: Pages is rebuilt from
# scratch on every deploy).
#
#   fetch_release_debs.sh DEST_DIR
#
#   DEST_DIR/next/    prereleases tagged next-*   (newest NEXT_RELEASES, default 3)
#   DEST_DIR/stable/  releases (not prerelease) with Rust packages, version >= 1.0.0
#                     (newest STABLE_RELEASES, default 3)
#
# Only assets named sniff4hound*.deb under MAX_DEB_BYTES are taken, so the
# 111 MB Python-era packages never reach Pages. Needs gh, jq and GH_TOKEN.
set -euo pipefail

DEST="${1:?uso: fetch_release_debs.sh DEST_DIR}"
REPO="${GITHUB_REPOSITORY:-jorgelsc-dev/Sniff4Hound}"
NEXT_RELEASES="${NEXT_RELEASES:-3}"
STABLE_RELEASES="${STABLE_RELEASES:-3}"
MAX_DEB_BYTES="${MAX_DEB_BYTES:-99000000}"

mkdir -p "$DEST/next" "$DEST/stable"
releases="$(gh api --paginate "repos/$REPO/releases?per_page=100" | jq -s 'add // []')"

# tag \t asset name \t size, newest releases first.
pick() {
  local filter="$1" limit="$2"
  jq -r --argjson max "$MAX_DEB_BYTES" --argjson limit "$limit" "
    [ .[] | select(.draft | not) | select($filter)
      | select(any(.assets[]; .name | test(\"^sniff4hound(-desktop)?_.*\\\\.deb$\"))) ]
    | sort_by(.published_at) | reverse | .[:\$limit][]
    | .tag_name as \$tag
    | .assets[] | select(.name | test(\"^sniff4hound(-desktop)?_.*\\\\.deb$\")) | select(.size <= \$max)
    | [\$tag, .name] | @tsv" <<<"$releases"
}

download() {
  local suite="$1" tag="$2" name="$3"
  local dir="$DEST/$suite/${tag//\//_}"
  mkdir -p "$dir"
  gh release download "$tag" --repo "$REPO" --pattern "$name" --dir "$dir" --clobber
  # Stable only takes the Rust packages (>= 1.0.0); older ones are Python.
  if [[ "$suite" == "stable" ]] && dpkg --compare-versions "$(dpkg-deb -f "$dir/$name" Version)" lt "1.0.0"; then
    rm -f "$dir/$name"
  fi
}

while IFS=$'\t' read -r tag name; do
  [[ -n "$tag" ]] && download next "$tag" "$name"
done < <(pick '.prerelease and (.tag_name | startswith("next-"))' "$NEXT_RELEASES")

while IFS=$'\t' read -r tag name; do
  [[ -n "$tag" ]] && download stable "$tag" "$name"
done < <(pick '(.prerelease | not) and (.tag_name | startswith("v"))' "$STABLE_RELEASES")

echo "[apt] next: $(find "$DEST/next" -name '*.deb' | wc -l) .deb, stable: $(find "$DEST/stable" -name '*.deb' | wc -l) .deb"

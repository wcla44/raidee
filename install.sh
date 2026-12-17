#!/bin/sh
# Installe les binaires raidee (musl statiques, Linux x86_64) depuis les releases GitHub.
#
#   curl -fsSL https://raw.githubusercontent.com/wcla44/raidee/main/install.sh | sh
#
# Variables (toutes facultatives) :
#   RAIDEE_VERSION      tag à installer (ex. v0.3.0) ; défaut : la dernière release
#   RAIDEE_COMPONENTS   binaires, séparés par des espaces ; défaut : raidee (la CLI)
#                       parmi : raidee raidlet raidee-server raidee-native
#   RAIDEE_INSTALL_DIR  dossier cible ; défaut : /usr/local/bin en root, sinon ~/.local/bin
#   RAIDEE_DOWNLOAD_URL base des téléchargements (miroir) ; défaut : releases GitHub du dépôt
#
# Chaque binaire est vérifié contre SHA256SUMS de la même release, puis doit annoncer sa version
# (`--version`) avant de remplacer l'ancien (renommage atomique). Ce contrôle protège d'un
# téléchargement corrompu, pas d'une release malveillante : l'authenticité des mises à jour
# suivantes repose sur le manifeste signé (`raidee upgrade`, ADR 0016).
#
# Tout le script est dans une fonction appelée à la dernière ligne : un téléchargement coupé en
# cours de route ne peut pas exécuter un script à moitié reçu.

set -eu

main() {
  repo="wcla44/raidee"
  version="${RAIDEE_VERSION:-latest}"
  components="${RAIDEE_COMPONENTS:-raidee}"
  if [ "$(id -u)" = 0 ]; then default_dir=/usr/local/bin; else default_dir="$HOME/.local/bin"; fi
  dir="${RAIDEE_INSTALL_DIR:-$default_dir}"
  if [ -n "${RAIDEE_DOWNLOAD_URL:-}" ]; then
    base="${RAIDEE_DOWNLOAD_URL%/}"
  elif [ "$version" = latest ]; then
    base="https://github.com/$repo/releases/latest/download"
  else
    base="https://github.com/$repo/releases/download/$version"
  fi

  os=$(uname -s)
  arch=$(uname -m)
  [ "$os" = Linux ] || die "système non pris en charge : $os (binaires publiés : Linux x86_64)"
  case "$arch" in
    x86_64 | amd64) ;;
    *) die "architecture non prise en charge : $arch (binaires publiés : x86_64)" ;;
  esac

  for c in $components; do
    case "$c" in
      raidee | raidlet | raidee-server | raidee-native) ;;
      *) die "composant inconnu : $c (raidee, raidlet, raidee-server, raidee-native)" ;;
    esac
  done

  if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL --proto '=https,http' --retry 3 -o "$2" "$1"; }
  elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -q -O "$2" "$1"; }
  else
    die "curl ou wget requis"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    sha() { sha256sum "$1" | cut -d' ' -f1; }
  elif command -v shasum >/dev/null 2>&1; then
    sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
  else
    die "sha256sum ou shasum requis pour vérifier les binaires"
  fi

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT INT TERM
  say "téléchargement depuis $base"
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "SHA256SUMS introuvable ($base) : release absente, ou dépôt privé"

  mkdir -p "$dir"
  for c in $components; do
    asset="$c-x86_64-linux"
    fetch "$base/$asset" "$tmp/$asset" || die "$asset introuvable dans la release"
    want=$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
    [ -n "$want" ] || die "$asset absent de SHA256SUMS : refus"
    got=$(sha "$tmp/$asset")
    [ "$got" = "$want" ] || die "$asset : sha256 $got, attendu $want : refus"
    chmod 0755 "$tmp/$asset"
    v=$("$tmp/$asset" --version 2>/dev/null) || die "$asset ne démarre pas sur cette machine"
    # même système de fichiers que la cible, pour un renommage atomique
    cp "$tmp/$asset" "$dir/.$c.new"
    mv -f "$dir/.$c.new" "$dir/$c"
    say "✓ $v → $dir/$c"
  done

  case ":$PATH:" in
    *":$dir:"*) ;;
    *) say "note : $dir n'est pas dans le PATH (export PATH=\"$dir:\$PATH\")" ;;
  esac
  case " $components " in
    *" raidee "*) say "ensuite : raidee login <url> --fingerprint sha256:… --token-file <fichier> --release-key <clé>" ;;
  esac
}

say() { printf '%s\n' "$*" >&2; }
die() {
  say "✗ $*"
  exit 1
}

main "$@"

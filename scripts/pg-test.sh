#!/bin/sh
# Tests du stockage PostgreSQL du serveur (ADR 0022), sur une base JETABLE :
#   1. initdb + pg_ctl dans un répertoire temporaire (socket Unix dans ce répertoire, port tiré au
#      hasard, aucune écoute réseau) ;
#   2. chemin de production simulé : `raidee server init`, section [storage] postgres,
#      `raidee server db migrate` puis `db status` (migrations de deploy/postgres, notées dans
#      gorp_migrations comme le fait sql-migrate), `admin user-add`, `admin audit-verify` ;
#   3. `cargo test -p raidee-server -- --include-ignored` avec RAIDEE_TEST_PG_DSN : les tests du
#      stockage tournent sur SQLite ET sur PostgreSQL (un schéma neuf par test) ;
#   4. arrêt et suppression de la base, quoi qu'il arrive.
# Binaires PostgreSQL : ceux du PATH (shell nix : `nix develop -c scripts/pg-test.sh`), sinon
# /usr/lib/postgresql/*/bin (Debian, Ubuntu, runners CI).
set -eu
cd "$(dirname "$0")/.."

pgbin() {
  if command -v initdb >/dev/null 2>&1; then dirname "$(command -v initdb)"; return 0; fi
  for d in /usr/lib/postgresql/*/bin; do [ -x "$d/initdb" ] && { echo "$d"; return 0; }; done
  return 1
}
PGBIN=$(pgbin) || { echo "ERREUR : initdb introuvable (nix develop, ou paquet postgresql)"; exit 1; }

# chemin court : une socket Unix est limitée à ~107 caractères
tmp=$(mktemp -d /tmp/raidee-pg.XXXXXX)
cleanup() {
  "$PGBIN/pg_ctl" -D "$tmp/pg" -m immediate stop >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

"$PGBIN/initdb" -D "$tmp/pg" -U raidee --auth=trust -E UTF8 --locale=C >/dev/null
port=$(( 20000 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 20000 ))
"$PGBIN/pg_ctl" -D "$tmp/pg" -l "$tmp/pg.log" -w -o "-k $tmp -p $port -c listen_addresses=''" start >/dev/null
"$PGBIN/createdb" -h "$tmp" -p "$port" -U raidee raidee
echo "PostgreSQL $("$PGBIN/postgres" --version | awk '{print $NF}') jetable : $tmp (port $port)"
RAIDEE_TEST_PG_DSN="host=$tmp port=$port user=raidee dbname=raidee"
export RAIDEE_TEST_PG_DSN

# ── chemin de production simulé (CLI) ──
cargo build -q --locked -p raidee-cli
raidee=${CARGO_TARGET_DIR:-target}/debug/raidee
cfg="$tmp/server.toml"
"$raidee" server --config "$cfg" init --url https://localhost:8443 --data-dir "$tmp/data" >/dev/null
# la base de ce serveur : le DSN arrive par une variable d'environnement, jamais dans le fichier
cat >> "$cfg" <<TOML

[storage]
backend = "postgres"
dsn_env = "RAIDEE_TEST_PG_DSN"
tls = "disable"
TOML
if "$raidee" server --config "$cfg" admin user-add early >/dev/null 2>&1; then
  echo "ÉCHEC : le serveur a accepté une base sans schéma"; exit 1
fi
if "$raidee" server --config "$cfg" db status >/dev/null 2>&1; then
  echo "ÉCHEC : db status dit « à jour » sur une base vide"; exit 1
fi
"$raidee" server --config "$cfg" db migrate
"$raidee" server --config "$cfg" db migrate
"$raidee" server --config "$cfg" db status
"$raidee" server --config "$cfg" admin user-add alice >/dev/null
"$raidee" server --config "$cfg" admin audit-verify

# ── tests du stockage sur les deux moteurs ──
cargo test --locked -p raidee-server -- --include-ignored

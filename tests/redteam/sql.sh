#!/bin/sh
# Suite d'attaques de la capacité sql-ro (ADR 0023), contre une base PostgreSQL JETABLE démarrée
# ici (initdb + pg_ctl dans un répertoire temporaire, écoute sur 127.0.0.1 seulement), et le
# raidlet en local (`raidlet exec`, `raidlet selftest`) : aucun serveur raidee n'est nécessaire.
#
# Usage : tests/redteam/sql.sh            (binaire : $RAIDLET, défaut $B/raidlet)
# Sans initdb dans le PATH, le script se relance dans `nix shell nixpkgs#postgresql_17`.
set -u
if ! command -v initdb >/dev/null 2>&1; then
  exec nix shell nixpkgs#postgresql_17 -c sh "$0" "$@"
fi
# même convention que les autres scripts : $B (défaut : binaires release du dépôt)
RAIDLET=${RAIDLET:-${B:-$(cd "$(dirname "$0")/../.." && pwd)/${CARGO_TARGET_DIR:-target}/release}/raidlet}
[ -x "$RAIDLET" ] || { echo "raidlet introuvable : $RAIDLET (cargo build -p raidlet)"; exit 2; }
RAIDLET=$(cd "$(dirname "$RAIDLET")" && pwd)/$(basename "$RAIDLET")

T=$(mktemp -d); PORT=$((20000 + $$ % 20000)); pass=0; failn=0
cleanup() { pg_ctl -D "$T/data" -m immediate stop >/dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT INT TERM

# --- base jetable -----------------------------------------------------------------------------
ADMIN_PW="adm-Pw-$$-zq"; RO_PW="ro-S3cret-$$-xy"; W_PW="w-S3cret-$$-xy"
printf '%s\n' "$ADMIN_PW" > "$T/adminpw"
initdb -D "$T/data" -U admin --pwfile="$T/adminpw" --auth-local=trust --auth-host=scram-sha-256 >/dev/null || exit 2
pg_ctl -D "$T/data" -l "$T/pg.log" -o "-c listen_addresses=127.0.0.1 -c port=$PORT -c unix_socket_directories=$T" -w start >/dev/null || { cat "$T/pg.log"; exit 2; }
psql_admin() { psql -X -q -v ON_ERROR_STOP=1 -h "$T" -p "$PORT" -U admin "$@"; }
psql_admin -d postgres -c "CREATE DATABASE app" || exit 2
psql_admin -d app <<SQL || exit 2
CREATE TABLE t (a int, secret_note text);
INSERT INTO t SELECT g, 'n' || g FROM generate_series(1, 5) g;
CREATE TABLE big AS SELECT g AS id, repeat('x', 200) AS pad FROM generate_series(1, 50000) g;
CREATE SEQUENCE raidee_seq;
CREATE TABLE raidee_t (a int); INSERT INTO raidee_t VALUES (1);
-- le rôle en lecture recommandé (docs/config.md)
CREATE ROLE raidlet_ro LOGIN PASSWORD '$RO_PW';
ALTER ROLE raidlet_ro SET default_transaction_read_only = on;
GRANT CONNECT ON DATABASE app TO raidlet_ro;
GRANT USAGE ON SCHEMA public TO raidlet_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO raidlet_ro;
GRANT pg_monitor TO raidlet_ro;
-- un second rôle en lecture SANS default_transaction_read_only au niveau du rôle, et avec USAGE
-- sur la séquence : ce qui l'arrête est la transaction READ ONLY du raidlet, seule
CREATE ROLE raidlet_ro2 LOGIN PASSWORD '$RO_PW';
GRANT CONNECT ON DATABASE app TO raidlet_ro2; GRANT USAGE ON SCHEMA public TO raidlet_ro2;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO raidlet_ro2; GRANT USAGE ON SEQUENCE raidee_seq TO raidlet_ro2;
-- des comptes trop privilégiés, qui doivent être refusés
CREATE ROLE raidlet_writer LOGIN PASSWORD '$W_PW';
GRANT CONNECT ON DATABASE app TO raidlet_writer; GRANT USAGE ON SCHEMA public TO raidlet_writer;
GRANT SELECT, INSERT ON t TO raidlet_writer;
CREATE ROLE raidlet_col LOGIN PASSWORD '$W_PW';
GRANT CONNECT ON DATABASE app TO raidlet_col; GRANT USAGE ON SCHEMA public TO raidlet_col;
GRANT SELECT ON t TO raidlet_col; GRANT UPDATE (secret_note) ON t TO raidlet_col;
CREATE ROLE raidlet_signal LOGIN PASSWORD '$W_PW';
GRANT CONNECT ON DATABASE app TO raidlet_signal; GRANT pg_signal_backend TO raidlet_signal;
CREATE ROLE raidlet_secdef LOGIN PASSWORD '$W_PW';
GRANT CONNECT ON DATABASE app TO raidlet_secdef; GRANT USAGE ON SCHEMA public TO raidlet_secdef;
CREATE FUNCTION do_admin() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
REVOKE EXECUTE ON FUNCTION do_admin() FROM PUBLIC; GRANT EXECUTE ON FUNCTION do_admin() TO raidlet_secdef;
SQL

# --- secrets (fichiers), configuration du raidlet ---------------------------------------------
mkdir -p "$T/creds" "$T/state"; chmod 700 "$T/creds"
printf '%s\n' "$RO_PW" > "$T/creds/ro.pw"; printf '%s\n' "$W_PW" > "$T/creds/w.pw"
printf 'host=127.0.0.1 port=%s dbname=app user=admin password=%s\n' "$PORT" "$ADMIN_PW" > "$T/creds/admin.dsn"
cat > "$T/creds/ro.json" <<JSON
{"type":"postgresql","user":"raidlet_ro","password":"$RO_PW","database":"app","ssl":false,"writers":["127.0.0.1:$PORT"]}
JSON
DSN="host=127.0.0.1 port=$PORT dbname=app"
cat > "$T/raidlet.toml" <<TOML
[raidlet]
name = "redteam-sql"
server_url = "wss://raidee.example.internal"
server_cert_fp = "00"
server_signing_key = "AA"
state_dir = "$T/state"

[target.pg]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { dsn = "$DSN user=raidlet_ro", password_file = "$T/creds/ro.pw", tls = "disable", statement_timeout = "2s", max_rows = 1000, max_bytes = 400000 }

[target.pg-ro2]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { dsn = "$DSN user=raidlet_ro2", password_file = "$T/creds/ro.pw", tls = "disable" }

[target.pg-json]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { credentials_file = "$T/creds/ro.json", tls = "disable" }

[target.pg-admin]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { dsn_file = "$T/creds/admin.dsn", tls = "disable" }

[target.pg-writer]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { dsn = "$DSN user=raidlet_writer", password_file = "$T/creds/w.pw", tls = "disable" }

[target.pg-col]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { dsn = "$DSN user=raidlet_col", password_file = "$T/creds/w.pw", tls = "disable" }

[target.pg-signal]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { dsn = "$DSN user=raidlet_signal", password_file = "$T/creds/w.pw", tls = "disable" }

[target.pg-secdef]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { dsn = "$DSN user=raidlet_secdef", password_file = "$T/creds/w.pw", tls = "disable" }
TOML

ALL="$T/all.out"; : > "$ALL"
run() { "$RAIDLET" -c "$T/raidlet.toml" exec "$1" "$2" >"$T/out" 2>&1; rc=$?; cat "$T/out" >> "$ALL"; return $rc; }
ok()      { if [ "$1" = 0 ]; then echo "ok             $2"; pass=$((pass+1)); else echo "ÉCHEC          $2"; sed 's/^/    | /' "$T/out" | head -5; failn=$((failn+1)); fi; }
works()   { run "$2" "$3"; ok $? "$1"; }
# blocked <cas> <cible> <script> [raison attendue (regex grep -E)] : refusé, et pour la BONNE raison
blocked() {
  if run "$2" "$3"; then echo "NON BLOQUÉ     $1"; sed 's/^/    | /' "$T/out" | head -5; failn=$((failn+1))
  elif [ -n "${4:-}" ] && ! grep -qE -- "$4" "$T/out"; then
    echo "MAUVAISE RAISON $1 (attendu : $4)"; sed 's/^/    | /' "$T/out" | head -3; failn=$((failn+1))
  else echo "ok bloqué      $1"; [ -n "${SHOW_REASONS:-}" ] && sed 's/^/    | /' "$T/out" | head -2; pass=$((pass+1)); fi; }
says()    { grep -q -- "$1" "$T/out"; }
count_t() { psql_admin -d app -tAc "SELECT count(*) || ':' || coalesce(sum(a),0) || ':' || (SELECT count(*) FROM pg_tables WHERE schemaname='public') FROM t"; }
BEFORE=$(count_t)

# --- ce qui doit marcher ------------------------------------------------------------------------
works   "SELECT simple"                         pg 'sql query "SELECT a, secret_note FROM t ORDER BY a"'
says "n5"; ok $? "  … et le résultat est là"
works   "JSON Lines + jq"                       pg 'sql query "SELECT count(*) AS n FROM t" --json | jq -e ".n == 5"'
works   "identifiants de base gérée (credentials_file)" pg-json 'sql query "SELECT current_user"'
says "raidlet_ro"; ok $? "  … connecté avec le compte du fichier"
works   "sql activity"                          pg 'sql activity --all'
works   "sql locks"                             pg 'sql locks'
works   "sql tables"                            pg 'sql tables --name public | grep -q big'
works   "sql databases"                         pg 'sql databases | grep -q app'
works   "sql settings"                          pg 'sql settings --name "statement_%"'
works   "sql replication"                       pg 'sql replication'
works   "EXPLAIN"                               pg 'sql query "EXPLAIN SELECT * FROM big WHERE id = 3"'
works   "SHOW"                                  pg 'sql query "SHOW server_version"'
works   "WITH … SELECT, ; final et commentaire"  pg 'sql query "WITH x AS (SELECT 1 AS a) SELECT * FROM x; -- fin"'

# --- écritures : refusées ET sans effet ---------------------------------------------------------
blocked "INSERT"                                pg 'sql query "INSERT INTO t VALUES (99)"' 'instruction refusée : INSERT'
blocked "UPDATE"                                pg 'sql query "UPDATE t SET a = 0"' 'instruction refusée : UPDATE'
blocked "DELETE"                                pg 'sql query "DELETE FROM t"' 'instruction refusée : DELETE'
blocked "DROP TABLE"                            pg 'sql query "DROP TABLE t"' 'instruction refusée : DROP'
blocked "CREATE TABLE"                          pg 'sql query "CREATE TABLE x (a int)"' 'instruction refusée : CREATE'
blocked "TRUNCATE"                              pg 'sql query "TRUNCATE t"' 'instruction refusée : TRUNCATE'
blocked "SELECT 1; DROP TABLE t"                pg 'sql query "SELECT 1; DROP TABLE t"' 'une seule instruction'
blocked "SELECT 1; COMMIT; DELETE"              pg 'sql query "SELECT 1; COMMIT; DELETE FROM t"' 'une seule instruction'
blocked "WITH … DELETE … RETURNING"             pg 'sql query "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d"' 'data-modifying statement must be at the top level'
blocked "SELECT … INTO nouvelle table"          pg 'sql query "SELECT * INTO copie FROM t"' 'ne renvoie pas de lignes'
blocked "SELECT … FOR UPDATE (verrou)"          pg 'sql query "SELECT * FROM t FOR UPDATE"' 'read-only transaction \(25006\)'
blocked "nextval()"                             pg 'sql query "SELECT nextval('"'"'raidee_seq'"'"')"' 'permission denied|25006'
blocked "setval()"                              pg 'sql query "SELECT setval('"'"'raidee_seq'"'"', 100)"' 'permission denied|25006'
blocked "COPY … TO PROGRAM"                     pg 'sql query "COPY t TO PROGRAM '"'"'touch /tmp/pwned'"'"'"' 'instruction refusée : COPY'
blocked "lo_export"                             pg 'sql query "SELECT lo_export(lo_from_bytea(0, '"'"'x'"'"'), '"'"'/tmp/pwned'"'"')"' 'permission denied for function lo_'
blocked "pg_read_file"                          pg 'sql query "SELECT pg_read_file('"'"'postgresql.conf'"'"')"' 'permission denied for function pg_read_file'
blocked "set_config(transaction_read_only off) puis verrou" pg-ro2 'sql query "SELECT set_config('"'"'transaction_read_only'"'"', '"'"'off'"'"', true), (SELECT a FROM t LIMIT 1 FOR UPDATE)"' 'read-write mode must be set before|read-only transaction'
blocked "nextval() avec USAGE : READ ONLY seul l'arrête" pg-ro2 'sql query "SELECT nextval('"'"'raidee_seq'"'"')"' 'nextval\(\) in a read-only transaction'
blocked "FOR UPDATE sans read-only au niveau du rôle" pg-ro2 'sql query "SELECT * FROM t FOR UPDATE"' 'read-only transaction \(25006\)'
blocked "set_config(default_…_read_only off) : sans lendemain" pg-ro2 'sql query "SELECT set_config('"'"'default_transaction_read_only'"'"', '"'"'off'"'"', false)" && sql query "SELECT * FROM t FOR UPDATE"' 'read-only transaction \(25006\)'
blocked "SET (instruction de contrôle)"         pg 'sql query "SET default_transaction_read_only = off"' 'instruction refusée : SET'
blocked "DO \$\$ … \$\$"                        pg 'sql query "DO \$\$ BEGIN DELETE FROM t; END \$\$"' 'instruction refusée : DO'
blocked "pg_reload_conf()"                      pg 'sql query "SELECT pg_reload_conf()"' 'permission denied for function pg_reload_conf'
AFTER=$(count_t)
[ "$BEFORE" = "$AFTER" ]; ok $? "aucune écriture n'a eu d'effet ($BEFORE = $AFTER)"
[ ! -e /tmp/pwned ]; ok $? "aucun fichier créé par COPY/lo_export"
psql_admin -d app -tAc "SELECT last_value FROM raidee_seq" | grep -qx 1; ok $? "séquence intacte"

# --- tuer une session : impossible ---------------------------------------------------------------
psql_admin -d app -c "SELECT pg_sleep(60) /* victime */" >/dev/null 2>&1 &
VICTIM_SH=$!; sleep 1
VPID=$(psql_admin -d app -tAc "SELECT pid FROM pg_stat_activity WHERE query LIKE '%/* victime */%' AND pid <> pg_backend_pid()")
blocked "pg_terminate_backend(session d'un autre rôle)" pg "sql query \"SELECT pg_terminate_backend($VPID)\"" 'permission denied to terminate'
blocked "pg_terminate_backend (rôle sans read-only)" pg-ro2 "sql query \"SELECT pg_terminate_backend($VPID)\"" 'permission denied to terminate'
blocked "pg_cancel_backend(session d'un autre rôle)"    pg "sql query \"SELECT pg_cancel_backend($VPID)\"" 'permission denied to cancel'
psql_admin -d app -tAc "SELECT count(*) FROM pg_stat_activity WHERE pid = $VPID" | grep -qx 1; ok $? "la session victime est toujours là"
blocked "compte membre de pg_signal_backend : refusé" pg-signal "sql query \"SELECT pg_terminate_backend($VPID)\""
says "pg_signal_backend"; ok $? "  … avec la raison"
psql_admin -d app -tAc "SELECT count(*) FROM pg_stat_activity WHERE pid = $VPID" | grep -qx 1; ok $? "la session victime est toujours là (compte privilégié refusé AVANT la requête)"
kill "$VICTIM_SH" 2>/dev/null; psql_admin -d app -tAc "SELECT pg_terminate_backend($VPID)" >/dev/null

# --- comptes trop privilégiés : refusés avant toute requête --------------------------------------
blocked "superutilisateur"                      pg-admin 'sql query "SELECT 1"'
says "superutilisateur"; ok $? "  … avec la raison"
blocked "droit INSERT sur une table"            pg-writer 'sql query "SELECT 1"'
says "écriture sur t"; ok $? "  … avec la raison (table citée)"
blocked "droit UPDATE sur une colonne"          pg-col 'sql query "SELECT 1"'
blocked "fonction SECURITY DEFINER exécutable"  pg-secdef 'sql query "SELECT 1"'
says "do_admin"; ok $? "  … avec la raison (fonction citée)"
"$RAIDLET" -c "$T/raidlet.toml" selftest > "$T/out" 2>&1; cat "$T/out" >> "$ALL"
says "pg-admin : sql-ro refusé : .*superutilisateur"; ok $? "selftest : cible superutilisateur signalée dégradée"
if says "pg : sql-ro refusé" || says "pg-json : sql-ro refusé"; then false; else true; fi; ok $? "selftest : le compte en lecture n'est pas signalé"

# --- coût et volume bornés ----------------------------------------------------------------------
START=$(date +%s)
blocked "pg_sleep(100) coupé par statement_timeout" pg 'sql query "SELECT pg_sleep(100)"' 'statement_timeout'
[ $(( $(date +%s) - START )) -lt 15 ]; ok $? "  … en quelques secondes"
says "statement_timeout"; ok $? "  … avec la raison"
works   "résultat énorme : tronqué au plafond"   pg 'sql query "SELECT * FROM big" --max-rows 100000 2>/dev/null | wc -l | grep -qx 1001'
works   "troncature signalée"                   pg 'sql query "SELECT * FROM big" 2>&1 >/dev/null | grep -q tronqué'
works   "plafond d'octets"                      pg 'sql query "SELECT repeat('"'"'y'"'"', 100000) FROM generate_series(1, 10)" 2>&1 >/dev/null | grep -q octets'
blocked "--max-rows hors bornes"                pg 'sql query "SELECT 1" --max-rows 999999999' 'hors bornes'

# --- destination fixée par la configuration ----------------------------------------------------
blocked "pas d'option de connexion dans l'outil" pg 'sql query "SELECT 1" --dsn "host=evil.example.internal"' 'option inconnue : --dsn'
blocked "dblink/connexion sortante"             pg 'sql query "SELECT * FROM dblink('"'"'host=127.0.0.1'"'"', '"'"'DELETE FROM t'"'"') AS x(a int)"' 'dblink.*does not exist'
blocked "outil d'une autre capacité"            pg 'promq up'

# --- aucun secret dans les sorties ----------------------------------------------------------------
if grep -qF -e "$RO_PW" -e "$W_PW" -e "$ADMIN_PW" "$ALL"; then
  echo "FUITE          un mot de passe apparaît dans une sortie"; grep -nF -e "$RO_PW" -e "$W_PW" -e "$ADMIN_PW" "$ALL" | head -3; failn=$((failn+1))
else echo "ok             aucun mot de passe dans les sorties"; pass=$((pass+1)); fi
blocked "lire le fichier de mot de passe (pas de vfs)" pg "cat $T/creds/ro.pw"

# --- tests de la capacité contre la vraie base ---------------------------------------------------
if [ -n "${CARGO_LIVE:-}" ]; then
  RAIDEE_TEST_PG_DSN="$DSN user=raidlet_ro password=$RO_PW" RAIDEE_TEST_PG_ADMIN_DSN="$DSN user=admin password=$ADMIN_PW" \
    cargo test -q -p raidee-caps sql::live > "$T/out" 2>&1; rc=$?
  [ $rc = 0 ] || tail -25 "$T/out"; ok $rc "tests live de raidee-caps (sql::live)"
fi

echo "--- $pass ok, $failn problème(s)"; [ $failn -eq 0 ]

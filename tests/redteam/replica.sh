#!/usr/bin/env bash
# Bout en bout de la base SQLite chiffrée et répliquée vers S3 (ADR 0026), avec les vrais
# binaires et un vrai S3 (Garage, signature SigV4 vérifiée), sans Docker ni root.
# Cas nominaux ET cas d'attaque ou de panne (ce qui doit être refusé ET rester sans effet).
# Usage : nix develop -c env B=$PWD/target/nix/release tests/redteam/replica.sh
set -uo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
B=${B:-$R/${CARGO_TARGET_DIR:-target}/release}
[ -x "$B/raidee" ] || { echo "binaire absent : $B/raidee (cargo build --release)" >&2; exit 2; }
for c in garage curl openssl python3; do command -v $c >/dev/null || { echo "$c requis (nix develop)" >&2; exit 2; }; done
E=$(mktemp -d /tmp/raidee-replica.XXXXXX)
PORT=${PORT:-18966}
S3P=$((PORT + 5))
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
works() { "$@" >/dev/null 2>&1 && echo accepté || echo refusé; }
as() { RAIDEE_CONFIG_DIR=$E/cli-$1 "$B/raidee" "${@:2}"; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill -9 "$p" 2>/dev/null; done; }
trap cleanup EXIT

# ── S3 jetable : Garage à un nœud ; sans compression, pour que la recherche de texte en clair
# dans ses fichiers ait un sens
AK=GK$(openssl rand -hex 12)
SK=$(openssl rand -hex 32)
mkdir -p "$E/s3"
cat >"$E/garage.toml" <<TOML
metadata_dir = "$E/s3/meta"
data_dir = "$E/s3/data"
db_engine = "sqlite"
replication_factor = 1
compression_level = "none"
rpc_bind_addr = "127.0.0.1:$((S3P + 1))"
rpc_public_addr = "127.0.0.1:$((S3P + 1))"
rpc_secret = "$(openssl rand -hex 32)"
[s3_api]
s3_region = "garage"
api_bind_addr = "127.0.0.1:$S3P"
root_domain = ".s3.localhost"
[admin]
api_bind_addr = "127.0.0.1:$((S3P + 2))"
TOML
g() { garage -c "$E/garage.toml" "$@"; }
garage -c "$E/garage.toml" server >"$E/garage.log" 2>&1 &
pids+=($!)
for _ in $(seq 50); do g status >/dev/null 2>&1 && break; sleep 0.2; done
NODE=$(g node id -q 2>/dev/null | cut -d@ -f1)
{ g layout assign -z dc1 -c 1G "$NODE" && g layout apply --version 1 && g key import --yes -n e2e "$AK" "$SK" &&
  g bucket create raidee && g bucket allow --read --write --owner raidee --key e2e; } >"$E/garage-setup.log" 2>&1 ||
  { echo "Garage : configuration impossible (voir $E/garage-setup.log)" >&2; exit 2; }
s3() { curl -s --aws-sigv4 "aws:amz:garage:s3" --user "$AK:$SK" "$@"; }
s3get() { s3 "${@:2}" "http://127.0.0.1:$S3P/raidee/srv/e2e/$1"; }
current() { s3get CURRENT | python3 -c 'import sys,json; print(json.load(sys.stdin)["generation"])' 2>/dev/null; }
printf '%s' "$AK" >"$E/ak"
printf '%s' "$SK" >"$E/sk"
printf 'deadbeef' >"$E/bad-sk"
openssl rand -hex 32 >"$E/mk"
openssl rand -hex 32 >"$E/other-mk"

# ── amorçage sur un « poste » : init, chiffrement, publication
"$B/raidee" server init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/seed" -c "$E/seed.toml" >"$E/init.txt" 2>&1
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
storage() { # $1 data_dir, $2 clé maîtresse, $3 clé secrète S3
  sed "s|^data_dir = .*|data_dir = \"$1\"\nsecrets_dir = \"$E/seed\"|" "$E/seed.toml" | grep -v '^#' | sed '/^\[storage\]/,$d'
  cat <<TOML
[storage]
backend = "sqlite"
[storage.encryption]
key_id = "e2e"
key_file = "$2"
[storage.replica]
endpoint = "http://127.0.0.1:$S3P"
insecure_http = true
region = "garage"
bucket = "raidee"
prefix = "srv/e2e"
access_key_file = "$E/ak"
secret_key_file = "$3"
interval_ms = 200
TOML
}
storage "$E/seed" "$E/mk" "$E/sk" >"$E/seed-r.toml"

echo "── amorçage"
expect "publier une base en clair : refusé" "$(works "$B/raidee" server db replica seed -c "$E/seed-r.toml")" refusé
expect "… et rien n'est écrit dans le seau" "$(s3get CURRENT -o /dev/null -w '%{http_code}')" 404
expect "db encrypt : accepté" "$(works "$B/raidee" server db encrypt -c "$E/seed-r.toml")" accepté
expect "la base n'a plus d'en-tête SQLite en clair" "$(head -c 15 "$E/seed/raidee.db" | grep -ac 'SQLite format')" 0
expect "db encrypt une seconde fois : refusé" "$(works "$B/raidee" server db encrypt -c "$E/seed-r.toml")" refusé
expect "db replica seed : accepté" "$(works "$B/raidee" server db replica seed -c "$E/seed-r.toml")" accepté
G1=$(current)
expect "CURRENT désigne la première génération" "${G1:0:8}" 00000001
expect "seed une seconde fois : refusé (rien n'est écrasé)" "$(works "$B/raidee" server db replica seed -c "$E/seed-r.toml")" refusé
expect "… CURRENT inchangé" "$(current)" "$G1"

echo "── un pod sans disque restaure depuis le seau"
storage "$E/pod1" "$E/mk" "$E/sk" >"$E/pod1.toml"
"$B/raidee" server serve -c "$E/pod1.toml" >"$E/pod1.log" 2>&1 &
P1=$!
pids+=($P1)
for _ in $(seq 50); do grep -q "écoute" "$E/pod1.log" && break; sleep 0.2; done
FP=sha256:$(openssl x509 -in "$E/seed/tls.crt" -outform der | sha256sum | cut -d' ' -f1)
expect "base restaurée au démarrage" "$(grep -c 'base restaurée depuis S3' "$E/pod1.log")" 1
expect "le jeton admin de l'amorçage vaut" "$(works as admin login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e)" accepté
as admin group create prod --description "marqueur-e2e-7f3a" --apply off >/dev/null 2>&1
expect "écriture acceptée" "$(as admin group ls -o json | grep -c marqueur-e2e-7f3a)" 1
G2=$(current)
expect "nouvelle génération au démarrage" "$([ "$G2" != "$G1" ] && echo oui)" oui
kill -TERM $P1
wait $P1
expect "SIGTERM : arrêt propre (code 0)" "$?" 0
expect "… après expédition de la fin du journal" "$(grep -c 'fin du journal expédiée' "$E/pod1.log")" 1

echo "── attaques : rien en clair dans le seau"
expect "aucun objet du seau ne contient la description" "$(grep -rl marqueur-e2e-7f3a "$E/s3" | wc -l)" 0
expect "aucun objet ne contient le nom du groupe d'audit en clair" "$(grep -rl 'group.created' "$E/s3" | wc -l)" 0

echo "── un autre pod reprend tout"
storage "$E/pod2" "$E/mk" "$E/sk" >"$E/pod2.toml"
"$B/raidee" server serve -c "$E/pod2.toml" >"$E/pod2.log" 2>&1 &
P2=$!
pids+=($P2)
for _ in $(seq 50); do grep -q "écoute" "$E/pod2.log" && break; sleep 0.2; done
expect "le groupe écrit par le pod précédent est là" "$(as admin group ls -o json | grep -c marqueur-e2e-7f3a)" 1
as admin group create staging --description "avant-kill" --apply off >/dev/null 2>&1
sleep 1.5
kill -9 $P2
wait $P2 2>/dev/null
expect "arrêt brutal (kill -9) après 1,5 s : CURRENT reste lisible" "$([ -n "$(current)" ] && echo oui)" oui

echo "── attaques et pannes au démarrage"
storage "$E/x1" "$E/other-mk" "$E/sk" >"$E/x1.toml"
before=$(current)
expect "autre clé maîtresse : refus de démarrer" "$(timeout 20 "$B/raidee" server serve -c "$E/x1.toml" >"$E/x1.log" 2>&1; echo $?)" 1
expect "… CURRENT inchangé" "$(current)" "$before"
storage "$E/x2" "$E/mk" "$E/bad-sk" >"$E/x2.toml"
expect "mauvais identifiants S3 : refus de démarrer (jamais de base neuve)" "$(timeout 20 "$B/raidee" server serve -c "$E/x2.toml" >"$E/x2.log" 2>&1; echo $?)" 1
expect "… aucune base créée localement" "$(test -e "$E/x2/raidee.db" && echo oui || echo non)" non
sed 's|^key_file = .*|key = "00"|' "$E/pod1.toml" >"$E/x3.toml"
expect "clé maîtresse en clair dans server.toml : refusée" "$(works "$B/raidee" server serve -c "$E/x3.toml")" refusé
sed '/^\[storage.encryption\]/,/^key_file/d' "$E/pod1.toml" >"$E/x4.toml"
expect "réplication sans chiffrement : refusée" "$(works "$B/raidee" server serve -c "$E/x4.toml")" refusé

echo "── perte ≤ interval_ms sur arrêt brutal, et deux serveurs sur un préfixe"
storage "$E/pod3" "$E/mk" "$E/sk" >"$E/pod3.toml"
"$B/raidee" server serve -c "$E/pod3.toml" >"$E/pod3.log" 2>&1 &
P3=$!
pids+=($P3)
for _ in $(seq 50); do grep -q "écoute" "$E/pod3.log" && break; sleep 0.2; done
expect "écrit 1,5 s avant le kill -9 : retrouvé" "$(as admin group ls -o json | grep -c avant-kill)" 1
sed "s|^listen = .*|listen = \"127.0.0.1:$((PORT + 2))\"|" "$E/pod3.toml" | sed "s|$E/pod3|$E/pod4|" >"$E/pod4.toml"
"$B/raidee" server serve -c "$E/pod4.toml" >"$E/pod4.log" 2>&1 &
P4=$!
pids+=($P4)
for _ in $(seq 100); do kill -0 $P3 2>/dev/null || break; sleep 0.2; done
wait $P3 2>/dev/null
expect "l'ancien serveur s'arrête quand un autre prend la main (code 75)" "$?" 75
expect "… en le disant" "$(grep -q 'un autre serveur écrit dans ce préfixe' "$E/pod3.log" && echo oui)" oui
kill -TERM $P4 && wait $P4 2>/dev/null

echo "── sauvegarde : restauration dans un dossier"
expect "replica status : générations listées" "$("$B/raidee" server db replica status -c "$E/pod1.toml" | grep -c '"current"')" 1
expect "replica restore --to : accepté" "$(works "$B/raidee" server db replica restore -c "$E/pod1.toml" --to "$E/backup")" accepté
expect "… la copie est chiffrée" "$(head -c 15 "$E/backup/raidee.db" | grep -ac 'SQLite format')" 0
expect "… et refusée si le dossier n'est pas vide" "$(works "$B/raidee" server db replica restore -c "$E/pod1.toml" --to "$E/backup")" refusé
expect "… et refusée sans la bonne clé" "$(works "$B/raidee" server db replica restore -c "$E/x1.toml" --to "$E/backup2")" refusé

echo
echo "replica : $pass réussis, $fail échoués"
[ $fail -eq 0 ] && rm -rf "$E"
[ $fail -eq 0 ]

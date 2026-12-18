#!/usr/bin/env bash
# Migration réelle d'une flotte v0.4.0 vers les signatures hybrides post-quantiques (ADR 0029) et
# l'échange de clés hybride (ADR 0028), sans Docker ni root : serveur et raidlets v0.4.0 (binaires
# publiés), puis remplacement des binaires dans l'ordre documenté. Cas nominaux ET cas d'attaque.
# Usage : nix develop -c env B=$PWD/target/nix/release tests/redteam/pq.sh
#         (OLD=<dossier des binaires v0.4.0> pour ne pas les télécharger)
set -uo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
B=${B:-$R/${CARGO_TARGET_DIR:-target}/release}
for b in raidee raidlet; do [ -x "$B/$b" ] || { echo "binaire absent : $B/$b" >&2; exit 2; }; done
E=$(mktemp -d /tmp/raidee-pq.XXXXXX)
PORT=${PORT:-18986}
if [ -z "${OLD:-}" ]; then
  OLD=$E/v040
  mkdir -p "$OLD"
  base=https://github.com/wcla44/raidee/releases/download/v0.4.0
  curl -sSfL -o "$OLD/SHA256SUMS" "$base/SHA256SUMS" || { echo "téléchargement de v0.4.0 impossible" >&2; exit 2; }
  for b in raidee raidlet; do
    curl -sSfL -o "$OLD/$b-x86_64-linux" "$base/$b-x86_64-linux" || exit 2
    (cd "$OLD" && grep " \*\?$b-x86_64-linux\$" SHA256SUMS | sha256sum -c --quiet) || { echo "$b : sha256 faux" >&2; exit 2; }
    mv "$OLD/$b-x86_64-linux" "$OLD/$b" && chmod +x "$OLD/$b"
  done
fi
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
as() { RAIDEE_CONFIG_DIR=$E/cli "$B/raidee" "$@"; }
old_as() { RAIDEE_CONFIG_DIR=$E/cli-old "$OLD/raidee" "$@"; }
hy() { case "$(tr -d '\n' <"$1" 2>/dev/null)" in hy1:*) echo hybride ;; "") echo absente ;; *) echo classique ;; esac; }
pubkey_of() { as raidlet ls -o json | python3 -c "import sys,json; k=[r['key'] for r in json.load(sys.stdin) if r['name']=='$1']; print({'hybrid':'hybride','ed25519':'classique'}[k[0]] if k else 'absent')"; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT
start_server() { "$1/raidee" server serve -c "$E/server.toml" >>"$E/server.log" 2>&1 & SRV=$!; pids+=($SRV); sleep 1.5; }
start_raidlet() { "$1/raidlet" serve -c "$E/$2/raidlet.toml" >>"$E/$2.log" 2>&1 & eval "R_$2=$!"; pids+=($!); sleep 2.5; }

echo "── flotte v0.4.0 (Ed25519, échange de clés classique)"
"$OLD/raidee" server init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/srv" -c "$E/server.toml" >"$E/init.txt" 2>&1
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
FP=$(grep -o "sha256:[0-9a-f]*" "$E/init.txt" | head -1)
expect "clé de signature du serveur v0.4.0 : classique" "$(hy "$E/srv/signing.key")" classique
start_server "$OLD"
old_as login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e >/dev/null
for r in r1 r2; do
  d=$E/$r
  mkdir -p "$d/state" && chmod 700 "$d/state"
  "$OLD/raidlet" install --preset node --join "$(old_as join-token create $r -q)" --name $r --no-service --dry-run -c "$d/raidlet.toml" 2>/dev/null |
    sed -n '/^\[raidlet\]/,/^# ---/p' | grep -v '^# ---' >"$d/raidlet.toml"
  sed -i "s|^state_dir = .*|state_dir = \"$d/state\"|" "$d/raidlet.toml"
  "$OLD/raidlet" join "$(old_as join-token create $r --auto-approve -q)" -c "$d/raidlet.toml" >/dev/null 2>&1
  start_raidlet "$OLD" $r
done
expect "mission sur r1 (v0.4.0)" "$(old_as run r1 -- 'echo v040' 2>/dev/null)" v040
kill $SRV; wait $SRV 2>/dev/null

echo "── 1. serveur à jour, avec allow_classical_tls (transition)"
sed -i "s|^listen = .*|&\nallow_classical_tls = true|" "$E/server.toml"
start_server "$B"
expect "clé du serveur complétée en hybride (même fichier)" "$(hy "$E/srv/signing.key")" hybride
expect "… et il le dit" "$(grep -c 'complétée en hybride' "$E/server.log")" 1
as login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e >/dev/null
sleep 3
expect "raidlet v0.4.0 toujours servi (moitié Ed25519, TLS classique)" "$(as run r2 -- 'echo old-ok' 2>/dev/null)" old-ok

echo "── 2. raidlet r1 à jour"
kill "$R_r1"; wait "$R_r1" 2>/dev/null
start_raidlet "$B" r1
expect "clé du raidlet complétée en hybride" "$(hy "$E/r1/state/raidlet.key")" hybride
expect "le serveur a enregistré sa clé hybride" "$(pubkey_of r1)" hybride
expect "… et l'a audité" "$(as audit -o json 2>/dev/null | grep -c raidlet.key_upgraded)" 1
expect "clé hybride du serveur adoptée par r1" "$(hy "$E/r1/state/server_signing_key")" hybride
expect "mission sur r1 (signatures hybrides, session, TLS hybride)" "$(as run r1 -- 'echo pq-ok' 2>/dev/null)" pq-ok
kill "$R_r1"; wait "$R_r1" 2>/dev/null
start_raidlet "$B" r1
expect "après redémarrage de r1 : même identité, accepté" "$(as run r1 -- 'echo again' 2>/dev/null)" again

echo "── 3. nouvel enrôlement : hybride d'emblée"
d=$E/r3
mkdir -p "$d/state" && chmod 700 "$d/state"
J=$(as join-token create r3 --auto-approve -q)
"$B/raidlet" install --preset node --join "$J" --name r3 --no-service --dry-run -c "$d/raidlet.toml" 2>/dev/null |
  sed -n '/^\[raidlet\]/,/^# ---/p' | grep -v '^# ---' >"$d/raidlet.toml"
sed -i "s|^state_dir = .*|state_dir = \"$d/state\"|" "$d/raidlet.toml"
"$B/raidlet" join "$J" -c "$d/raidlet.toml" >/dev/null 2>&1
expect "le jeton d'enrôlement porte la clé hybride du serveur" "$(grep -c '^server_signing_key = "hy1:' "$d/raidlet.toml")" 1
start_raidlet "$B" r3
expect "r3 : clé hybride enregistrée" "$(pubkey_of r3)" hybride
expect "mission sur r3" "$(as run r3 -- 'echo r3-ok' 2>/dev/null)" r3-ok

echo "── 4. fin de transition : allow_classical_tls retiré"
kill $SRV; wait $SRV 2>/dev/null
sed -i '/^allow_classical_tls/d' "$E/server.toml"
start_server "$B"
sleep 4
expect "raidlet v0.4.0 (échange classique) : refusé" "$(as run r2 -- 'echo no' >/dev/null 2>&1 && echo accepté || echo refusé)" refusé
expect "r1 à jour : reconnecté, servi" "$(as run r1 -- 'echo end' 2>/dev/null)" end

echo "── attaques"
# remettre une clé classique dans le fichier d'un raidlet dont la clé hybride est enregistrée
kill "$R_r1"; wait "$R_r1" 2>/dev/null
cp "$E/r1/state/raidlet.key" "$E/r1.key.bak"
python3 -c 'import base64,os; print(base64.b64encode(os.urandom(32)).decode())' >"$E/r1/state/raidlet.key"
start_raidlet "$B" r1
expect "autre clé (même nom) : refusée" "$(as run r1 -- 'echo x' >/dev/null 2>&1 && echo accepté || echo refusé)" refusé
kill "$R_r1"; wait "$R_r1" 2>/dev/null
# rétrograder vers la seule moitié Ed25519 d'une clé déjà enregistrée en hybride
python3 - "$E/r1.key.bak" "$E/r1/state/raidlet.key" <<'PY'
import base64, sys
raw = base64.b64decode(open(sys.argv[1]).read().strip()[4:])
open(sys.argv[2], "w").write(base64.b64encode(raw[:32]).decode())
PY
"$B/raidlet" serve -c "$E/r1/raidlet.toml" >"$E/r1-down.log" 2>&1 &
pids+=($!)
sleep 2.5
expect "clé rétrogradée (Ed25519 seule) : complétée par une NOUVELLE moitié ML-DSA, donc refusée" "$(as run r1 -- 'echo x' >/dev/null 2>&1 && echo accepté || echo refusé)" refusé
expect "… sans que le serveur remplace la clé enregistrée" "$(as audit -o json 2>/dev/null | grep -c raidlet.key_upgraded)" 1

echo "── clé de release"
as release keygen --out "$E/release.key" >/dev/null 2>&1
expect "raidee release keygen : clé hybride" "$(hy "$E/release.key")" hybride

echo
echo "pq : $pass réussis, $fail échoués  (journaux : $E)"
[ $fail -eq 0 ]

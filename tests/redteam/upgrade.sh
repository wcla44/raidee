#!/usr/bin/env bash
# Bout en bout des mises à jour signées (ADR 0016), sans root : une flotte « ancienne » (serveur,
# raidlet, raidee-executor, CLI) passe à la release construite et publiée ; puis les attaques.
# Trois binaires (ADR 0020) : raidee (CLI + `raidee server`), raidlet, raidee-executor.
# Usage : tests/redteam/upgrade.sh <dossier des binaires anciens> [<dossier des binaires neufs>]
#   (les deux jeux doivent annoncer des versions différentes, le neuf étant le plus récent)
set -uo pipefail
OLD=${1:?dossier des binaires anciens}
NEW=${2:-$(cd "$(dirname "$0")/../.." && pwd)/target/release}
E=$(mktemp -d /tmp/raidee-upgrade.XXXXXX)
PORT=${PORT:-18963}
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
ver() { "$1" --version 2>/dev/null | awk '{print $NF}'; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT
V_OLD=$(ver "$OLD/raidlet")
V_NEW=$(ver "$NEW/raidlet")
echo "flotte $V_OLD → release $V_NEW  ($E)"

# ── flotte « installée » : copies des anciens binaires ──────────────────────────────────────
mkdir -p "$E/bin"
cp "$OLD"/{raidee,raidlet,raidee-executor} "$E/bin/"
I=$E/bin
as() { RAIDEE_CONFIG_DIR=$E/cli "$I/raidee" "$@"; }
"$NEW/raidee" release keygen --out "$E/release.key" >"$E/release.pub" 2>/dev/null
"$NEW/raidee" release keygen --out "$E/evil.key" >"$E/evil.pub" 2>/dev/null
RK=$(cat "$E/release.pub")
"$I/raidee" server init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/srv" -c "$E/server.toml" >"$E/init.txt" 2>&1
sed -i "s|^\[server\]$|[server]\nrelease_key = \"$RK\"|" "$E/server.toml"
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
FP=$(grep -o "sha256:[0-9a-f]*" "$E/init.txt" | head -1)
"$I/raidee" server serve -c "$E/server.toml" >"$E/server.log" 2>&1 &
pids+=($!)
sleep 1
as login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e --release-key "$RK" >/dev/null
mkdir -p "$E/rl/state" && chmod 700 "$E/rl/state"
"$I/raidlet" install --preset node --join "$(as join-token create r1 -q)" --name r1 --no-service --dry-run -c "$E/rl/raidlet.toml" 2>/dev/null |
  sed -n '/^\[raidlet\]/,/^# ---/p' | grep -v '^# ---' >"$E/rl/raidlet.toml"
sed -i "s|^state_dir = .*|state_dir = \"$E/rl/state\"|; s|^\[raidlet\]$|[raidlet]\nrelease_key = \"$RK\"|" "$E/rl/raidlet.toml"
"$I/raidlet" join "$(as join-token create r1 --auto-approve -q)" -c "$E/rl/raidlet.toml" >/dev/null 2>&1
"$I/raidlet" serve -c "$E/rl/raidlet.toml" >"$E/rl.log" 2>&1 &
pids+=($!)
sleep 2

echo "━━ release : construction signée et publication"
expect "rien de publié : --check ne signale rien" "$(as upgrade --check -o json >/dev/null 2>&1; echo $?)" 0
"$NEW/raidee" release build --key "$E/release.key" --version "$V_NEW" --out "$E/rel" \
  raidlet="$NEW/raidlet" raidee-executor="$NEW/raidee-executor" raidee="$NEW/raidee" >/dev/null 2>&1
expect "construction refusée si un binaire n'annonce pas la version" \
  "$("$NEW/raidee" release build --key "$E/release.key" --version 9.9.9 --out "$E/bad" raidlet="$NEW/raidlet" >/dev/null 2>&1; echo $?)" 2
expect "publication" "$(as release publish "$E/rel" >/dev/null 2>&1; echo $?)" 0
as upgrade --check -o table 2>/dev/null | sed 's/^/    /'
expect "--check : mises à jour signalées (code 10)" "$(as upgrade --check -o json >/dev/null 2>&1; echo $?)" 10

echo "━━ application"
"$I/raidlet" upgrade --yes --no-restart --native-bin "$I/raidee-executor" -c "$E/rl/raidlet.toml" >/dev/null 2>&1
expect "raidlet mis à jour" "$(ver "$I/raidlet")" "$V_NEW"
expect "raidee-executor mis à jour avec lui" "$(ver "$I/raidee-executor")" "$V_NEW"
expect "ancien raidlet gardé pour retour arrière" "$(ver "$I/raidlet.previous")" "$V_OLD"
"$I/raidee" server upgrade --yes --no-restart -c "$E/server.toml" >/dev/null 2>&1
expect "raidee (server + CLI) mis à jour par raidee server upgrade" "$(ver "$I/raidee")" "$V_NEW"
expect "ancien raidee gardé pour retour arrière" "$(ver "$I/raidee.previous")" "$V_OLD"
expect "la CLI, même binaire, n'a plus rien à faire" "$(as upgrade --yes >/dev/null 2>&1; echo $?)" 0
expect "… et reste à la nouvelle version" "$(ver "$I/raidee")" "$V_NEW"
expect "deuxième passage : rien à faire" "$("$I/raidlet" upgrade --check --native-bin "$I/raidee-executor" -c "$E/rl/raidlet.toml" >/dev/null 2>&1; echo $?)" 0

echo "━━ attaques : refusées et sans effet"
cp "$OLD/raidlet" "$I/raidlet"
# 1. release signée par une autre clé (un serveur compromis, un tiers) : publication refusée
"$NEW/raidee" release build --key "$E/evil.key" --version 99.0.0 --out "$E/evil" raidlet="$NEW/raidlet" >/dev/null 2>&1 ||
  { mkdir -p "$E/evil"; }
python3 - "$E" "$NEW/raidlet" <<'PY'
import sys, json, hashlib, shutil, os
E, b = sys.argv[1], sys.argv[2]
# manifeste « 99.0.0 » signé par la mauvaise clé : on recycle la signature de la vraie release
m = json.load(open(f"{E}/rel/manifest.json")); m["version"] = "99.0.0"
os.makedirs(f"{E}/forged", exist_ok=True)
for n in m["artifacts"]: shutil.copy(f"{E}/rel/{n}", f"{E}/forged/{n}")
json.dump(m, open(f"{E}/forged/manifest.json", "w"))
# binaire substitué sous un manifeste intact
os.makedirs(f"{E}/swap", exist_ok=True)
m = json.load(open(f"{E}/rel/manifest.json"))
for n in m["artifacts"]: shutil.copy(f"{E}/rel/{n}", f"{E}/swap/{n}")
open(f"{E}/swap/raidlet-x86_64-linux", "ab").write(b"\0porte-derobee")
shutil.copy(f"{E}/rel/manifest.json", f"{E}/swap/manifest.json")
PY
expect "manifeste modifié (signature invalide) : publication refusée" "$(as release publish "$E/forged" >/dev/null 2>&1 && echo acceptée || echo refusée)" refusée
expect "binaire substitué sous un manifeste intact : publication refusée" "$(as release publish "$E/swap" >/dev/null 2>&1 && echo acceptée || echo refusée)" refusée
# 2. le serveur sert quand même un faux manifeste (serveur compromis) : le raidlet refuse
cp "$E/forged/manifest.json" "$E/srv/updates/manifest.json"
"$I/raidlet" upgrade --yes --no-restart --native-bin /nonexistent -c "$E/rl/raidlet.toml" >/dev/null 2>&1
expect "serveur compromis, faux manifeste : le raidlet refuse" "$(ver "$I/raidlet")" "$V_OLD"
as upgrade --yes >/dev/null 2>&1 || true
expect "… et la CLI aussi" "$(ver "$I/raidee")" "$V_NEW"
cp "$E/rel/manifest.json" "$E/srv/updates/manifest.json"
# 3. serveur compromis qui sert un binaire substitué : contrôle sha256
cp "$E/swap/raidlet-x86_64-linux" "$E/srv/updates/raidlet-x86_64-linux"
"$I/raidlet" upgrade --yes --no-restart --native-bin /nonexistent -c "$E/rl/raidlet.toml" >/dev/null 2>&1
expect "binaire substitué côté serveur : le raidlet refuse" "$(ver "$I/raidlet")" "$V_OLD"
cp "$E/rel/raidlet-x86_64-linux" "$E/srv/updates/raidlet-x86_64-linux"
# 4. raidlet sans clé de release épinglée : refus
sed -i '/^release_key = /d' "$E/rl/raidlet.toml"
"$I/raidlet" upgrade --yes --no-restart --native-bin /nonexistent -c "$E/rl/raidlet.toml" >/dev/null 2>&1
expect "pas de clé épinglée : refus (fail-closed)" "$(ver "$I/raidlet")" "$V_OLD"
# 5. retour en arrière : republier l'ancienne version est refusé
"$NEW/raidee" release build --key "$E/release.key" --version "$V_OLD" --out "$E/old" raidlet="$OLD/raidlet" >/dev/null 2>&1
expect "publication d'une version plus ancienne : refusée" "$(as release publish "$E/old" >/dev/null 2>&1 && echo acceptée || echo refusée)" refusée
expect "audit du serveur intact" "$(as audit --verify >/dev/null 2>&1 && echo oui || echo non)" oui

echo
echo "upgrade : $pass réussis, $fail échoués  (journaux : $E)"
[ "$fail" -eq 0 ]

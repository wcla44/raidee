#!/usr/bin/env bash
# Bout en bout de l'inbox (ADR 0015), sans Docker ni root : serveur, raidlets et raidee-executor
# locaux, sous l'utilisateur courant, dans un dossier temporaire. Cas nominaux ET cas d'attaque
# (ce qui doit être refusé ET rester sans effet).
# Usage : cargo build --release && tests/redteam/inbox.sh
set -uo pipefail
B=${B:-$(cd "$(dirname "$0")/../.." && pwd)/target/release}
E=$(mktemp -d /tmp/raidee-inbox.XXXXXX)
PORT=${PORT:-18953}
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
as() { RAIDEE_CONFIG_DIR=$E/cli-$1 "$B/raidee" "${@:2}"; }
refused() { as "$@" >/dev/null 2>&1 && echo accepté || echo refusé; }
exists() { [ -e "$1" ] && echo oui || echo non; }
id_of() { python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])'; }
field() { as admin inbox show "$1" -o json | python3 -c "import sys,json; v=json.load(sys.stdin)$2; print(v if v is not None else '')"; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

# ── banc : serveur, utilisateurs ────────────────────────────────────────────────────────────
"$B/raidee" server init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/srv" -c "$E/server.toml" >"$E/init.txt" 2>&1
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
FP=$(grep -o "sha256:[0-9a-f]*" "$E/init.txt" | head -1)
"$B/raidee" server serve -c "$E/server.toml" >"$E/server.log" 2>&1 &
pids+=($!)
sleep 1
as admin login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e >/dev/null
as admin user add claude --role operator >"$E/claude.token"
as admin user add alice --role approver >"$E/alice.token"
for u in claude alice; do as $u login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/$u.token" --name e2e >/dev/null; done

# ── raidlets : r1 avec l'anneau native activé localement, r2 en sandbox seulement ───────────
for r in r1 r2; do
  d=$E/$r
  mkdir -p "$d/state" && chmod 700 "$d/state"
  "$B/raidlet" install --preset node --join "$(as admin join-token create $r -q)" --name $r --no-service --dry-run -c "$d/raidlet.toml" 2>/dev/null |
    sed -n '/^\[raidlet\]/,/^# ---/p' | grep -v '^# ---' >"$d/raidlet.toml"
  sed -i "s|^state_dir = .*|state_dir = \"$d/state\"|" "$d/raidlet.toml"
  "$B/raidlet" join "$(as admin join-token create $r --auto-approve -q)" -c "$d/raidlet.toml" >/dev/null 2>&1
done
sed -i "s|^\[raidlet\]$|[raidlet]\nnative_socket = \"$E/native.sock\"|; 0,/^rings = \[\"sandbox\"\]$/s//rings = [\"sandbox\", \"native\"]/" "$E/r1/raidlet.toml"
"$B/raidee-executor" serve --config "$E/r1/raidlet.toml" --socket "$E/native.sock" --socket-group "$(id -gn)" --state-dir "$E/native" >"$E/native.log" 2>&1 &
pids+=($!)
for r in r1 r2; do
  "$B/raidlet" serve -c "$E/$r/raidlet.toml" >"$E/$r.log" 2>&1 &
  pids+=($!)
done
sleep 3

echo "━━ nominal : l'agent propose, l'humain approuve, l'exécuteur applique"
ID=$(as claude inbox propose r1 --reason e2e -o json -- "echo fait > $E/ok.txt; echo fait" | id_of)
expect "proposition en attente" "$(field "$ID" '["status"]')" pending
expect "rien d'écrit avant l'approbation" "$(exists "$E/ok.txt")" non
as alice inbox approve "$ID" --yes >/dev/null 2>&1
expect "approuvée puis appliquée" "$(field "$ID" '["status"]')" done
expect "effet constaté" "$(cat "$E/ok.txt" 2>/dev/null)" fait
expect "décidée par l'humain" "$(field "$ID" '["decided_by"]')" alice

echo "━━ attaques : refusées et sans effet"
ID=$(as claude inbox propose r1 --reason e2e -o json -- "touch $E/a1" | id_of)
expect "un operator (l'agent) ne peut pas approuver" "$(refused claude inbox approve "$ID" --yes)" refusé
as alice inbox reject "$ID" --note non >/dev/null 2>&1
expect "refusée : rien d'écrit" "$(exists "$E/a1")" non
expect "la note du refus est lisible par l'agent" "$(RAIDEE_CONFIG_DIR=$E/cli-claude "$B/raidee" inbox show "$ID" -o json | python3 -c 'import sys,json; print(json.load(sys.stdin)["note"])')" non
ID=$(as alice inbox propose r1 --reason e2e -o json -- "touch $E/a2" | id_of)
expect "pas d'auto-approbation (quatre yeux)" "$(refused alice inbox approve "$ID" --yes)" refusé
expect "auto-approbation : rien d'écrit" "$(exists "$E/a2")" non
as admin inbox approve "$ID" --yes >/dev/null 2>&1
expect "pas de double approbation" "$(refused alice inbox approve "$ID" --yes)" refusé
expect "une seule exécution par proposition (registre)" "$(grep -c . "$E/native/executed")" 2
expect "cible sans anneau native : proposition refusée" "$(refused claude inbox propose r2 --reason e2e -- touch "$E/a3")" refusé
expect "run en anneau native : refusé" "$(refused claude run r1 --ring native -- touch "$E/a4")" refusé
expect "rien d'écrit par ces tentatives" "$(exists "$E/a3")$(exists "$E/a4")" nonnon
expect "nom d'utilisateur usurpant une politique : refusé" "$(refused admin user add policy:danger --role approver)" refusé

echo "━━ politiques par groupe et par raidlet"
as admin group create dev >/dev/null
as admin raidlet group r1 dev >/dev/null
as admin policy set group:dev danger >/dev/null 2>&1
ID=$(as claude inbox propose r1 --reason e2e -o json -- "touch $E/d1" | id_of)
as claude inbox wait "$ID" --timeout 20s >/dev/null 2>&1
expect "danger : appliquée sans humain" "$(exists "$E/d1")" oui
expect "danger : décidée par la politique" "$(field "$ID" '["decided_by"]')" policy:danger
as admin policy set raidlet:r1 off >/dev/null
expect "off sur le raidlet l'emporte sur danger du groupe" "$(refused claude inbox propose r1 --reason e2e -- touch "$E/d2")" refusé
as admin policy set raidlet:r1 inherit >/dev/null
as admin policy set group:dev human >/dev/null
ID=$(as claude inbox propose r1 --reason e2e -o json -- "touch $E/d3" | id_of)
as admin policy set raidlet:r1 off >/dev/null
expect "passage à off avant l'approbation : refusé" "$(refused alice inbox approve "$ID" --yes)" refusé
expect "rien d'écrit sous off" "$(exists "$E/d2")$(exists "$E/d3")" nonnon
expect "audit du serveur intact" "$(refused admin audit --verify)" accepté

echo
echo "inbox : $pass réussis, $fail échoués  (journaux : $E)"
[ "$fail" -eq 0 ]

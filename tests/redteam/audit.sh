#!/usr/bin/env bash
# Bout en bout de la traçabilité (ADR 0019), sans Docker ni root : un raidee-server et un raidlet
# locaux dans un dossier temporaire. Ce qui doit être gardé, et ce qui doit être refusé ET tracé.
# Usage : cargo build --release && tests/redteam/audit.sh
set -uo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
# le shell nix construit dans target/nix (CARGO_TARGET_DIR)
B=${B:-$R/${CARGO_TARGET_DIR:-target}/release}
for b in raidee raidee-server raidlet; do
  # sans binaire, tous les cas « refusé » passeraient pour de faux succès
  [ -x "$B/$b" ] || { echo "binaire absent : $B/$b (cargo build --release)" >&2; exit 2; }
done
E=$(mktemp -d /tmp/raidee-audit.XXXXXX)
PORT=${PORT:-18955}
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
as() { RAIDEE_CONFIG_DIR=$E/cli-$1 "$B/raidee" "${@:2}"; }
works() { "$@" >/dev/null 2>&1 && echo accepté || echo refusé; }
py() { python3 -c "$1"; }
audit_json() { as admin audit -o json --limit 1000 2>/dev/null || as admin audit -o json 2>/dev/null; }
count() { audit_json | py "import sys,json; print(sum(1 for e in json.load(sys.stdin) if e['event']=='$1'))"; }
history() { curl -sk -H "authorization: Bearer $(cat "$E/$1.token")" "https://127.0.0.1:$PORT/api/v1/events/history?limit=1000"; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

# ── banc : serveur, utilisateurs, un raidlet ────────────────────────────────────────────────
"$B/raidee-server" init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/srv" -c "$E/server.toml" >"$E/init.txt" 2>&1
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
FP=$(grep -o "sha256:[0-9a-f]*" "$E/init.txt" | head -1)
"$B/raidee-server" serve -c "$E/server.toml" >"$E/server.log" 2>&1 &
pids+=($!)
sleep 1
as admin login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e >/dev/null
as admin user add claude --role operator >"$E/claude.token"
as admin user add alice --role viewer >"$E/alice.token"
for u in claude alice; do as $u login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/$u.token" --name e2e >/dev/null; done
d=$E/r1
mkdir -p "$d/state" && chmod 700 "$d/state"
"$B/raidlet" install --preset node --join "$(as admin join-token create r1 -q)" --name r1 --no-service --dry-run -c "$d/raidlet.toml" 2>/dev/null |
  sed -n '/^\[raidlet\]/,/^# ---/p' | grep -v '^# ---' >"$d/raidlet.toml"
sed -i "s|^state_dir = .*|state_dir = \"$d/state\"|" "$d/raidlet.toml"
"$B/raidlet" join "$(as admin join-token create r1 --auto-approve -q)" -c "$d/raidlet.toml" >/dev/null 2>&1
"$B/raidlet" serve -c "$d/raidlet.toml" >"$E/r1.log" 2>&1 &
RPID=$!
pids+=($RPID)
sleep 3

echo "── sortie des missions"
expect "la mission s'exécute" "$(as claude run r1 -- 'echo trace-stdout-42; echo trace-stderr-42 >&2' 2>/dev/null)" trace-stdout-42
# `raidee run` affiche la sortie brute : l'id de la mission se lit dans l'audit
MID=$(audit_json | py "import sys,json; print([e['detail']['mission'] for e in json.load(sys.stdin) if e['event']=='mission.result' and e['principal']=='claude'][-1])")
expect "la mission a un id" "$([ -n "$MID" ] && echo oui)" oui
expect "l'admin relit la sortie standard" "$(as admin mission "$MID" -o table 2>/dev/null)" trace-stdout-42
expect "… et la sortie d'erreur" "$(as admin mission "$MID" -o json | py 'import sys,json; print(json.load(sys.stdin)["stderr"].strip())')" trace-stderr-42
expect "l'auteur relit sa propre mission" "$(works as claude mission "$MID")" accepté
SHA_AUDIT=$(audit_json | py "import sys,json; print([e['detail']['stdout_sha256'] for e in json.load(sys.stdin) if e['event']=='mission.result' and e['detail'].get('mission')=='$MID'][0])")
SHA_STORED=$(as admin mission "$MID" -o json | py 'import sys,json,hashlib; print(hashlib.sha256(json.load(sys.stdin)["stdout"].encode()).hexdigest())')
expect "la sortie stockée correspond à l'empreinte de l'audit" "$SHA_STORED" "$SHA_AUDIT"
expect "chaque relecture est auditée (4 lectures)" "$(count mission.output_read)" 4

echo "── refus : tracés, sans effet"
D0=$(count access.denied)
expect "un viewer ne relit pas la mission d'un autre" "$(works as alice mission "$MID")" refusé
expect "un viewer ne crée pas d'utilisateur" "$(works as alice user add mallory --role admin)" refusé
expect "… et mallory n'existe pas" "$(as admin user ls -o json | grep -c mallory)" 0
expect "les deux refus sont audités" "$(($(count access.denied) - D0))" 2
WHAT=$(audit_json | py "import sys,json; print(' '.join(sorted(e['detail']['action'] for e in json.load(sys.stdin) if e['event']=='access.denied' and e['principal']=='alice')))")
expect "… avec l'action tentée" "$WHAT" "mission_output user_add"
N0=$(audit_json | py 'import sys,json; print(len(json.load(sys.stdin)))')
for _ in 1 2 3; do curl -sk -o /dev/null -H "authorization: Bearer raidee_faux" "https://127.0.0.1:$PORT/api/v1/users"; done
N1=$(audit_json | py 'import sys,json; print(len(json.load(sys.stdin)))')
expect "un jeton inconnu ne peut pas remplir l'audit" "$N1" "$N0"

echo "── historique du fil (tout utilisateur authentifié)"
LONG=$(printf 'echo %0300d' 0)
as claude run r1 -- "$LONG" >/dev/null 2>&1
H=$(history alice)
expect "l'historique contient la mission" "$(echo "$H" | py "import sys,json; print(any(e.get('mission')=='$MID' and e['type']=='mission.result' for e in json.load(sys.stdin)))")" True
expect "scripts tronqués à 200 caractères" "$(echo "$H" | py 'import sys,json; print(max(len(e.get("script","")) for e in json.load(sys.stdin)))')" 200
KINDS=$(echo "$H" | py 'import sys,json; print(" ".join(sorted({e["type"] for e in json.load(sys.stdin)})))')
expect "ni utilisateurs, ni jetons, ni refus dans l'historique" "$(echo "$KINDS" | grep -cE 'user\.|token\.|access\.|join_token')" 0
expect "aucune sortie de commande dans l'historique" "$(echo "$H" | py 'import sys,json; print(sum(1 for e in json.load(sys.stdin) if "stdout" in e or "stderr" in e))')" 0
expect "sans jeton : refusé" "$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:$PORT/api/v1/events/history")" 401
expect "le script complet reste dans l'audit (admin)" "$(audit_json | py 'import sys,json; print(max(len(e["detail"].get("script","")) for e in json.load(sys.stdin) if e["event"]=="mission.sent"))')" 305

echo "── raidlets"
kill "$RPID" 2>/dev/null
sleep 2
expect "déconnexion du raidlet auditée" "$(count raidlet.disconnected)" 1

echo "── intégrité"
expect "chaîne d'audit intacte" "$(works "$B/raidee-server" admin audit-verify -c "$E/server.toml")" accepté

echo
echo "$pass ok, $fail en échec"
[ "$fail" -eq 0 ]

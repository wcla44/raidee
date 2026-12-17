#!/usr/bin/env bash
# Bout en bout des jetons multiples (ADR 0018), sans Docker ni root : un raidee-server local dans un
# dossier temporaire. Cas nominaux ET cas d'attaque (ce qui doit être refusé ET rester sans effet).
# Usage : cargo build --release && tests/redteam/tokens.sh
set -uo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
# le shell nix construit dans target/nix (CARGO_TARGET_DIR)
B=${B:-$R/${CARGO_TARGET_DIR:-target}/release}
for b in raidee raidee-server; do
  # sans binaire, tous les cas « refusé » passeraient pour de faux succès
  [ -x "$B/$b" ] || { echo "binaire absent : $B/$b (cargo build --release)" >&2; exit 2; }
done
E=$(mktemp -d /tmp/raidee-tokens.XXXXXX)
PORT=${PORT:-18954}
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
as() { RAIDEE_CONFIG_DIR=$E/cli-$1 "$B/raidee" "${@:2}"; }
# appel avec un jeton explicite (sans contexte enregistré pour lui)
with() { RAIDEE_CONFIG_DIR=$E/cli-$1 RAIDEE_TOKEN=$2 "$B/raidee" "${@:3}"; }
works() { "$@" >/dev/null 2>&1 && echo accepté || echo refusé; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

"$B/raidee-server" init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/srv" -c "$E/server.toml" >"$E/init.txt" 2>&1
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
FP=$(grep -o "sha256:[0-9a-f]*" "$E/init.txt" | head -1)
"$B/raidee-server" serve -c "$E/server.toml" >"$E/server.log" 2>&1 &
pids+=($!)
sleep 1
as admin login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e >/dev/null
as admin user add alice --role viewer >"$E/alice.token"
as admin user add bob --role viewer >"$E/bob.token"
for u in alice bob; do as $u login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/$u.token" --name e2e >/dev/null; done
ids() { as "$1" token ls -o json | python3 -c 'import sys,json; print(" ".join(t["id"] for t in json.load(sys.stdin)))'; }

echo "── plusieurs jetons"
as alice token create --label laptop >"$E/alice2.token" 2>/dev/null
expect "un viewer crée un jeton de plus" "$(wc -c <"$E/alice2.token" | tr -d ' ' | awk '$1>20{print "oui"}')" oui
expect "le nouveau jeton authentifie" "$(works with alice "$(cat "$E/alice2.token")" targets)" accepté
expect "l'ancien aussi" "$(works with alice "$(cat "$E/alice.token")" targets)" accepté
expect "deux jetons listés" "$(ids alice | wc -w | tr -d ' ')" 2
expect "la liste ne montre aucune valeur de jeton" "$(as alice token ls -o json | grep -c raidee_)" 0

echo "── rotation"
as alice token rotate >/dev/null 2>&1
expect "après rotation, l'ancien jeton du contexte est refusé" "$(works with alice "$(cat "$E/alice.token")" targets)" refusé
expect "le contexte a reçu le nouveau jeton" "$(works as alice targets)" accepté
expect "le jeton « laptop » n'est pas touché" "$(works with alice "$(cat "$E/alice2.token")" targets)" accepté

echo "── révocation"
LAPTOP=$(as alice token ls -o json | python3 -c 'import sys,json; print([t["id"] for t in json.load(sys.stdin) if t["label"]=="laptop"][0])')
as alice token revoke "$LAPTOP" >/dev/null 2>&1
expect "jeton révoqué : refusé aussitôt" "$(works with alice "$(cat "$E/alice2.token")" targets)" refusé
expect "révoquer deux fois : refusé" "$(works as alice token revoke "$LAPTOP")" refusé

echo "── attaques : les jetons d'un autre"
A_ID=$(ids alice)
expect "bob ne révoque pas un jeton d'alice" "$(works as bob token revoke "$A_ID")" refusé
expect "… et le jeton d'alice vaut toujours" "$(works as alice targets)" accepté
expect "bob ne voit pas les jetons d'alice" "$(ids bob | grep -c "$A_ID")" 0
expect "étiquette avec saut de ligne : refusée" "$(works as bob token create --label $'a\nb')" refusé
for i in $(seq 2 16); do as bob token create --label "t$i" >/dev/null 2>&1; done
expect "17e jeton : refusé (maximum 16)" "$(works as bob token create --label de-trop)" refusé
expect "un jeton inconnu ne crée rien" "$(works with bob raidee_faux token create)" refusé

echo "── administration locale"
"$B/raidee-server" admin user-token alice --label perdu -c "$E/server.toml" >"$E/alice3.token" 2>/dev/null
expect "l'admin local émet un jeton de plus" "$(works with alice "$(cat "$E/alice3.token")" targets)" accepté
expect "… sans révoquer les autres" "$(works as alice targets)" accepté
"$B/raidee-server" admin user-token alice --label neuf --replace -c "$E/server.toml" >"$E/alice4.token" 2>/dev/null
expect "--replace révoque tous les autres" "$(works as alice targets)" refusé
expect "… et garde le nouveau" "$(works with alice "$(cat "$E/alice4.token")" targets)" accepté

echo "── audit"
EV=$(as admin audit -o json 2>/dev/null | python3 -c 'import sys,json; print(" ".join(sorted({e["event"] for e in json.load(sys.stdin) if e["event"].startswith("token.")})))')
expect "création, rotation, révocation auditées" "$EV" "token.created token.revoked token.rotated"
expect "aucune valeur de jeton dans l'audit" "$(as admin audit -o json 2>/dev/null | grep -c raidee_)" 0
expect "chaîne d'audit intacte" "$(works "$B/raidee-server" admin audit-verify -c "$E/server.toml")" accepté

echo
echo "$pass ok, $fail en échec"
[ "$fail" -eq 0 ]

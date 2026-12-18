#!/usr/bin/env bash
# Bout en bout des groupes et de l'inventaire déclaratif (ADR 0021), sans Docker ni root : un
# `raidee server` local et des raidlets qui s'enrôlent (sans servir). Cas nominaux ET cas
# d'attaque (ce qui doit être refusé ET rester sans effet).
# Usage : cargo build --release && tests/redteam/groups.sh
set -uo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
# le shell nix construit dans target/nix (CARGO_TARGET_DIR)
B=${B:-$R/${CARGO_TARGET_DIR:-target}/release}
for b in raidee raidlet; do
  # sans binaire, tous les cas « refusé » passeraient pour de faux succès
  [ -x "$B/$b" ] || { echo "binaire absent : $B/$b (cargo build --release)" >&2; exit 2; }
done
E=$(mktemp -d /tmp/raidee-groups.XXXXXX)
PORT=${PORT:-18955}
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
as() { RAIDEE_CONFIG_DIR=$E/cli-$1 "$B/raidee" "${@:2}"; }
works() { "$@" >/dev/null 2>&1 && echo accepté || echo refusé; }
code() { "$@" >/dev/null 2>&1; echo $?; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

"$B/raidee" server init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/srv" -c "$E/server.toml" >"$E/init.txt" 2>&1
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
FP=$(grep -o "sha256:[0-9a-f]*" "$E/init.txt" | head -1)
"$B/raidee" server serve -c "$E/server.toml" >"$E/server.log" 2>&1 &
pids+=($!)
sleep 1
as admin login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e >/dev/null
as admin user add alice --role approver >"$E/alice.token"
as alice login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/alice.token" --name e2e >/dev/null

# groupe d'un raidlet, vu par le serveur (vide s'il n'est pas enrôlé)
group_of() { as admin raidlet ls -o json | python3 -c "import sys,json; print(''.join(r['group'] for r in json.load(sys.stdin) if r['name']=='$1'))"; }
enrolled() { as admin raidlet ls -o json | python3 -c "import sys,json; print('oui' if any(r['name']=='$1' for r in json.load(sys.stdin)) else 'non')"; }
groups() { as admin group ls -o json | python3 -c 'import sys,json; print(" ".join(g["name"] for g in json.load(sys.stdin)["groups"]))'; }
effective() { as admin group ls -o json | python3 -c "import sys,json; print(''.join(g['effective'] for g in json.load(sys.stdin)['groups'] if g['name']=='$1'))"; }
# prépare la configuration d'un raidlet (nouvelle clé à chaque appel : dossier d'état neuf)
mk() {
  local d=$E/$1-$2
  mkdir -p "$d/state" && chmod 700 "$d/state"
  "$B/raidlet" install --preset node --join "$(as admin join-token create "$1" -q)" --name "$1" --no-service --dry-run -c "$d/raidlet.toml" 2>/dev/null |
    sed -n '/^\[raidlet\]/,/^# ---/p' | grep -v '^# ---' >"$d/raidlet.toml"
  sed -i "s|^state_dir = .*|state_dir = \"$d/state\"|" "$d/raidlet.toml"
  echo "$d/raidlet.toml"
}
join() { "$B/raidlet" join "$2" -c "$1" >/dev/null 2>&1; }

cat >"$E/inv.toml" <<'EOF'
[groups.prod]
description = "Production"
apply = "human"

[groups.dev]
description = "Dev"
apply = "danger"

[raidlets.web1]
group = "prod"

[raidlets.app7]
group = "dev"
apply = "off"
EOF

echo "── inventaire : export, diff, apply"
expect "l'export d'un serveur neuf contient default" "$(as admin inventory export | grep -c '^\[groups.default\]')" 1
expect "export : TOML même hors terminal" "$(as admin inventory export | tail -n +1 | grep -c '^{')" 0
expect "diff : dérive signalée (code 10)" "$(code as admin inventory diff -f "$E/inv.toml")" 10
expect "diff : rien n'a été créé" "$(groups)" default
expect "apply : accepté" "$(works as admin inventory apply -f "$E/inv.toml")" accepté
expect "groupes créés" "$(groups)" "default dev prod"
expect "politique du groupe dev" "$(effective dev)" danger
expect "ré-appliquer ne change rien (diff à 0)" "$(code as admin inventory diff -f "$E/inv.toml")" 0
as admin inventory export >"$E/export.toml"
expect "l'export ré-appliqué avec --prune ne change rien" "$(code as admin inventory diff -f "$E/export.toml" --prune)" 0
expect "entrée standard (-f -)" "$(as admin inventory diff -f - <"$E/inv.toml" >/dev/null 2>&1; echo $?)" 0

echo "── attaques : inventaire"
printf '[groups.evil]\napply = "danger"\n' >"$E/evil.toml"
expect "un approver n'applique pas d'inventaire" "$(works as alice inventory apply -f "$E/evil.toml")" refusé
expect "… sans effet" "$(groups)" "default dev prod"
printf '[groups.evil]\napply = "danger"\n[groups.prod]\naply = "off"\n' >"$E/typo.toml"
expect "champ inconnu (faute de frappe) : tout le fichier est refusé" "$(works as admin inventory apply -f "$E/typo.toml")" refusé
printf '[groups.evil]\napply = "danger"\n[groups.prod]\napply = "yolo"\n' >"$E/mode.toml"
expect "mode inconnu : refusé" "$(works as admin inventory apply -f "$E/mode.toml")" refusé
printf '[groups.evil]\napply = "danger"\n[raidlets.x]\ngroup = "nulle-part"\n' >"$E/dangling.toml"
expect "raidlet dans un groupe inexistant : refusé" "$(works as admin inventory apply -f "$E/dangling.toml")" refusé
printf '[groups.evil]\napply = "danger"\n[raidlets."a:b"]\ngroup = "evil"\n' >"$E/name.toml"
expect "nom piégé : refusé" "$(works as admin inventory apply -f "$E/name.toml")" refusé
expect "aucun effet partiel (pas de groupe evil)" "$(groups)" "default dev prod"
printf 'pas du toml = = \n' >"$E/broken.toml"
expect "TOML invalide : refusé" "$(works as admin inventory apply -f "$E/broken.toml")" refusé

echo "── enrôlement : le raidlet atterrit au bon endroit"
C=$(mk web1 a)
join "$C" "$(as admin join-token create web1 --auto-approve -q)"
expect "déclaré dans l'inventaire : atterrit dans son groupe (prod)" "$(group_of web1)" prod
C=$(mk api1 a)
join "$C" "$(as admin join-token create api1 --auto-approve --group dev -q)"
expect "non déclaré, jeton --group dev : atterrit dans dev" "$(group_of api1)" dev
C=$(mk misc1 a)
join "$C" "$(as admin join-token create misc1 --auto-approve -q)"
expect "ni déclaré ni groupe dans le jeton : default" "$(group_of misc1)" default
C=$(mk web1 b)
join "$C" "$(as admin join-token create web1 --auto-approve -q)"
expect "ré-enrôlement (nouvelle clé) : le groupe est gardé" "$(group_of web1)" prod

echo "── attaques : enrôlement"
expect "jeton vers un groupe inexistant : refusé" "$(works as admin join-token create z1 --group nulle-part)" refusé
expect "jeton --group dev pour un raidlet que l'inventaire met en prod : refusé" "$(works as admin join-token create web1 --group dev)" refusé
C=$(mk db1 a)
T=$(as admin join-token create db1 --auto-approve --group dev -q)
as admin raidlet group db1 prod >/dev/null 2>&1
join "$C" "$T"
expect "jeton dev, placement prod posé après : enrôlement refusé" "$(enrolled db1)" non
as admin raidlet group db1 dev >/dev/null 2>&1
join "$C" "$T"
expect "… le jeton n'était pas consommé : accepté une fois corrigé" "$(group_of db1)" dev
expect "un approver ne crée pas de jeton vers un groupe" "$(works as alice join-token create z2 --group dev)" refusé

echo "── groupes à la main"
expect "un approver ne crée pas de groupe" "$(works as alice group create staging)" refusé
expect "un approver ne passe pas un groupe en danger" "$(works as alice group set prod --apply danger)" refusé
expect "… sans effet" "$(effective prod)" human
expect "un approver ne déplace pas un raidlet" "$(works as alice raidlet group web1 dev)" refusé
expect "… sans effet" "$(group_of web1)" prod
expect "politique sur un groupe inexistant : refusée" "$(works as admin policy set group:nulle-part danger)" refusé
expect "default ne se supprime pas" "$(works as admin group rm default)" refusé
expect "un groupe avec des membres ne se supprime pas" "$(works as admin group rm prod)" refusé
expect "description avec saut de ligne : refusée" "$(works as admin group create bad --description $'a\nb')" refusé
as admin group create staging --description "Staging" --apply off >/dev/null 2>&1
expect "création avec politique" "$(effective staging)" off
as admin group set staging --apply inherit >/dev/null 2>&1
expect "inherit : retour au défaut" "$(effective staging)" human
expect "placement d'avance (pas encore enrôlé)" "$(works as admin raidlet group future1 staging)" accepté
expect "… alors staging n'est plus vide" "$(works as admin group rm staging)" refusé
as admin raidlet group future1 default >/dev/null 2>&1
expect "vidé : supprimé" "$(works as admin group rm staging)" accepté

echo "── prune"
printf '[groups.prod]\napply = "human"\n[raidlets.web1]\ngroup = "prod"\n' >"$E/prod-only.toml"
expect "prune avec un raidlet hors fichier dans dev : appliqué" "$(works as admin inventory apply -f "$E/prod-only.toml" --prune)" accepté
expect "dev supprimé, default et prod restent" "$(groups)" "default prod"
expect "les raidlets non déclarés reviennent dans default" "$(group_of api1)$(group_of db1)" defaultdefault

echo "── audit"
EV=$(as admin audit -o json 2>/dev/null | python3 -c 'import sys,json; print(" ".join(sorted({e["event"] for e in json.load(sys.stdin) if e["event"].split(".")[0] in ("group","inventory")})))')
expect "groupes et inventaires audités" "$EV" "group.created group.deleted inventory.applied"
expect "chaque application effective auditée avec le sha256 de l'inventaire (apply, prune)" "$(as admin audit -o json 2>/dev/null | python3 -c 'import sys,json; print(sum(1 for e in json.load(sys.stdin) if e["event"]=="inventory.applied" and len(e["detail"]["inventory_sha256"])==64))')" 2
expect "enrôlement audité avec son groupe" "$(as admin audit -o json 2>/dev/null | python3 -c 'import sys,json; print(sum(1 for e in json.load(sys.stdin) if e["event"]=="raidlet.enrolled" and "group" in e["detail"]))')" 5
expect "chaîne d'audit intacte" "$(works "$B/raidee" server admin audit-verify -c "$E/server.toml")" accepté

echo
echo "groups : $pass ok, $fail en échec  (journaux : $E)"
[ "$fail" -eq 0 ]

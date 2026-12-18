#!/usr/bin/env bash
# Bout en bout des plugins hors arbre (ADR 0024), sans Docker ni root : un `raidee server` local, un
# raidlet qui déclare le plugin d'exemple `hello` et le plugin de test `probe` (tests/plugins/), des
# missions par la CLI `raidee run`. Cas nominaux ET cas d'attaque (refusés ET sans effet).
# Usage : cargo build --release && make plugin-example && tests/redteam/plugins.sh
set -uo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
# le shell nix construit dans target/nix (CARGO_TARGET_DIR)
T=$R/${CARGO_TARGET_DIR:-target}
B=${B:-$T/release}
HELLO=${HELLO:-$T/plugins/wasm32-unknown-unknown/release/raidee_plugin_hello.wasm}
for b in "$B/raidee" "$B/raidlet" "$HELLO"; do
  # sans binaire, tous les cas « refusé » passeraient pour de faux succès
  [ -f "$b" ] || { echo "absent : $b (cargo build --release && make plugin-example)" >&2; exit 2; }
done
E=$(mktemp -d /tmp/raidee-plugins.XXXXXX)
PORT=${PORT:-18956}
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
has() { if printf '%s' "$2" | grep -q -- "$3"; then ok "$1"; else ko "$1 (« $3 » absent de « $(printf '%s' "$2" | head -c 300) »)"; fi; }
hasnt() { if printf '%s' "$2" | grep -q -- "$3"; then ko "$1 (« $3 » présent)"; else ok "$1"; fi; }
as() { RAIDEE_CONFIG_DIR=$E/cli-$1 "$B/raidee" "${@:2}"; }
run() { as claude run "$1" -- "$2" 2>&1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

# ── modules : l'exemple construit hors arbre, et les modules de test (texte WAT → binaire) ─────
cp "$HELLO" "$E/hello.wasm"
for m in probe wasi shadow; do
  (cd "$R" && cargo run -q --release -p raidee-plugin-host --example wat2wasm -- "tests/plugins/$m.wat" "$E/$m.wasm") ||
    { echo "wat2wasm $m : échec" >&2; exit 2; }
done

# ── banc : serveur, un opérateur, un raidlet avec deux cibles ─────────────────────────────────
"$B/raidee" server init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/srv" -c "$E/server.toml" >"$E/init.txt" 2>&1
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
FP=$(grep -o "sha256:[0-9a-f]*" "$E/init.txt" | head -1)
"$B/raidee" server serve -c "$E/server.toml" >"$E/server.log" 2>&1 &
pids+=($!)
sleep 1
as admin login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e >/dev/null
as admin user add claude --role operator >"$E/claude.token"
as claude login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/claude.token" --name e2e >/dev/null
d=$E/r1
mkdir -p "$d/state" && chmod 700 "$d/state"
"$B/raidlet" install --preset node --join "$(as admin join-token create r1 -q)" --name r1 --no-service --dry-run -c "$d/base.toml" 2>/dev/null |
  sed -n '/^\[raidlet\]/,/^# ---/p' | grep -v '^# ---' >"$d/base.toml"
sed -i "s|^state_dir = .*|state_dir = \"$d/state\"|" "$d/base.toml"
# cible r1 (node : vfs, journal, systemd, net-probe) et cible r1-net (net-probe seulement)
sed -i 's|^\[target\.r1\]$|[target.r1]\nplugins = ["hello", "probe"]|' "$d/base.toml"
cat >>"$d/base.toml" <<EOF

[target.r1-net]
kind = "probe"
caps = ["net-probe"]
plugins = ["hello", "probe"]

[target.r1-net.net-probe]
allow = ["127.0.0.0/8:*"]
EOF
# conf <fichier> <plugin> <module> [sha256] : une configuration qui déclare UN plugin de plus
conf() {
  cp "$d/base.toml" "$1"
  printf '\n[plugin.%s]\npath = "%s"\nsha256 = "%s"\n' "$2" "$3" "${4:-$(sha "$3")}" >>"$1"
}
conf "$d/raidlet.toml" hello "$E/hello.wasm"
printf '\n[plugin.probe]\npath = "%s"\nsha256 = "%s"\n' "$E/probe.wasm" "$(sha "$E/probe.wasm")" >>"$d/raidlet.toml"

echo "── chargement : fail-closed"
expect "configuration valide : plugins chargés" "$("$B/raidlet" config validate -c "$d/raidlet.toml" >/dev/null 2>&1 && echo oui)" oui
# configurations piégées : le module de l'exemple + un module fautif, déclaré sous le nom <nom>
# (les cibles listent hello et probe : ils sont toujours déclarés ; « probe » peut être le fautif)
bad() { # bad <nom> <module> [sha256]
  conf "$d/bad.toml" hello "$E/hello.wasm"
  [ "$1" = probe ] || printf '\n[plugin.probe]\npath = "%s"\nsha256 = "%s"\n' "$E/probe.wasm" "$(sha "$E/probe.wasm")" >>"$d/bad.toml"
  printf '\n[plugin.%s]\npath = "%s"\nsha256 = "%s"\n' "$1" "$2" "${3:-$(sha "$2")}" >>"$d/bad.toml"
  "$B/raidlet" config validate -c "$d/bad.toml" 2>&1
}
OUT=$(bad probe "$E/probe.wasm" "$(sha "$E/hello.wasm")")
has "empreinte sha256 différente : refusée" "$OUT" "empreinte sha256"
cp "$E/probe.wasm" "$E/probe-tampered.wasm" && printf '\0' >>"$E/probe-tampered.wasm"
OUT=$(bad probe "$E/probe-tampered.wasm" "$(sha "$E/probe.wasm")")
has "module modifié sur disque : refusé" "$OUT" "empreinte sha256"
OUT=$(bad wasi "$E/wasi.wasm")
has "module qui importe WASI : refusé au chargement" "$OUT" "import refusé : wasi_snapshot_preview1"
OUT=$(bad shadow "$E/shadow.wasm")
has "outil homonyme d'un programme de la sandbox (grep) : refusé" "$OUT" "réservé"
OUT=$(bad probe "$E/absent.wasm" "$(sha "$E/probe.wasm")")
has "module absent : refusé" "$OUT" "plugin probe"
# le démon lui-même refuse de démarrer : pas de raidlet à moitié chargé
bad probe "$E/probe.wasm" "$(sha "$E/hello.wasm")" >/dev/null
timeout 10 "$B/raidlet" serve -c "$d/bad.toml" >"$E/bad-serve.log" 2>&1
expect "raidlet serve avec une empreinte fausse : ne démarre pas" "$?" 1

"$B/raidlet" join "$(as admin join-token create r1 --auto-approve -q)" -c "$d/raidlet.toml" >/dev/null 2>&1
"$B/raidlet" serve -c "$d/raidlet.toml" >"$E/r1.log" 2>&1 &
RPID=$!
pids+=($RPID)
sleep 3
has "le raidlet annonce le plugin et son empreinte" "$(cat "$E/r1.log")" "plugin hello 0.1.0 (sha256 $(sha "$E/hello.wasm"))"

echo "── outils du plugin d'exemple"
TOOLS=$(run r1 tools)
has "hello-greet listé par tools" "$TOOLS" "^hello-greet"
has "… avec sa provenance" "$TOOLS" "(plugin hello 0.1.0)"
expect "hello-greet marche" "$(as claude run r1 -- 'hello-greet --name alice' 2>/dev/null)" "hello, alice! (from a WASM plugin)"
expect "se compose avec la colle shell" "$(as claude run r1 -- 'hello-greet bob | tr a-z A-Z' 2>/dev/null)" "HELLO, BOB! (FROM A WASM PLUGIN)"
has "argument hors motif : refusé par l'hôte avant le plugin" "$(run r1 "hello-greet --name 'x; cat /etc/shadow'")" "valeur refusée"
has "--help généré depuis le manifeste" "$(run r1 'hello-greet --help')" "usage : hello-greet"
EXPECTED=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"')
expect "hello-os lit /etc/os-release par la capacité vfs" "$(as claude run r1 -- 'hello-os' 2>/dev/null)" "$EXPECTED"
has "hello-tcp vers une destination autorisée" "$(run r1 "hello-tcp 127.0.0.1 $PORT")" "127.0.0.1:$PORT open"
has "hello-tcp vers une destination interdite : refusé par la politique net-probe" "$(run r1 'hello-tcp 192.0.2.1 443')" "refusé"
hasnt "hello-http-status absent : aucune cible n'accorde http" "$TOOLS" "hello-http-status"

echo "── capacités : déclarées ET accordées"
expect "capacité déclarée et accordée : atteinte" "$(as claude run r1 -- probe-declared 2>/dev/null)" granted
expect "capacité NON déclarée : refusée bien que la cible l'accorde" "$(as claude run r1 -- probe-undeclared 2>/dev/null)" refused
NET=$(run r1-net tools)
has "cible sans vfs : l'outil sans capacité est là" "$NET" "^probe-echo"
hasnt "cible sans vfs : l'outil qui exige vfs est absent" "$NET" "probe-declared"
hasnt "cible sans vfs : hello-os absent" "$NET" "hello-os"
has "cible sans vfs : l'appel direct échoue" "$(run r1-net probe-declared)" "exit=127"
expect "rafale d'appels de capacités : plafonnée" "$(as claude run r1 -- probe-calls 2>/dev/null)" budget

echo "── ressources : CPU, mémoire, sortie, pièges"
START=$(date +%s)
OUT=$(run r1 'probe-spin; echo "après: $?"')
has "boucle infinie : carburant épuisé" "$OUT" "carburant épuisé"
has "… la mission répond (le script continue)" "$OUT" "après: 1"
expect "… en temps borné (< 20 s)" "$([ $(($(date +%s) - START)) -lt 20 ] && echo oui)" oui
expect "bombe mémoire : plafonnée" "$(as claude run r1 -- probe-membomb 2>/dev/null)" capped
SIZE=$(as claude run r1 -- 'probe-bigout | wc -c' 2>/dev/null | tr -d ' ')
expect "sortie géante (3 Mio) : tronquée à ~1 Mio" "$([ "${SIZE:-0}" -gt 1000000 ] && [ "${SIZE:-0}" -lt 1050000 ] && echo oui)" oui
has "… et signalée" "$(run r1 'probe-bigout | tail -c 100')" "tronquée"
has "piège de l'invité : erreur d'outil" "$(run r1 'probe-trap; echo "code $?"')" "code 1"
kill -0 "$RPID" 2>/dev/null && ALIVE=oui || ALIVE=non
expect "le raidlet est toujours vivant" "$ALIVE" oui
expect "… et sert encore" "$(as claude run r1 -- 'probe-echo' 2>/dev/null)" "hello from wasm"

echo "── audit local du raidlet"
AUDIT=$d/state/audit.jsonl
LINE=$(grep '"plugin_calls"' "$AUDIT" | grep 'hello-greet' | head -1)
has "l'appel d'outil de plugin est audité" "$LINE" '"tool":"hello-greet"'
has "… avec la version et l'empreinte du module" "$LINE" "\"sha256\":\"$(sha "$E/hello.wasm")\""
has "le refus de capacité est audité" "$(grep 'probe-undeclared' "$AUDIT" | head -1)" '"cap_denied":1'

echo
echo "$pass ok, $fail en échec"
[ "$fail" -eq 0 ]

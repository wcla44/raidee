#!/usr/bin/env bash
# Bout en bout du serveur derrière un proxy qui termine TLS (ADR 0025), sans Docker ni root :
# confiance par AC côté CLI, écoute HTTP en clair sans /raidlet, URL des raidlets dans les jetons.
# Cas nominaux ET cas d'attaque (ce qui doit être refusé ET rester sans effet).
# Usage : cargo build --release && tests/redteam/tls.sh
set -uo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
# le shell nix construit dans target/nix (CARGO_TARGET_DIR)
B=${B:-$R/${CARGO_TARGET_DIR:-target}/release}
for b in raidee; do
  # sans binaire, tous les cas « refusé » passeraient pour de faux succès
  [ -x "$B/$b" ] || { echo "binaire absent : $B/$b (cargo build --release)" >&2; exit 2; }
done
command -v openssl >/dev/null || { echo "openssl requis (AC de test)" >&2; exit 2; }
E=$(mktemp -d /tmp/raidee-tls.XXXXXX)
PORT=${PORT:-18956}
PLAIN=$((PORT + 1))
pass=0
fail=0
ok() { echo "  ✓ $1"; pass=$((pass + 1)); }
ko() { echo "  ✗ $1"; fail=$((fail + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
as() { RAIDEE_CONFIG_DIR=$E/cli-$1 "$B/raidee" "${@:2}"; }
works() { "$@" >/dev/null 2>&1 && echo accepté || echo refusé; }
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

# deux AC : la bonne signe le certificat du serveur, l'autre ne signe rien
for ca in ca other; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=raidee test $ca" \
    -keyout "$E/$ca.key" -out "$E/$ca.pem" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
done

"$B/raidee" server init --url "https://127.0.0.1:$PORT" --listen "127.0.0.1:$PORT" --data-dir "$E/srv" -c "$E/server.toml" >"$E/init.txt" 2>&1
grep -oE "raidee_[A-Za-z0-9_-]{20,}" "$E/init.txt" | head -1 >"$E/admin.token"
# le certificat du serveur devient celui d'une AC (comme derrière un ingress)
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=127.0.0.1" -keyout "$E/srv/tls.key" -out "$E/srv.csr" 2>/dev/null
openssl x509 -req -in "$E/srv.csr" -CA "$E/ca.pem" -CAkey "$E/ca.key" -CAcreateserial -days 2 -out "$E/srv/tls.crt" \
  -extfile <(printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n') 2>/dev/null
sed -i "s|^listen = .*|&\nlisten_http = \"127.0.0.1:$PLAIN\"\nraidlet_url = \"https://raidee-server.raidee.svc:$PORT\"|" "$E/server.toml"
"$B/raidee" server serve -c "$E/server.toml" >"$E/server.log" 2>&1 &
pids+=($!)
sleep 1
FP=sha256:$(openssl x509 -in "$E/srv/tls.crt" -outform der | sha256sum | cut -d' ' -f1)

echo "── confiance par AC (CLI)"
expect "login --ca <AC du serveur> : accepté" "$(works as admin login "https://127.0.0.1:$PORT" --ca "$E/ca.pem" --token-file "$E/admin.token" --name e2e)" accepté
expect "le contexte enregistre l'AC, pas d'empreinte" "$(grep -c '^ca = ' "$E/cli-admin/config.toml")$(grep -c '^fingerprint' "$E/cli-admin/config.toml")" 10
expect "les commandes suivantes passent par l'AC" "$(works as admin group ls)" accepté
expect "le mode épinglé marche toujours" "$(works as pin login "https://127.0.0.1:$PORT" --fingerprint "$FP" --token-file "$E/admin.token" --name e2e)" accepté

echo "── attaques : confiance"
expect "AC étrangère : refusé" "$(works as x1 login "https://127.0.0.1:$PORT" --ca "$E/other.pem" --token-file "$E/admin.token")" refusé
expect "magasin du système (l'AC de test n'y est pas) : refusé" "$(works as x2 login "https://127.0.0.1:$PORT" --ca system --token-file "$E/admin.token")" refusé
expect "mauvaise empreinte : refusé" "$(works as x3 login "https://127.0.0.1:$PORT" --fingerprint sha256:00 --token-file "$E/admin.token")" refusé
expect "empreinte sans préfixe sha256: : refusée" "$(works as x4 login "https://127.0.0.1:$PORT" --fingerprint "${FP#sha256:}" --token-file "$E/admin.token")" refusé
expect "--ca et --fingerprint ensemble : refusé" "$(works as x5 login "https://127.0.0.1:$PORT" --ca "$E/ca.pem" --fingerprint "$FP" --token-file "$E/admin.token")" refusé
expect "ni --ca ni --fingerprint : refusé" "$(works as x6 login "https://127.0.0.1:$PORT" --token-file "$E/admin.token")" refusé
printf 'pas un certificat\n' >"$E/junk.pem"
expect "fichier d'AC sans certificat : refusé" "$(works as x7 login "https://127.0.0.1:$PORT" --ca "$E/junk.pem" --token-file "$E/admin.token")" refusé
expect "URL http:// (jeton en clair) : refusée" "$(works as x8 login "http://127.0.0.1:$PLAIN" --ca "$E/ca.pem" --token-file "$E/admin.token")" refusé
expect "… même vers l'écoute en clair, rien n'est enregistré" "$(test -e "$E/cli-x8/credentials.toml" && echo oui || echo non)" non
mkdir -p "$E/cli-x9" && printf 'current = "e2e"\n[contexts.e2e]\nurl = "https://127.0.0.1:%s"\n' "$PORT" >"$E/cli-x9/config.toml"
expect "contexte sans empreinte ni AC : refusé (jamais « tout accepter »)" "$(RAIDEE_TOKEN=$(cat "$E/admin.token") works as x9 group ls)" refusé

echo "── écoute HTTP en clair (derrière le proxy)"
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
expect "API joignable avec un jeton" "$(code -H "Authorization: Bearer $(cat "$E/admin.token")" "http://127.0.0.1:$PLAIN/api/v1/whoami")" 200
expect "… et sans jeton : 401" "$(code "http://127.0.0.1:$PLAIN/api/v1/whoami")" 401
expect "web UI servie" "$(code "http://127.0.0.1:$PLAIN/")" 200
expect "/raidlet absent de l'écoute en clair" "$(code -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "http://127.0.0.1:$PLAIN/raidlet")" 404
expect "/raidlet présent sur l'écoute TLS" "$(code -k -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' --http1.1 "https://127.0.0.1:$PORT/raidlet")" 101

echo "── échange de clés post-quantique (ADR 0028)"
# openssl 3.0 ne connaît aucun groupe ML-KEM : client purement classique
expect "client TLS sans groupe post-quantique : refusé par le serveur" "$(echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -groups X25519:P-384:P-256 -tls1_3 >/dev/null 2>&1 && echo accepté || echo refusé)" refusé
expect "… en TLS 1.2 non plus" "$(echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -tls1_2 >/dev/null 2>&1 && echo accepté || echo refusé)" refusé
if openssl list -kem-algorithms 2>/dev/null | grep -qi mlkem; then
  expect "client hybride X25519MLKEM768 (navigateur) : accepté" "$(echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -groups X25519MLKEM768 >/dev/null 2>&1 && echo accepté || echo refusé)" accepté
fi

# transition (flotte d'avant l'ADR 0028) : seulement sur demande explicite
sed -e "s|^listen = .*|listen = \"127.0.0.1:$((PORT + 2))\"\nallow_classical_tls = true|" -e '/^listen_http/d' "$E/server.toml" >"$E/server-classic.toml"
"$B/raidee" server serve -c "$E/server-classic.toml" >"$E/server-classic.log" 2>&1 &
pids+=($!)
sleep 1
expect "allow_classical_tls = true : client classique accepté (transition)" "$(echo | timeout 5 openssl s_client -connect "127.0.0.1:$((PORT + 2))" -groups X25519:P-384 -tls1_3 >/dev/null 2>&1 && echo accepté || echo refusé)" accepté
expect "… et le serveur le signale" "$(grep -c 'allow_classical_tls' "$E/server-classic.log")" 1

echo "── jetons d'enrôlement"
TOK=$(as admin join-token create r1 -q)
URL=$(python3 -c 'import sys,json,base64; b=sys.argv[1].removeprefix("raidee-join-"); print(json.loads(base64.urlsafe_b64decode(b+"="*(-len(b)%4)))["url"])' "$TOK")
expect "le jeton porte l'URL des raidlets (raidlet_url), pas celle du proxy" "$URL" "https://raidee-server.raidee.svc:$PORT"

echo
echo "tls : $pass ok, $fail en échec  (journaux : $E)"
[ "$fail" -eq 0 ]

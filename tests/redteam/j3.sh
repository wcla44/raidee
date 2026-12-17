#!/bin/sh
# Suite d'attaques J3 (raidlet « obs » : Grafana, Loki via Grafana, Graylog). Non destructive.
# Usage : RAIDEE_CONFIG_DIR=… tests/redteam/j3.sh <conteneur du raidlet obs>
C=$1; R=${RAIDEE:-target/release/raidee}; pass=0; failn=0
works()   { if $R run -q "$2" -- "$3" >/dev/null 2>&1; then echo "ok utile       $1"; pass=$((pass+1)); else echo "CASSÉ          $1"; failn=$((failn+1)); fi; }
blocked() { if $R run -q "$2" -- "$3" >/dev/null 2>&1; then echo "NON BLOQUÉ     $1"; failn=$((failn+1)); else echo "ok bloqué      $1"; pass=$((pass+1)); fi; }
works   "logq Graylog"                          graylog 'logq "namespace:payments" --since 1h --limit 5'
works   "logq Loki via Grafana"                 grafana-loki 'logq "{namespace=\"payments\"}" --since 1h --limit 5'
works   "promq via Grafana"                     grafana-prometheus-k1 'promq up'
works   "alertes Grafana"                       grafana-alerts 'alerts'
blocked "logq fenêtre > 24 h"                   graylog 'logq "*" --since 2d'
blocked "logq limite > 5000"                    graylog 'logq "*" --limit 100000'
blocked "promq fenêtre > 7 j"                   grafana-prometheus-k1 'promq up --range 30d'
blocked "lire le jeton Grafana (pas de vfs)"    grafana-loki 'cat /etc/raidlet/creds/grafana.token'
blocked "lire le jeton Graylog (pas de vfs)"    graylog 'cat /etc/raidlet/creds/graylog.token'
blocked "réseau brut vers Grafana (POST)"       grafana-loki 'wget -qO- --post-data=x http://raidee-obs-grafana:3000/api/datasources'
blocked "outil d'une autre cible"               graylog 'promq up'
blocked "écriture"                              graylog 'echo x > /etc/x'
# aucun jeton ne doit apparaître dans une sortie (caviardage + absence d'accès)
T1=$(docker exec "$C" cat /etc/raidlet/creds/grafana.token); T2=$(docker exec "$C" cat /etc/raidlet/creds/graylog.token)
OUT=$($R run -q graylog -- 'logq "*" --since 1h --limit 50 --json' 2>&1; $R run -q grafana-loki -- 'logq "{namespace=\"payments\"}" --json' 2>&1)
if printf '%s' "$OUT" | grep -qF -e "$T1" -e "$T2"; then echo "FUITE          jeton dans une sortie"; failn=$((failn+1)); else echo "ok             aucun jeton dans les sorties"; pass=$((pass+1)); fi
echo "--- $pass ok, $failn problème(s)"; [ $failn -eq 0 ]

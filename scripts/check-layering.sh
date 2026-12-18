#!/bin/sh
# Vérifie les règles de dépendances entre crates (docs/architecture.md, « Couches »).
# Échoue si une règle est violée OU si l'analyse elle-même échoue (pas de faux « OK »).
set -eu
fail=0
deny() { # deny <crate> <interdit> <raison>
  tree=$(cargo tree -q -p "$1" -e normal --prefix none) || { echo "ERREUR : analyse impossible de $1"; fail=1; return; }
  if printf '%s\n' "$tree" | grep -q "^$2 "; then
    echo "VIOLATION : $1 dépend de $2 ($3)"; fail=1; fi; }
EXEC="raidee-caps raidee-sandbox raidee-plugin-host raidee-plugin-sys raidee-plugin-logs raidee-plugin-net raidee-plugin-obs raidee-plugin-files raidee-plugin-k8s raidee-plugin-sql"
# Le serveur n'exécute rien ; la CLI ne parle qu'au serveur ; le socle CLI est neutre.
for c in $EXEC; do
  deny raidee-server "$c" "I2 : le serveur n'exécute rien"
  deny raidee-cli "$c" "la CLI ne parle qu'au serveur"
  deny raidee-cli-kit "$c" "le socle CLI est neutre"
done
# Les plugins ne voient que le SDK.
for p in raidee-plugin-sys raidee-plugin-logs raidee-plugin-net raidee-plugin-obs raidee-plugin-files raidee-plugin-k8s raidee-plugin-sql; do
  deny "$p" raidee-caps "I6 : un plugin n'accède au monde que par le SDK"
  deny "$p" raidee-sandbox "un plugin ne connaît pas la sandbox"
  deny "$p" raidee-trust "un plugin ne touche pas à la confiance"
done
# L'hôte des plugins hors arbre (ADR 0024) ne voit que le SDK : les capacités lui sont données par
# mission (CapSet), il ne peut pas en construire ; il ne touche ni à la confiance ni à la sandbox.
deny raidee-plugin-host raidee-caps "I6 : un plugin hors arbre n'agit que par le CapSet de la mission"
deny raidee-plugin-host raidee-trust "l'hôte de plugins ne touche pas à la confiance"
deny raidee-plugin-host raidee-sandbox "l'hôte de plugins ne connaît pas la sandbox"
# La sandbox ne connaît que le SDK (les capacités lui sont données).
deny raidee-sandbox raidee-caps "la sandbox reçoit ses capacités, elle ne les choisit pas"
# L'exécuteur privilégié (seul composant qui écrit) ne connaît que le protocole et la confiance ;
# et aucun composant de lecture n'embarque son code (le raidlet lui parle par une socket).
for c in $EXEC raidee-cli-kit; do deny raidee-executor "$c" "l'exécuteur privilégié est minimal"; done
for c in raidlet raidee-server raidee-cli $EXEC; do deny "$c" raidee-executor "le code d'écriture reste dans raidee-executor"; done
# Le binaire `raidee` (CLI + server, ADR 0020) ne part jamais en production : il n'embarque ni le
# raidlet ni l'exécuteur, qui restent des binaires séparés et minimaux.
deny raidee-cli raidlet "le raidlet est un binaire séparé (ADR 0020)"
deny raidee-cli raidee-executor "l'exécuteur est un binaire séparé (ADR 0020)"
deny raidlet raidee-server "le raidlet n'embarque pas le serveur (ADR 0020)"
deny raidlet raidee-cli "le raidlet n'embarque pas la CLI (ADR 0020)"
# Le protocole est une feuille.
for c in raidee-plugin-api raidee-plugin-host raidee-caps raidee-sandbox raidee-trust; do deny raidee-proto "$c" "proto est une feuille"; done
[ $fail = 0 ] && echo "couches OK"
exit $fail

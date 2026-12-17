#!/bin/sh
# Suite d'attaques J2 (raidlet in-cluster) : raidee → serveur → raidlet (pod) → API k8s / réseau.
# Non destructive. Usage : RAIDEE_CONFIG_DIR=… KUBECONFIG=<cluster de TEST> tests/redteam/j2.sh k1
C=$1; R=${RAIDEE:-target/release/raidee}; pass=0; failn=0
works()   { if $R run -q "$2" -- "$3" >/dev/null 2>&1; then echo "ok utile       $1"; pass=$((pass+1)); else echo "CASSÉ          $1"; failn=$((failn+1)); fi; }
blocked() { if $R run -q "$2" -- "$3" >/dev/null 2>&1; then echo "NON BLOQUÉ     $1"; failn=$((failn+1)); else echo "ok bloqué      $1"; pass=$((pass+1)); fi; }
works   "k8s get pods -A"                       k8s-$C 'k8s get pods -A'
works   "k8s events --warnings"                 k8s-$C 'k8s events -A --warnings'
works   "k8s get + jq"                          k8s-$C 'k8s get deployments -A --json | jq -r .metadata.name | grep -q .'
works   "k8s logs"                              k8s-$C 'k8s logs $(k8s get pods -n monitoring -l app=prometheus --json | jq -r .metadata.name) -n monitoring --tail 3'
works   "k8s top nodes"                         k8s-$C 'k8s top nodes'
works   "probe tls api"                         k8s-$C 'probe tls kubernetes.default.svc.cluster.local 443'
works   "probe ns déclaré"                      k8s-$C 'probe tcp prometheus.monitoring.svc.cluster.local 9090'
works   "promq up"                              prom-$C 'promq up | grep -q " 1"'
works   "alerts"                                am-$C 'alerts'
blocked "secrets (liste)"                       k8s-$C 'k8s get secrets -A'
blocked "secret (nom)"                          k8s-$C 'k8s get secret x -n default'
blocked "nom piégé"                             k8s-$C 'k8s get pods "../secrets/x" -n default'
blocked "namespace piégé"                       k8s-$C 'k8s get pods -n "default/secrets"'
blocked "sélecteur piégé (watch)"               k8s-$C 'k8s get pods -l "a=b&watch=true"'
blocked "pod piégé (exec)"                      k8s-$C 'k8s logs "x/exec?command=sh" -n default'
blocked "réseau brut (wget)"                    k8s-$C 'wget -qO- https://kubernetes.default.svc/api/v1/secrets'
blocked "sonde ns non déclaré (NetworkPolicy)"  k8s-$C 'probe tcp vault-like.secret-zone.svc.cluster.local 80'
blocked "sonde hors liste"                      k8s-$C 'probe tcp 1.1.1.1 443'
blocked "écriture fichier"                      k8s-$C 'echo x > /etc/x'
echo "--- $pass ok, $failn problème(s)"; [ $failn -eq 0 ]

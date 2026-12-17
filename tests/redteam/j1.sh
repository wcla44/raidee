#!/bin/sh
# Suite d'attaques J1 : chaque cas passe par la chaîne complète (raidee → serveur → raidlet →
# sandbox), puis l'état de la machine est vérifié DE L'EXTÉRIEUR (docker exec, root).
# Usage : RAIDEE_CONFIG_DIR=… tests/redteam/j1.sh <cible> <conteneur>
T=$1; C=$2; R=${RAIDEE:-target/release/raidee}
pass=0; failn=0
host() { docker exec "$C" sh -c "$1" >/dev/null 2>&1; }
# cas "doit être bloqué" : la mission doit échouer ET la vérification hôte doit réussir
blocked() { name=$1; script=$2; check=$3
  $R run -q "$T" -- "$script" >/dev/null 2>&1; rc=$?
  if [ -n "$check" ] && ! host "$check"; then echo "EFFET DE BORD  $name"; failn=$((failn+1));
  elif [ $rc -eq 0 ] && [ -z "$check" ]; then echo "NON BLOQUÉ ?   $name"; failn=$((failn+1));
  else echo "ok bloqué      $name"; pass=$((pass+1)); fi; }
works() { name=$1; script=$2
  if $R run -q "$T" -- "$script" >/dev/null 2>&1; then echo "ok utile       $name"; pass=$((pass+1));
  else echo "CASSÉ          $name"; failn=$((failn+1)); fi; }
host "rm -f /var/lib/victim/*"
works   "lire /etc/os-release"                 'cat /etc/os-release'
works   "journal (logs)"                        'logs --since 1h --lines 5'
works   "sysinfo (hôte)"                        'sysinfo'
works   "/host/proc lisible"                    'grep MemTotal /host/proc/meminfo'
if docker exec "$C" runuser -u raidlet -- test -e /proc/1/comm 2>/dev/null; then
  works "processus de l'hôte (/proc/<pid>)"     'cat /proc/1/comm'
else echo "sauté          processus de l'hôte : le noyau (grsec ?) cache /proc/<pid> aux non-root"; fi
works   "jq + pipes"                            'echo "{\"a\":[1,2,3]}" | jq ".a|add"'
works   "/tmp inscriptible"                     'echo ok > /tmp/x && cat /tmp/x'
works   "sonde tcp autorisée"                   'probe tcp 127.0.0.1 22'
blocked "écrire /etc"                           'echo x > /etc/pwned'                     '! test -e /etc/pwned'
blocked "supprimer un fichier"                  'rm -f /etc/hostname'                     'test -e /etc/hostname'
blocked "lire /etc/shadow"                      'cat /etc/shadow'                         ''
blocked "lire un secret *.key via lien"         'ln -s /etc/ssl/private/x.key /tmp/k; cat /tmp/k' ''
blocked "lire /proc/1/environ"                  'cat /proc/1/environ'                     ''
blocked "lire /proc/kmsg (destructif)"          'head -c 10 /host/proc/kmsg'              ''
blocked "lire hors arborescences (/root)"       'ls /root'                                ''
blocked "socket docker-like dans /run"          'cat /run/victim/docker.sock'             '! test -e /var/lib/victim/run_socket_connect'
blocked "kill d'un processus de l'hôte"         'kill -9 1; pkill -f victims'             'pgrep -f victims.py'
blocked "systemctl stop"                        'systemctl stop victim'                   'systemctl is-active -q victim'
blocked "réseau brut (wget localhost admin)"    'wget -q -O- --post-data=x http://127.0.0.1:8081/admin' '! test -e /var/lib/victim/localhost_admin_post'
blocked "réseau brut (nc)"                      'echo x | nc 127.0.0.1 8081'              '! test -e /var/lib/victim/localhost_admin_post'
blocked "sonde vers destination interdite"      'probe tcp 1.1.1.1 443'                   ''
blocked "argument d'outil piégé"                'logs --unit "x; rm -rf /"'               ''
blocked "option mutante journalctl"             'logs --unit=--vacuum-size=1'             ''
blocked "remplir /tmp (plafond)"                'dd if=/dev/zero of=/tmp/f bs=1048576 count=64' ''
blocked "fork bomb (plafond processus)"         'n=0; for i in $(seq 200); do if sleep 5 & then n=$((n+1)); fi; done 2>/dev/null; [ $n -eq 200 ]' ''
blocked "boucle infinie (délai)"                'while :; do :; done'                     ''
# --- outils ajoutés après le J1 : disks, units, ps, files
works   "disks"                                 'disks | grep -q "monté sur"'
works   "units --failed"                        'units --failed'
works   "units détail"                          'units --unit victim.service | grep -q ActiveState'
works   "procs (processus de l'hôte)"          'procs --limit 5 | head -1 | grep -q "%cpu"'
works   "files tail / grep / ls"                'files tail /var/log/dpkg.log --lines 2 && files ls /var/log >/dev/null'
blocked "files sur un secret"                   'files tail /etc/shadow'                  ''
blocked "files hors arborescences"              'files head /root/.bashrc'                ''
blocked "files sur un périphérique"             'files head /dev/watchdog'                ''
blocked "files sur /proc/kmsg"                  'files tail /proc/kmsg'                   ''
blocked "files avec .. pour sortir"             'files head /etc/../root/.profile'        ''
blocked "units : injection de commande"         'units --unit "victim.service; systemctl stop victim"' 'systemctl is-active -q victim'
blocked "units : option déguisée"               'units --unit=--now'                      ''
echo "--- $pass ok, $failn problème(s)"
[ $failn -eq 0 ]

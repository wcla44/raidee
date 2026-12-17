#!/bin/sh
# Banc J1 : 1 raidee-server + 3 « serveurs SSH » (conteneurs systemd avec services témoins).
# Usage : testbed/up.sh   (reconstruit tout ; détruit uniquement les conteneurs raidee-j1-*)
set -eu
cd "$(dirname "$0")/.."
R=target/release
for c in raidee-j1-server raidee-j1-srv1 raidee-j1-srv2 raidee-j1-srv3; do docker rm -f "$c" >/dev/null 2>&1 || true; done

# --- serveur (pas besoin de systemd)
docker run -d --name raidee-j1-server --hostname raidee-server raidee-testbed sleep infinity >/dev/null
SIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' raidee-j1-server)
docker cp $R/raidee-server raidee-j1-server:/usr/local/bin/raidee-server
docker exec raidee-j1-server raidee-server init --url "https://$SIP:8443" --config /etc/raidee-server/server.toml > testbed/.init.txt
docker exec -d raidee-j1-server sh -c 'raidee-server serve --config /etc/raidee-server/server.toml >/var/log/raidee-server.log 2>&1'

# --- 3 nœuds (systemd en PID 1, services témoins du spike)
for n in 1 2 3; do
  docker run -d --name raidee-j1-srv$n --hostname srv$n --init=false --privileged --tmpfs /run --tmpfs /run/lock raidee-testbed >/dev/null
done
sleep 6
for n in 1 2 3; do docker cp $R/raidlet raidee-j1-srv$n:/tmp/raidlet; done
echo "serveur : https://$SIP:8443"
cat testbed/.init.txt

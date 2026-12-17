#!/bin/sh
# (re)démarre le banc de test et installe la clé restreinte du satellite
set -e
cd "$(dirname "$0")/.."
docker rm -f raidee-tb >/dev/null 2>&1 || true
docker run -d --name raidee-tb --init=false --privileged --tmpfs /run --tmpfs /run/lock raidee-testbed >/dev/null
sleep 7
printf 'command="/opt/raidee/raidee-sat",restrict %s\n' "$(cat .keys/id_raidee.pub)" \
  | docker exec -i raidee-tb sh -c 'cat > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys'
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' raidee-tb)
printf 'tb root@%s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null\n' "$IP" > .keys/hosts
echo "banc prêt : $IP"

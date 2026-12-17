#!/bin/sh
# Banc J3 : Graylog 6 (MongoDB + OpenSearch), Grafana (datasources Prometheus du cluster k3s + Loki),
# Loki. Réseau Docker dédié « raidee-obs ». Mots de passe de test générés dans testbed/.obs/.
set -eu
cd "$(dirname "$0")/../.."
S=testbed/.obs
export DOCKER_CONFIG=${DOCKER_CONFIG:-$PWD/testbed/.obs/dockercfg}
mkdir -p "$DOCKER_CONFIG" && [ -f "$DOCKER_CONFIG/config.json" ] || echo '{}' > "$DOCKER_CONFIG/config.json"
for c in raidee-obs-mongo raidee-obs-os raidee-obs-graylog raidee-obs-grafana raidee-obs-loki; do docker rm -f $c >/dev/null 2>&1 || true; done
docker network inspect raidee-obs >/dev/null 2>&1 || docker network create raidee-obs >/dev/null
[ -f $S/graylog.pass ] || head -c 18 /dev/urandom | base64 | tr -d '/+=' > $S/graylog.pass
[ -f $S/graylog.secret ] || head -c 48 /dev/urandom | base64 | tr -d '/+=' > $S/graylog.secret
[ -f $S/grafana.pass ] || head -c 18 /dev/urandom | base64 | tr -d '/+=' > $S/grafana.pass
chmod 600 $S/*.pass $S/*.secret
GL_SHA=$(printf %s "$(cat $S/graylog.pass)" | sha256sum | cut -d' ' -f1)

docker run -d --name raidee-obs-mongo --network raidee-obs mongo:7 >/dev/null
docker run -d --name raidee-obs-os --network raidee-obs -e discovery.type=single-node \
  -e plugins.security.disabled=true -e OPENSEARCH_JAVA_OPTS="-Xms512m -Xmx512m" \
  -e DISABLE_INSTALL_DEMO_CONFIG=true -e action.auto_create_index=false \
  opensearchproject/opensearch:2.15.0 >/dev/null
docker run -d --name raidee-obs-graylog --network raidee-obs \
  -e GRAYLOG_PASSWORD_SECRET="$(cat $S/graylog.secret)" -e GRAYLOG_ROOT_PASSWORD_SHA2="$GL_SHA" \
  -e GRAYLOG_HTTP_EXTERNAL_URI="http://127.0.0.1:9000/" -e GRAYLOG_ELASTICSEARCH_HOSTS="http://raidee-obs-os:9200" \
  -e GRAYLOG_MONGODB_URI="mongodb://raidee-obs-mongo:27017/graylog" \
  -e GRAYLOG_DISABLE_NATIVE_SYSTEM_STATS_COLLECTOR=true -e GRAYLOG_HTTP_BIND_ADDRESS=0.0.0.0:9000 \
  graylog/graylog:6.1 >/dev/null
docker run -d --name raidee-obs-loki --network raidee-obs grafana/loki:3.3.2 >/dev/null
docker run -d --name raidee-obs-grafana --network raidee-obs \
  -e GF_SECURITY_ADMIN_PASSWORD="$(cat $S/grafana.pass)" -e GF_AUTH_ANONYMOUS_ENABLED=false \
  grafana/grafana:11.4.0 >/dev/null
echo "pile démarrée ; Graylog met ~1 min à être prêt"

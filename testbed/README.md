# J1 testbed

One raidee-server and three "SSH servers" (systemd containers, with the spike's witness services:
admin API on localhost, `docker.sock`-style socket, abstract socket). Everything runs in local Docker
containers; no access to any real infrastructure.

```sh
cargo build --release -p raidee-cli -p raidlet -p raidee-executor
testbed/up.sh                                   # server + srv1..3 (displays the fingerprint and the admin token)
export RAIDEE_CONFIG_DIR=$PWD/testbed/.raidee     # does not use ~/.config/raidee
raidee login https://<ip>:8443 --fingerprint sha256:… --token-file testbed/.raidee/admin.token --name j1
for n in 1 2; do docker exec raidee-j1-srv$n /tmp/raidlet install --preset node \
  --join "$(raidee join-token create srv$n --auto-approve -q)"; done
docker exec raidee-j1-srv3 /tmp/raidlet install --preset node --join "$(raidee join-token create srv3 -q)"
raidee raidlet approve srv3
raidee targets
raidee run srv1 -- 'sysinfo; sockets --state listen; logs --since 1h --lines 20'
tests/redteam/j1.sh srv1 raidee-j1-srv1          # end-to-end attacks + host-side verification
```

Connect Claude Code to the testbed: `raidee mcp install claude` (displays the `claude mcp add` command).

Stop: `docker rm -f raidee-j1-server raidee-j1-srv1 raidee-j1-srv2 raidee-j1-srv3`.

## J2: local k3s cluster

```sh
docker run -d --name raidee-j2-k3s --hostname k1 --privileged --tmpfs /run --tmpfs /var/run \
  rancher/k3s:v1.31.5-k3s1 server --disable traefik --disable servicelb --write-kubeconfig-mode 644
# LOCAL kubeconfig (never the user's current context)
docker exec raidee-j2-k3s cat /etc/rancher/k3s/k3s.yaml | sed "s/127.0.0.1/<k3s ip>/" > testbed/.k3s/kubeconfig
export KUBECONFIG=$PWD/testbed/.k3s/kubeconfig
kubectl apply -f testbed/k8s/monitoring.yaml -f testbed/k8s/apps.yaml
# image: docker build --target raidlet -t raidee/raidlet:dev .   (or: nix build .#raidlet-image && docker load -i result)
docker save raidee/raidlet:dev | docker exec -i raidee-j2-k3s ctr -n k8s.io images import -
helm install raidlet deploy/helm/raidlet -n raidee --create-namespace \
  -f testbed/k8s/values-k1.yaml --set join="$(raidee join-token create k1 --auto-approve -q)"
tests/redteam/j2.sh k1
```

## J3: observability (Graylog, Grafana, Loki)

```sh
testbed/obs/up.sh                                # raidee-obs network; passwords in testbed/.obs/
python3 -I testbed/obs/seed.py <graylog ip> <grafana ip> <loki ip> <k3s ip>   # read-only accounts, data
docker run -d --name raidee-obs-raidlet --hostname obs --init=false --privileged --tmpfs /run --tmpfs /run/lock raidee-testbed
docker network connect raidee-obs raidee-obs-raidlet
docker exec raidee-obs-raidlet /tmp/raidlet install --preset grafana --preset graylog \
  --url http://raidee-obs-grafana:3000 --url http://raidee-obs-graylog:9000 \
  --token-file /tmp/grafana.token --token-file /tmp/graylog.token --join "$(raidee join-token create obs --auto-approve -q)"
tests/redteam/j3.sh raidee-obs-raidlet
```

## Artifacts on hardened kernels

Graylog starts there with `GRAYLOG_DISABLE_NATIVE_SYSTEM_STATS_COLLECTOR=true` (its system probe
crashes on this kernel's mounts). A grsecurity kernel hides `/proc/<pid>` and `/proc/net/*` from non-root users:
`sockets` reports the denial and the attack suite skips the `/proc/<pid>` case. On a standard kernel,
these reads work.

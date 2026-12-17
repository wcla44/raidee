"""Amorce le banc J3 : utilisateur Graylog en lecture + jeton ; Grafana : datasources Prometheus
(cluster k3s) et Loki, logs de test dans Loki, compte de service Viewer + jeton.
Usage : python3 -I testbed/obs/seed.py <ip graylog> <ip grafana> <ip loki> <ip k3s>"""
import base64, json, os, sys, time, urllib.request, urllib.error

GL, GF, LK, K3S = sys.argv[1:5]
S = "testbed/.obs"
rd = lambda f: open(f"{S}/{f}").read().strip()

def call(method, url, body=None, auth=None, headers=None):
    h = {"Content-Type": "application/json", "X-Requested-By": "raidee", "Accept": "application/json"}
    h.update(headers or {})
    if auth:
        h["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            t = r.read()
            return r.status, (json.loads(t) if t.strip().startswith((b"{", b"[")) else t.decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:300]

def save(name, value):
    p = f"{S}/{name}"
    with open(p, "w") as f:
        f.write(value)
    os.chmod(p, 0o600)

# --- Graylog : utilisateur Reader, flux « All messages » partagé en lecture, jeton
ga = "admin:" + rd("graylog.pass")
st, u = call("GET", f"http://{GL}:9000/api/users/raidee-reader", auth=ga)
if st == 404:
    pw = base64.b64encode(os.urandom(18)).decode()
    call("POST", f"http://{GL}:9000/api/users", {"username": "raidee-reader", "password": pw, "email": "raidee@example.invalid",
         "first_name": "raidee", "last_name": "reader", "roles": ["Reader"], "permissions": []}, auth=ga)
    st, u = call("GET", f"http://{GL}:9000/api/users/raidee-reader", auth=ga)
uid = u["id"]
# rôle minimal pour l'API de recherche (le rôle Reader de Graylog 6 n'a pas searches:*)
role = {"name": "raidee-search", "description": "raidee : recherche en lecture seule",
        "permissions": ["searches:relative", "searches:absolute", "searches:keyword", "streams:read:000000000000000000000001"], "read_only": False}
st, _ = call("POST", f"http://{GL}:9000/api/roles", role, auth=ga)
print("graylog : rôle raidee-search", st)
st, _ = call("PUT", f"http://{GL}:9000/api/users/{uid}", {"roles": ["Reader", "raidee-search"]}, auth=ga)
print("graylog : rôles de l'utilisateur", st)
st, _ = call("POST", f"http://{GL}:9000/api/authz/shares/entities/grn::::stream:000000000000000000000001",
             {"selected_grantee_capabilities": {f"grn::::user:{uid}": "view"}}, auth=ga)
print("graylog : partage du flux", st)
st, t = call("POST", f"http://{GL}:9000/api/users/{uid}/tokens/raidlet", {}, auth=ga)
print("graylog : jeton", st, "" if st == 200 else t)
if st == 200:
    save("graylog-reader.token", t["token"])

# --- Grafana : datasources, logs Loki, compte de service Viewer
gf = "admin:" + rd("grafana.pass")
for ds in ({"name": "prometheus-k1", "type": "prometheus", "uid": "prom-k1", "url": f"http://{K3S}:30090", "access": "proxy"},
           {"name": "loki", "type": "loki", "uid": "loki", "url": f"http://{LK}:3100", "access": "proxy"}):
    st, r = call("POST", f"http://{GF}:3000/api/datasources", ds, auth=gf)
    print("grafana : datasource", ds["name"], st)
now = time.time_ns()
lines = []
for i in range(15):
    lines.append([str(now - (15 - i) * 10**9), f"level=error msg=\"db connect failed\" host=pg-billing.payments.svc.cluster.local:5432 err=\"connection refused\" attempt={i}"])
push = {"streams": [{"stream": {"namespace": "payments", "app": "api"}, "values": lines},
                    {"stream": {"namespace": "payments", "app": "web"}, "values": [[str(now), "level=warn msg=\"upstream payments-api unavailable\" status=502 path=/checkout"]]}]}
st, r = call("POST", f"http://{LK}:3100/loki/api/v1/push", push)
print("loki : push", st)
st, sa = call("POST", f"http://{GF}:3000/api/serviceaccounts", {"name": "raidlet", "role": "Viewer"}, auth=gf)
if st not in (200, 201):
    st, found = call("GET", f"http://{GF}:3000/api/serviceaccounts/search?query=raidlet", auth=gf)
    sa = found["serviceAccounts"][0]
st, tok = call("POST", f"http://{GF}:3000/api/serviceaccounts/{sa['id']}/tokens", {"name": f"raidlet-{int(time.time())}"}, auth=gf)
print("grafana : jeton Viewer", st)
if st in (200, 201):
    save("grafana-viewer.token", tok["key"])

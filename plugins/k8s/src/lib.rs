//! Plugin `k8s` : lire un cluster comme avec kubectl, sans jamais pouvoir écrire.
//!
//! `k8s get <ressource> [nom] [-n ns | -A] [-l sélecteur] [--json]`
//! `k8s logs <pod> -n ns [--container c] [--tail N] [--since 1h] [--previous]`
//! `k8s events [-n ns | -A] [--warnings]`
//! `k8s top pods|nodes [-n ns | -A]`
//!
//! Construit sur la capacité `k8s-ro` (GET seul, liste fermée de chemins, RBAC `view`).

use raidee_plugin_api::{
    ArgKind, ArgSpec, CapSet, Effect, Invocation, Output, OutputKind, Plugin, Tool, ToolError, ToolSpec, parse_duration,
};
use serde_json::Value;

/// Le plugin.
pub struct K8s;

impl Plugin for K8s {
    fn name(&self) -> &'static str {
        "k8s"
    }
    fn tools(&self) -> Vec<Box<dyn Tool>> {
        vec![Box::new(K8sTool)]
    }
}

/// L'outil `k8s`.
pub struct K8sTool;

const NAME: &str = r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?";

static K8S_SPEC: ToolSpec = ToolSpec {
    name: "k8s",
    summary: "cluster Kubernetes en lecture : get, logs, events, top (comme kubectl, sans écriture ni secrets)",
    args: &[
        ArgSpec {
            short: None,
            name: "verb",
            kind: ArgKind::Enum(&["get", "logs", "events", "top", "resources"]),
            required: true,
            help: "action",
        },
        ArgSpec {
            short: None,
            name: "resource",
            kind: ArgKind::Str { pattern: r"[a-z0-9.\-]{1,253}" },
            required: false,
            help: "type de ressource (get, top) ou nom du pod (logs)",
        },
        ArgSpec { short: None, name: "name", kind: ArgKind::Str { pattern: NAME }, required: false, help: "nom d'un objet (get)" },
        ArgSpec {
            short: Some('n'),
            name: "namespace",
            kind: ArgKind::Str { pattern: r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?" },
            required: false,
            help: "namespace (défaut : default)",
        },
        ArgSpec { short: Some('A'), name: "all-namespaces", kind: ArgKind::Flag, required: false, help: "tous les namespaces" },
        ArgSpec {
            short: Some('l'),
            name: "selector",
            kind: ArgKind::Str { pattern: r"[A-Za-z0-9_.,=!/() -]{1,512}" },
            required: false,
            help: "sélecteur d'étiquettes",
        },
        ArgSpec { short: Some('c'), name: "container", kind: ArgKind::Str { pattern: NAME }, required: false, help: "conteneur (logs)" },
        ArgSpec {
            short: None,
            name: "tail",
            kind: ArgKind::Int { min: 1, max: 50_000 },
            required: false,
            help: "dernières lignes (logs, défaut 200)",
        },
        ArgSpec {
            short: None,
            name: "since",
            kind: ArgKind::Duration { max: std::time::Duration::from_secs(7 * 86400) },
            required: false,
            help: "ancienneté (logs)",
        },
        ArgSpec {
            short: Some('p'),
            name: "previous",
            kind: ArgKind::Flag,
            required: false,
            help: "logs du conteneur précédent (après un crash)",
        },
        ArgSpec { short: None, name: "warnings", kind: ArgKind::Flag, required: false, help: "seulement les événements Warning" },
        ArgSpec { short: None, name: "json", kind: ArgKind::Flag, required: false, help: "un objet JSON par ligne (pour jq)" },
    ],
    caps: &["k8s-ro"],
    effect: Effect::Read,
    output: OutputKind::Text,
};

/// Ressources connues : (noms acceptés, préfixe d'API, pluriel, namespacée ?).
const RESOURCES: &[(&[&str], &str, &str, bool)] = &[
    (&["pods", "pod", "po"], "/api/v1", "pods", true),
    (&["services", "service", "svc"], "/api/v1", "services", true),
    (&["endpoints", "ep"], "/api/v1", "endpoints", true),
    (&["nodes", "node", "no"], "/api/v1", "nodes", false),
    (&["namespaces", "namespace", "ns"], "/api/v1", "namespaces", false),
    (&["events", "event", "ev"], "/api/v1", "events", true),
    (&["configmaps", "configmap", "cm"], "/api/v1", "configmaps", true),
    (&["persistentvolumeclaims", "pvc"], "/api/v1", "persistentvolumeclaims", true),
    (&["persistentvolumes", "pv"], "/api/v1", "persistentvolumes", false),
    (&["serviceaccounts", "sa"], "/api/v1", "serviceaccounts", true),
    (&["resourcequotas", "quota"], "/api/v1", "resourcequotas", true),
    (&["limitranges", "limits"], "/api/v1", "limitranges", true),
    (&["deployments", "deployment", "deploy"], "/apis/apps/v1", "deployments", true),
    (&["replicasets", "replicaset", "rs"], "/apis/apps/v1", "replicasets", true),
    (&["statefulsets", "statefulset", "sts"], "/apis/apps/v1", "statefulsets", true),
    (&["daemonsets", "daemonset", "ds"], "/apis/apps/v1", "daemonsets", true),
    (&["jobs", "job"], "/apis/batch/v1", "jobs", true),
    (&["cronjobs", "cronjob", "cj"], "/apis/batch/v1", "cronjobs", true),
    (&["ingresses", "ingress", "ing"], "/apis/networking.k8s.io/v1", "ingresses", true),
    (&["networkpolicies", "networkpolicy", "netpol"], "/apis/networking.k8s.io/v1", "networkpolicies", true),
    (&["horizontalpodautoscalers", "hpa"], "/apis/autoscaling/v2", "horizontalpodautoscalers", true),
    (&["poddisruptionbudgets", "pdb"], "/apis/policy/v1", "poddisruptionbudgets", true),
    (&["storageclasses", "sc"], "/apis/storage.k8s.io/v1", "storageclasses", false),
    (&["endpointslices"], "/apis/discovery.k8s.io/v1", "endpointslices", true),
];

fn resolve(r: &str) -> Result<(&'static str, &'static str, bool), ToolError> {
    RESOURCES
        .iter()
        .find(|(names, ..)| names.contains(&r))
        .map(|(_, api, plural, ns)| (*api, *plural, *ns))
        .ok_or_else(|| ToolError::BadArg(format!("ressource inconnue : {r} (voir `k8s resources` ; secrets interdits)")))
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// RFC 3339 (`2026-12-16T13:05:32Z`) → secondes Unix.
fn epoch(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let n = |r: std::ops::Range<usize>| ts.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, s) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86400 + h * 3600 + mi * 60 + s)
}

fn age(ts: Option<&str>) -> String {
    let Some(t) = ts.and_then(epoch) else { return "-".into() };
    let s = (now() - t).max(0);
    match s {
        0..=119 => format!("{s}s"),
        120..=7199 => format!("{}m", s / 60),
        7200..=172_799 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86400),
    }
}

fn s(v: &Value) -> String {
    v.as_str().map(str::to_string).unwrap_or_else(|| if v.is_null() { "-".into() } else { v.to_string() })
}

fn table(rows: Vec<Vec<String>>) -> String {
    let mut w = vec![0usize; rows.iter().map(|r| r.len()).max().unwrap_or(0)];
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    rows.iter()
        .map(|r| {
            r.iter()
                .enumerate()
                .map(|(i, c)| if i + 1 == r.len() { c.clone() } else { format!("{c:<width$}", width = w[i]) })
                .collect::<Vec<_>>()
                .join("   ")
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

fn pod_row(p: &Value, all: bool) -> Vec<String> {
    let st = &p["status"];
    let cs = st["containerStatuses"].as_array().cloned().unwrap_or_default();
    let ready = cs.iter().filter(|c| c["ready"].as_bool() == Some(true)).count();
    let restarts: i64 = cs.iter().map(|c| c["restartCount"].as_i64().unwrap_or(0)).sum();
    let mut status = s(&st["phase"]);
    for c in &cs {
        if let Some(r) = c["state"]["waiting"]["reason"].as_str().or(c["state"]["terminated"]["reason"].as_str()) {
            status = r.to_string();
        }
    }
    if !p["metadata"]["deletionTimestamp"].is_null() {
        status = "Terminating".into();
    }
    let mut r = vec![];
    if all {
        r.push(s(&p["metadata"]["namespace"]));
    }
    r.extend([
        s(&p["metadata"]["name"]),
        format!("{ready}/{}", cs.len().max(p["spec"]["containers"].as_array().map(|a| a.len()).unwrap_or(0))),
        status,
        restarts.to_string(),
        age(p["metadata"]["creationTimestamp"].as_str()),
        s(&p["spec"]["nodeName"]),
    ]);
    r
}

fn render(plural: &str, items: &[Value], all: bool) -> String {
    let ns = |i: &Value| if all { vec![s(&i["metadata"]["namespace"])] } else { vec![] };
    let head = |cols: &[&str]| {
        let mut h: Vec<String> = if all { vec!["NAMESPACE".into()] } else { vec![] };
        h.extend(cols.iter().map(|c| c.to_string()));
        h
    };
    let mut rows = Vec::new();
    match plural {
        "pods" => {
            rows.push(head(&["NAME", "READY", "STATUS", "RESTARTS", "AGE", "NODE"]));
            rows.extend(items.iter().map(|p| pod_row(p, all)));
        }
        "deployments" | "statefulsets" | "replicasets" => {
            rows.push(head(&["NAME", "READY", "UP-TO-DATE", "AVAILABLE", "AGE"]));
            for i in items {
                let st = &i["status"];
                let mut r = ns(i);
                r.extend([
                    s(&i["metadata"]["name"]),
                    format!("{}/{}", st["readyReplicas"].as_i64().unwrap_or(0), i["spec"]["replicas"].as_i64().unwrap_or(0)),
                    st["updatedReplicas"].as_i64().unwrap_or(0).to_string(),
                    st["availableReplicas"].as_i64().unwrap_or(0).to_string(),
                    age(i["metadata"]["creationTimestamp"].as_str()),
                ]);
                rows.push(r);
            }
        }
        "daemonsets" => {
            rows.push(head(&["NAME", "DESIRED", "READY", "AVAILABLE", "AGE"]));
            for i in items {
                let st = &i["status"];
                let mut r = ns(i);
                r.extend([
                    s(&i["metadata"]["name"]),
                    s(&st["desiredNumberScheduled"]),
                    s(&st["numberReady"]),
                    st["numberAvailable"].as_i64().unwrap_or(0).to_string(),
                    age(i["metadata"]["creationTimestamp"].as_str()),
                ]);
                rows.push(r);
            }
        }
        "nodes" => {
            rows.push(head(&["NAME", "STATUS", "ROLES", "AGE", "VERSION"]));
            for i in items {
                let ready = i["status"]["conditions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|c| c["type"] == "Ready")
                    .map(|c| if c["status"] == "True" { "Ready" } else { "NotReady" })
                    .unwrap_or("?");
                let roles: Vec<String> = i["metadata"]["labels"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter_map(|(k, _)| k.strip_prefix("node-role.kubernetes.io/").map(str::to_string))
                    .collect();
                rows.push(vec![
                    s(&i["metadata"]["name"]),
                    ready.into(),
                    if roles.is_empty() { "<none>".into() } else { roles.join(",") },
                    age(i["metadata"]["creationTimestamp"].as_str()),
                    s(&i["status"]["nodeInfo"]["kubeletVersion"]),
                ]);
            }
        }
        "services" => {
            rows.push(head(&["NAME", "TYPE", "CLUSTER-IP", "PORTS", "AGE"]));
            for i in items {
                let ports: Vec<String> = i["spec"]["ports"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| format!("{}/{}", s(&p["port"]), s(&p["protocol"])))
                    .collect();
                let mut r = ns(i);
                r.extend([
                    s(&i["metadata"]["name"]),
                    s(&i["spec"]["type"]),
                    s(&i["spec"]["clusterIP"]),
                    ports.join(","),
                    age(i["metadata"]["creationTimestamp"].as_str()),
                ]);
                rows.push(r);
            }
        }
        "events" => {
            rows.push(head(&["LAST", "TYPE", "REASON", "OBJECT", "MESSAGE"]));
            let mut ev: Vec<&Value> = items.iter().collect();
            let t = |e: &Value| {
                e["lastTimestamp"]
                    .as_str()
                    .or(e["eventTime"].as_str())
                    .or(e["metadata"]["creationTimestamp"].as_str())
                    .and_then(epoch)
                    .unwrap_or(0)
            };
            ev.sort_by_key(|e| t(e));
            for e in ev {
                let mut r = ns(e);
                let count = e["count"].as_i64().unwrap_or(1);
                r.extend([
                    age(e["lastTimestamp"].as_str().or(e["eventTime"].as_str()).or(e["metadata"]["creationTimestamp"].as_str())),
                    s(&e["type"]),
                    s(&e["reason"]),
                    format!("{}/{}", s(&e["involvedObject"]["kind"]).to_lowercase(), s(&e["involvedObject"]["name"])),
                    format!(
                        "{}{}",
                        e["message"].as_str().unwrap_or("").replace('\n', " "),
                        if count > 1 { format!(" (×{count})") } else { String::new() }
                    ),
                ]);
                rows.push(r);
            }
        }
        _ => {
            rows.push(head(&["NAME", "AGE"]));
            for i in items {
                let mut r = ns(i);
                r.extend([s(&i["metadata"]["name"]), age(i["metadata"]["creationTimestamp"].as_str())]);
                rows.push(r);
            }
        }
    }
    if rows.len() == 1 {
        return "aucune ressource\n".into();
    }
    table(rows)
}

impl Tool for K8sTool {
    fn spec(&self) -> &ToolSpec {
        &K8S_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let api = caps.k8s()?;
        let all = inv.flag("all-namespaces");
        let ns = inv.get("namespace").unwrap_or("default");
        let json = inv.flag("json");
        let parse = |b: Vec<u8>| serde_json::from_slice::<Value>(&b).map_err(|e| ToolError::Target(format!("réponse illisible : {e}")));
        let mut q: Vec<(&str, String)> = Vec::new();
        if let Some(sel) = inv.get("selector") {
            q.push(("labelSelector", sel.to_string()));
        }
        match inv.get("verb").unwrap_or("") {
            "resources" => Ok(Output::text(
                RESOURCES
                    .iter()
                    .map(|(n, api, _, nsd)| {
                        format!(
                            "{:<28} {:<10} {:<28} {}",
                            n[0],
                            n.get(2).or(n.get(1)).unwrap_or(&""),
                            api,
                            if *nsd { "namespacée" } else { "cluster" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n",
            )),
            "get" | "events" => {
                let verb_events = inv.get("verb") == Some("events");
                let res = if verb_events {
                    "events"
                } else {
                    inv.get("resource").ok_or_else(|| ToolError::BadArg("ressource requise : k8s get pods".into()))?
                };
                let (prefix, plural, namespaced) = resolve(res)?;
                if verb_events && inv.flag("warnings") {
                    q.push(("fieldSelector", "type=Warning".into()));
                }
                let base = if namespaced && !all { format!("{prefix}/namespaces/{ns}/{plural}") } else { format!("{prefix}/{plural}") };
                if let Some(name) = inv.get("name") {
                    let v = parse(api.get(&format!("{base}/{name}"), &q)?)?;
                    return Ok(Output::text(if json {
                        v.to_string() + "\n"
                    } else {
                        serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
                    }));
                }
                q.push(("limit", "2000".into()));
                let v = parse(api.get(&base, &q)?)?;
                let items = v["items"].as_array().cloned().unwrap_or_default();
                if json {
                    return Ok(Output::text(items.iter().map(|i| i.to_string()).collect::<Vec<_>>().join("\n") + "\n"));
                }
                let mut out = render(plural, &items, all && namespaced);
                if !v["metadata"]["continue"].as_str().unwrap_or("").is_empty() {
                    out.push_str("… liste tronquée à 2000 objets : affiner avec -l ou -n\n");
                }
                Ok(Output::text(out))
            }
            "logs" => {
                let pod = inv.get("resource").ok_or_else(|| ToolError::BadArg("pod requis : k8s logs <pod> -n <ns>".into()))?;
                if !pod.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.') {
                    return Err(ToolError::BadArg(format!("nom de pod invalide : {pod}")));
                }
                q.clear();
                q.push(("tailLines", inv.get("tail").unwrap_or("200").to_string()));
                q.push(("limitBytes", (16 << 20).to_string()));
                q.push(("timestamps", "true".into()));
                if let Some(c) = inv.get("container") {
                    q.push(("container", c.into()));
                }
                if inv.flag("previous") {
                    q.push(("previous", "true".into()));
                }
                if let Some(d) = inv.get("since").and_then(parse_duration) {
                    q.push(("sinceSeconds", d.as_secs().to_string()));
                }
                let b = api.get(&format!("/api/v1/namespaces/{ns}/pods/{pod}/log"), &q)?;
                Ok(Output { stdout: b, stderr: Vec::new(), exit: 0 })
            }
            "top" => {
                let what = inv.get("resource").unwrap_or("pods");
                let path = match what {
                    "nodes" | "node" | "no" => "/apis/metrics.k8s.io/v1beta1/nodes".to_string(),
                    "pods" | "pod" | "po" if all => "/apis/metrics.k8s.io/v1beta1/pods".to_string(),
                    "pods" | "pod" | "po" => format!("/apis/metrics.k8s.io/v1beta1/namespaces/{ns}/pods"),
                    _ => return Err(ToolError::BadArg("k8s top pods|nodes".into())),
                };
                let v = parse(api.get(&path, &q).map_err(|e| ToolError::Target(format!("{e} (metrics-server installé ?)")))?)?;
                let mut rows = vec![if what.starts_with("no") {
                    vec!["NAME".to_string(), "CPU".into(), "MEMORY".into()]
                } else {
                    vec!["NAMESPACE".to_string(), "POD".into(), "CPU".into(), "MEMORY".into()]
                }];
                for i in v["items"].as_array().into_iter().flatten() {
                    if what.starts_with("no") {
                        rows.push(vec![s(&i["metadata"]["name"]), s(&i["usage"]["cpu"]), s(&i["usage"]["memory"])]);
                    } else {
                        let (mut cpu, mut mem) = (Vec::new(), Vec::new());
                        for c in i["containers"].as_array().into_iter().flatten() {
                            cpu.push(s(&c["usage"]["cpu"]));
                            mem.push(s(&c["usage"]["memory"]));
                        }
                        rows.push(vec![s(&i["metadata"]["namespace"]), s(&i["metadata"]["name"]), cpu.join("+"), mem.join("+")]);
                    }
                }
                Ok(Output::text(table(rows)))
            }
            v => Err(ToolError::BadArg(format!("action inconnue : {v}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339() {
        assert_eq!(epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(epoch("2026-12-16T13:05:32Z"), Some(1_797_426_332));
    }

    #[test]
    fn secrets_are_not_a_resource() {
        assert!(resolve("secrets").is_err());
        assert!(resolve("secret").is_err());
        assert!(resolve("pods").is_ok());
    }

    #[test]
    fn crashloop_pod_row() {
        let p: Value = serde_json::from_str(r#"{"metadata":{"name":"api","namespace":"pay","creationTimestamp":"2026-12-16T13:00:00Z"},
            "spec":{"containers":[{}],"nodeName":"n1"},
            "status":{"phase":"Running","containerStatuses":[{"ready":false,"restartCount":7,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}"#).expect("json");
        let r = pod_row(&p, false);
        assert_eq!(&r[..4], &["api".to_string(), "0/1".into(), "CrashLoopBackOff".into(), "7".into()]);
    }
}

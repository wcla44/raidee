//! `/mcp` : MCP (JSON-RPC 2.0, transport HTTP « streamable », réponses JSON).
//!
//! Outils indépendants du nombre de cibles : `targets` et `run` (lecture), `propose` et `proposal`
//! (écritures, via l'inbox et sa politique de validation — ADR 0015). Ils appellent les mêmes
//! fonctions que `/api/v1` : mêmes droits, même audit.

use crate::api::{ApiError, RunReq, auth, run_mission, targets_json};
use crate::state::Shared;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

const INSTRUCTIONS: &str = "raidee permet de diagnostiquer des systèmes de production SANS EFFET DE BORD. \
Chaque appel à `run` exécute un script shell dans une sandbox sur une cible : busybox (sh, grep, awk, sed, sort, \
uniq, head, tail, wc, cut, find, ps, cat…) et jq, le système de fichiers de la cible en LECTURE SEULE (les secrets \
sont masqués), /tmp inscriptible mais jeté à la fin, AUCUN réseau sauf via les outils. Les outils propres à la cible \
sont des commandes : lancez `tools` pour les lister et `<outil> --help` pour leur aide (ex. `logs --unit nginx \
--since 1h`, `sockets --state listen`, `probe tcp <hôte> <port>`). Attention : /proc/{meminfo,loadavg,uptime,stat,cpuinfo,mounts} et /proc/self décrivent la SANDBOX ; ceux de \
l'hôte sont sous /host/proc (ou utilisez les outils `sysinfo` et `procs`, et non `ps`, `free` ou `uptime` de busybox). Les autres chemins de /proc (/proc/<pid>/…) sont ceux de \
l'hôte. Rien ne persiste entre deux appels. Toute écriture \
échoue dans `run` : ne la tentez pas. Pour CORRIGER, utilisez `propose` (cible, script exact exécuté en root, motif, \
risque, retour arrière) : la proposition part dans l'inbox et, selon la politique de la cible (champ `apply` de `targets`), \
un humain l'approuve (`human`) ou elle s'applique d'elle-même (`danger`) ; `off` : aucune écriture possible. Puis \
attendez le résultat avec `proposal` (id, wait_s). Une proposition doit être minimale, ciblée, idempotente si possible, \
et précédée d'un diagnostic qui la justifie. Commencez par `targets`.";

fn tools() -> Value {
    json!([
        {
            "name": "targets",
            "description": "Lister les cibles diagnostiquables (nœuds, clusters, bases…), leur nature et leurs outils.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "run",
            "description": "Exécuter un script shell de diagnostic sur une cible, en lecture seule (sandbox busybox + jq + outils de la cible ; voir les instructions du serveur). Renvoie stdout, stderr et le code de sortie.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Cible (voir `targets`)."},
                    "script": {"type": "string", "description": "Script shell (sh busybox). Ex. : `logs --unit sshd --since 1h | tail -50`."},
                    "timeout_s": {"type": "integer", "minimum": 1, "maximum": 300, "description": "Délai maximal (défaut 30)."}
                },
                "required": ["target", "script"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false}
        },
        {
            "name": "propose",
            "description": "Proposer une action CORRECTIVE en écriture (exécutée en root sur la cible, hors sandbox) : elle part dans l'inbox et n'est appliquée qu'après validation selon la politique de la cible (`apply` dans `targets` : human = un humain approuve, danger = appliquée aussitôt, off = refusée). Renvoie l'id ; suivre avec `proposal`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Cible (voir `targets`)."},
                    "script": {"type": "string", "description": "Script sh EXACT à exécuter en root. Minimal, ciblé, idempotent si possible."},
                    "reason": {"type": "string", "description": "Diagnostic qui motive l'action (preuves : commandes et extraits)."},
                    "risk": {"type": "string", "description": "Risque et impact attendus."},
                    "rollback": {"type": "string", "description": "Comment revenir en arrière."},
                    "timeout_s": {"type": "integer", "minimum": 1, "maximum": 300, "description": "Délai d'exécution (défaut 60)."}
                },
                "required": ["target", "script", "reason", "risk", "rollback"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "openWorldHint": false}
        },
        {
            "name": "proposal",
            "description": "État d'une proposition (pending, approved, running, done, failed, rejected, expired) et son résultat ; attend jusqu'à `wait_s` secondes qu'elle soit terminée.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Identifiant renvoyé par `propose`."},
                    "wait_s": {"type": "integer", "minimum": 0, "maximum": 300, "description": "Attente maximale (défaut 120)."}
                },
                "required": ["id"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        }
    ])
}

fn text(t: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": t}], "isError": is_error})
}

async fn call(app: &Shared, h: &HeaderMap, params: &Value) -> Result<Value, ApiError> {
    let p = auth(app, h)?;
    let name = params["name"].as_str().unwrap_or_default();
    let args = &params["arguments"];
    match name {
        "targets" => {
            let t = targets_json(app);
            let mut lines = vec![];
            for x in t.as_array().into_iter().flatten() {
                let tools: Vec<&str> = x["tools"].as_array().into_iter().flatten().filter_map(|t| t["name"].as_str()).collect();
                lines.push(format!(
                    "{} ({}, raidlet {}, groupe {}, écritures : {}) — outils : {}",
                    x["target"].as_str().unwrap_or("?"),
                    x["kind"].as_str().unwrap_or("?"),
                    x["raidlet"].as_str().unwrap_or("?"),
                    x["group"].as_str().unwrap_or("?"),
                    x["apply"].as_str().unwrap_or("off"),
                    tools.join(", ")
                ));
            }
            if lines.is_empty() {
                lines.push("aucune cible connectée".into());
            }
            Ok(text(lines.join("\n"), false))
        }
        "run" => {
            let req = RunReq {
                target: args["target"].as_str().unwrap_or_default().to_string(),
                script: args["script"].as_str().unwrap_or_default().to_string(),
                timeout_s: args["timeout_s"].as_u64().map(|n| n.min(300) as u32),
                max_output_bytes: None,
                ring: None,
            };
            match run_mission(app, &p, req).await {
                Ok(r) => {
                    let mut s = r.stdout.clone();
                    if !r.stderr.is_empty() {
                        s.push_str(&format!("\n[stderr]\n{}", r.stderr));
                    }
                    s.push_str(&format!(
                        "\n[exit={} · {} ms{}{} · raidlet {} · audit {}]",
                        r.exit,
                        r.duration_ms,
                        if r.truncated { " · sortie tronquée" } else { "" },
                        if r.redactions > 0 { format!(" · {} valeur(s) caviardée(s)", r.redactions) } else { String::new() },
                        r.raidlet.0,
                        &r.audit_hash[..r.audit_hash.len().min(12)]
                    ));
                    Ok(text(s, false))
                }
                Err(e) => Ok(text(format!("{} : {}", e.1, e.2), true)),
            }
        }
        "propose" => {
            let s = |k: &str| args[k].as_str().unwrap_or_default().to_string();
            let req = crate::inbox::ProposeReq {
                target: s("target"),
                script: s("script"),
                reason: s("reason"),
                risk: s("risk"),
                rollback: s("rollback"),
                timeout_s: args["timeout_s"].as_u64().map(|n| n.min(300) as u32),
                ttl_s: None,
            };
            match crate::inbox::propose(app, &p, req).await {
                Ok(x) => Ok(text(describe(&x), false)),
                Err(e) => Ok(text(format!("{} : {}", e.1, e.2), true)),
            }
        }
        "proposal" => {
            let id = args["id"].as_str().unwrap_or_default();
            match crate::inbox::wait(app, id, args["wait_s"].as_u64().unwrap_or(120)).await {
                Ok(x) => Ok(text(describe(&x), false)),
                Err(e) => Ok(text(format!("{} : {}", e.1, e.2), true)),
            }
        }
        _ => Ok(text(format!("outil inconnu : {name}"), true)),
    }
}

/// Résumé d'une proposition pour l'agent.
fn describe(x: &crate::store::Proposal) -> String {
    let mut s = format!("proposition {} · cible {} · état {}", x.id, x.target, x.status);
    if let Some(by) = &x.decided_by {
        s.push_str(&format!(" · décidée par {by}"));
    }
    if let Some(n) = &x.note {
        s.push_str(&format!(" · note : {n}"));
    }
    match x.status.as_str() {
        "pending" => s.push_str("\nEn attente d'une validation humaine : rappelez `proposal` pour attendre."),
        "approved" | "running" => s.push_str("\nApprouvée, en cours d'exécution : rappelez `proposal`."),
        _ => {}
    }
    if let Some(r) = &x.result {
        if let Some(e) = r.get("error") {
            s.push_str(&format!("\n[échec] {} : {}", e["code"].as_str().unwrap_or("?"), e["message"].as_str().unwrap_or("")));
        } else {
            s.push_str(&format!("\n{}", r["stdout"].as_str().unwrap_or("")));
            if let Some(err) = r["stderr"].as_str().filter(|e| !e.is_empty()) {
                s.push_str(&format!("\n[stderr]\n{err}"));
            }
            s.push_str(&format!(
                "\n[exit={} · {} ms · audit {}]",
                r["exit"],
                r["duration_ms"],
                r["audit_hash"].as_str().unwrap_or("").chars().take(12).collect::<String>()
            ));
        }
    }
    s
}

async fn handle(app: &Shared, h: &HeaderMap, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req["method"].as_str().unwrap_or_default();
    id.as_ref()?; // notification : pas de réponse
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": req["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "raidee", "version": env!("CARGO_PKG_VERSION")},
            "instructions": INSTRUCTIONS
        })),
        "ping" => Ok(json!({})),
        "tools/list" => auth(app, h).map(|_| json!({"tools": tools()})),
        "tools/call" => call(app, h, &req["params"]).await,
        _ => {
            return Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("méthode inconnue : {method}")}}));
        }
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32001, "message": format!("{} : {}", e.1, e.2)}}),
    })
}

/// `POST /mcp`
pub async fn post(State(app): State<Shared>, h: HeaderMap, Json(body): Json<Value>) -> Response {
    // l'authentification est exigée pour tout sauf initialize/ping, qui ne révèlent rien
    if let Value::Array(batch) = &body {
        let mut out = Vec::new();
        for r in batch {
            if let Some(v) = handle(&app, &h, r).await {
                out.push(v);
            }
        }
        return if out.is_empty() { StatusCode::ACCEPTED.into_response() } else { Json(Value::Array(out)).into_response() };
    }
    match handle(&app, &h, &body).await {
        Some(v) => Json(v).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

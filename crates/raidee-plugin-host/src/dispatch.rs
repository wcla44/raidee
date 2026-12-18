//! Appels de capacités d'un plugin : requête JSON → poignée du [`CapSet`] → réponse JSON.
//!
//! Code de sécurité. C'est le SEUL chemin entre un module WASM et le monde (I6 par construction :
//! le module n'a pas d'autre import). Ce qu'il empêche :
//! - qu'un outil utilise une capacité qu'il n'a pas déclarée dans son manifeste (ce qui a été relu,
//!   affiché et filtré par cible, c'est le manifeste) ;
//! - qu'un outil utilise une capacité que la cible n'accorde pas (I10 : le `CapSet` est celui de
//!   la mission, la poignée absente renvoie `MissingCap`) ;
//! - des paramètres hors bornes (taille lue, nombre de lignes, durée de sonde) : ils sont plafonnés
//!   ICI, en plus des plafonds propres à chaque capacité ;
//! - une réponse qui ferait exploser la mémoire de l'invité (taille plafonnée).
//!
//! Chaque capacité applique ensuite sa propre politique (chemins, destinations, endpoints), comme
//! pour les outils intégrés : rien n'est contourné.

use raidee_plugin_api::{CapName, CapSet, JournalQuery, TimeRange, ToolError};
use serde_json::{Value, json};
use std::time::Duration;

/// Plafonds appliqués aux paramètres venant de l'invité.
const MAX_READ: u64 = 1 << 20;
const MAX_JOURNAL: u64 = 10_000;
const MAX_LOG_LINES: u64 = 10_000;
const MAX_TCP_TIMEOUT_MS: u64 = 10_000;
const MAX_MATCHERS: usize = 16;
const MAX_QUERY_PARAMS: usize = 16;
/// Lignes rendues à un plugin par requête SQL (la capacité applique en plus son propre plafond).
const MAX_SQL_ROWS: u64 = 10_000;
const MAX_SQL_PARAMS: usize = 16;

/// Issue d'un appel : la réponse à rendre à l'invité, et si l'appel a été refusé (pour l'audit).
pub struct Answer {
    /// Réponse JSON (`{"ok":true,"result":…}` ou `{"ok":false,"error":…,"message":…}`).
    pub body: Vec<u8>,
    /// Motif du refus, s'il y en a un.
    pub denied: Option<String>,
}

fn ok(v: Value) -> Answer {
    Answer { body: json!({"ok": true, "result": v}).to_string().into_bytes(), denied: None }
}

fn fail(kind: &str, message: String, denied: bool) -> Answer {
    let body = json!({"ok": false, "error": kind, "message": message}).to_string().into_bytes();
    Answer { body, denied: denied.then_some(message) }
}

fn from_tool_error(e: ToolError) -> Answer {
    match e {
        ToolError::MissingCap(c) => fail("missing_cap", format!("capacité non accordée à cette cible : {c}"), true),
        ToolError::Denied(m) => fail("denied", m, true),
        ToolError::BadArg(m) => fail("bad_arg", m, false),
        ToolError::Target(m) => fail("target", m, false),
    }
}

/// Exécute une requête de l'invité. `declared` : capacités du manifeste de l'outil appelé.
pub fn call(req: &[u8], declared: &[CapName], caps: &CapSet<'_>) -> Answer {
    let Ok(v) = serde_json::from_slice::<Value>(req) else {
        return fail("bad_request", "requête illisible (JSON attendu)".into(), false);
    };
    let cap = v["cap"].as_str().unwrap_or_default();
    let op = v["op"].as_str().unwrap_or_default();
    // (a) déclarée par l'outil : sinon refus, même si la cible l'accorde
    if !declared.contains(&cap) {
        return fail("undeclared_cap", format!("capacité non déclarée par l'outil : {}", crate::manifest::esc(cap)), true);
    }
    // (b) accordée par la cible : chaque accesseur du CapSet renvoie MissingCap sinon
    match run(cap, op, &v, caps) {
        Ok(r) => ok(r),
        Err(e) => from_tool_error(e),
    }
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str, ToolError> {
    v[k].as_str().ok_or_else(|| ToolError::BadArg(format!("champ « {k} » (texte) requis")))
}

fn u(v: &Value, k: &str) -> Result<u64, ToolError> {
    v[k].as_u64().ok_or_else(|| ToolError::BadArg(format!("champ « {k} » (entier) requis")))
}

fn strings(v: &Value, k: &str, max: usize) -> Result<Vec<String>, ToolError> {
    let a = match &v[k] {
        Value::Null => return Ok(Vec::new()),
        Value::Array(a) if a.len() <= max => a,
        _ => return Err(ToolError::BadArg(format!("champ « {k} » : liste d'au plus {max} textes"))),
    };
    a.iter().map(|x| x.as_str().map(String::from).ok_or_else(|| ToolError::BadArg(format!("« {k} » : textes attendus")))).collect()
}

/// Corps d'API (JSON en texte) rendu tel quel s'il est du JSON, sinon comme texte.
fn body(t: String) -> Value {
    serde_json::from_str(&t).unwrap_or(Value::String(t))
}

fn lossy(b: &[u8]) -> Value {
    Value::String(String::from_utf8_lossy(b).into_owned())
}

fn bad_op(cap: &str, op: &str) -> ToolError {
    ToolError::BadArg(format!("opération inconnue pour {cap} : {}", crate::manifest::esc(op)))
}

fn run(cap: &str, op: &str, v: &Value, caps: &CapSet<'_>) -> Result<Value, ToolError> {
    match cap {
        "vfs" => {
            let f = caps.vfs()?;
            match op {
                "read" => {
                    let max = v["max"].as_u64().unwrap_or(MAX_READ).min(MAX_READ);
                    let b = f.read(s(v, "path")?, max, v["tail"].as_bool().unwrap_or(false))?;
                    // texte UTF-8 (avec remplacement) : les outils de diagnostic lisent du texte
                    Ok(json!({"text": lossy(&b), "bytes": b.len()}))
                }
                "list" => Ok(f
                    .list(s(v, "path")?)?
                    .into_iter()
                    .map(|e| json!({"name": e.name, "is_dir": e.is_dir, "size": e.size}))
                    .collect()),
                "stat" => {
                    let m = f.stat(s(v, "path")?)?;
                    Ok(json!({"is_dir": m.is_dir, "size": m.size, "mode": m.mode, "mtime": m.mtime}))
                }
                "mounts" => Ok(f
                    .mounts()?
                    .into_iter()
                    .map(|m| json!({"source": m.source, "target": m.target, "fstype": m.fstype, "options": m.options, "bytes": m.bytes, "inodes": m.inodes}))
                    .collect()),
                _ => Err(bad_op(cap, op)),
            }
        }
        "journal" => match op {
            "query" => {
                let q = JournalQuery {
                    units: strings(v, "units", 16)?,
                    since: v["since"].as_u64(),
                    priority: v["priority"].as_u64().map(|p| p.min(7) as u8),
                    limit: v["limit"].as_u64().unwrap_or(1000).min(MAX_JOURNAL) as u32,
                };
                Ok(caps.journal()?.query(&q)?.into())
            }
            _ => Err(bad_op(cap, op)),
        },
        "systemd" => {
            let units = caps.units()?;
            match op {
                "list" => Ok(units
                    .list(s(v, "kind")?, v["failed_only"].as_bool().unwrap_or(false))?
                    .into_iter()
                    .map(|r| json!({"name": r.name, "load": r.load, "active": r.active, "sub": r.sub, "description": r.description}))
                    .collect()),
                "show" => Ok(units.show(s(v, "unit")?)?.into_iter().map(|(k, x)| json!([k, x])).collect()),
                _ => Err(bad_op(cap, op)),
            }
        }
        "net-probe" => {
            let net = caps.net()?;
            match op {
                "dns" => Ok(net.dns(s(v, "name")?, v["rtype"].as_str().unwrap_or("A"))?.into()),
                "tcp" => {
                    let port = u16::try_from(u(v, "port")?).map_err(|_| ToolError::BadArg("port hors bornes".into()))?;
                    let t = Duration::from_millis(v["timeout_ms"].as_u64().unwrap_or(3000).clamp(1, MAX_TCP_TIMEOUT_MS));
                    let d = net.tcp(s(v, "host")?, port, t)?;
                    Ok(json!({"latency_ms": d.as_secs_f64() * 1000.0}))
                }
                "tls" => {
                    let port = u16::try_from(u(v, "port")?).map_err(|_| ToolError::BadArg("port hors bornes".into()))?;
                    Ok(json!({"summary": net.tls(s(v, "host")?, port, v["sni"].as_str())?}))
                }
                _ => Err(bad_op(cap, op)),
            }
        }
        "http" => match op {
            "get" => {
                let (status, b) = caps.http()?.get(s(v, "url")?, v["max"].as_u64().unwrap_or(MAX_READ).min(MAX_READ))?;
                Ok(json!({"status": status, "body": lossy(&b)}))
            }
            _ => Err(bad_op(cap, op)),
        },
        "metrics-ro" => {
            let m = caps.metrics()?;
            match op {
                "query" => Ok(body(m.query(s(v, "promql")?, v["at"].as_u64())?)),
                "query_range" => {
                    let range = TimeRange { start: u(v, "start")?, end: u(v, "end")? };
                    let step = u32::try_from(u(v, "step")?).map_err(|_| ToolError::BadArg("pas hors bornes".into()))?;
                    Ok(body(m.query_range(s(v, "promql")?, range, step)?))
                }
                _ => Err(bad_op(cap, op)),
            }
        }
        "logs-ro" => match op {
            "search" => {
                let range = TimeRange { start: u(v, "start")?, end: u(v, "end")? };
                let limit = v["limit"].as_u64().unwrap_or(1000).min(MAX_LOG_LINES) as u32;
                Ok(caps.logs()?.search(s(v, "query")?, range, limit)?.into())
            }
            _ => Err(bad_op(cap, op)),
        },
        "alerts-ro" => {
            let a = caps.alerts()?;
            match op {
                "alerts" => Ok(a.alerts(&strings(v, "matchers", MAX_MATCHERS)?, v["active_only"].as_bool().unwrap_or(true))?.into()),
                "silences" => Ok(a.silences()?.into()),
                _ => Err(bad_op(cap, op)),
            }
        }
        "k8s-ro" => match op {
            "get" => {
                let mut query: Vec<(String, String)> = Vec::new();
                match &v["query"] {
                    Value::Null => {}
                    Value::Array(a) if a.len() <= MAX_QUERY_PARAMS => {
                        for p in a {
                            match (p[0].as_str(), p[1].as_str()) {
                                (Some(k), Some(x)) => query.push((k.to_string(), x.to_string())),
                                _ => return Err(ToolError::BadArg("query : paires [clé, valeur] attendues".into())),
                            }
                        }
                    }
                    _ => return Err(ToolError::BadArg(format!("query : au plus {MAX_QUERY_PARAMS} paires"))),
                }
                let q: Vec<(&str, String)> = query.iter().map(|(k, x)| (k.as_str(), x.clone())).collect();
                Ok(lossy(&caps.k8s()?.get(s(v, "path")?, &q)?))
            }
            _ => Err(bad_op(cap, op)),
        },
        // `sql-ro` : la lecture seule (transaction READ ONLY jamais validée, une seule instruction,
        // compte vérifié, destination fixée par la configuration) est garantie par la capacité
        // elle-même (ADR 0023) ; l'hôte ne fait que borner ce que le plugin demande.
        "sql-ro" => match op {
            "query" => {
                let params = strings(v, "params", MAX_SQL_PARAMS)?;
                let p: Vec<&str> = params.iter().map(String::as_str).collect();
                let max_rows = v["max_rows"].as_u64().unwrap_or(1000).min(MAX_SQL_ROWS);
                let r = caps.sql()?.query(s(v, "sql")?, &p, max_rows)?;
                Ok(json!({
                    "columns": r.columns.iter().map(|c| json!({"name": c.name, "type": c.type_name})).collect::<Vec<_>>(),
                    "rows": r.rows,
                    "truncated": r.truncated,
                }))
            }
            _ => Err(bad_op(cap, op)),
        },
        // Point d'extension : toute capacité future se branche ici, après son ajout à
        // `manifest::KNOWN_CAPS` et au `CapSet`, avec ses propres cas d'attaque.
        other => Err(ToolError::Denied(format!("capacité non prise en charge par l'hôte de plugins : {}", crate::manifest::esc(other)))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use raidee_plugin_api::{DirEntry, FileMeta, MountInfo, ReadFile, VfsRo};

    /// Une `vfs` qui refuse tout ce qui n'est pas sous /etc, comme le ferait sa politique.
    struct Etc;
    impl VfsRo for Etc {
        fn read(&self, path: &str, max: u64, _tail: bool) -> Result<Vec<u8>, ToolError> {
            if !path.starts_with("/etc/") {
                return Err(ToolError::Denied(format!("hors périmètre : {path}")));
            }
            Ok(vec![b'x'; max.min(4) as usize])
        }
        fn list(&self, _: &str) -> Result<Vec<DirEntry>, ToolError> {
            Ok(Vec::new())
        }
        fn stat(&self, _: &str) -> Result<FileMeta, ToolError> {
            Err(ToolError::Target("introuvable".into()))
        }
        fn open(&self, _: &str) -> Result<Box<dyn ReadFile>, ToolError> {
            Err(ToolError::Denied("non".into()))
        }
        fn mounts(&self) -> Result<Vec<MountInfo>, ToolError> {
            Ok(Vec::new())
        }
    }

    fn answer(a: &Answer) -> Value {
        serde_json::from_slice(&a.body).unwrap_or_default()
    }

    #[test]
    fn declared_and_granted_cap_works_and_its_policy_still_applies() {
        let caps = CapSet { vfs: Some(&Etc), ..CapSet::default() };
        let a = call(br#"{"cap":"vfs","op":"read","path":"/etc/hostname"}"#, &["vfs"], &caps);
        assert_eq!(answer(&a)["result"]["text"], "xxxx");
        assert!(a.denied.is_none());
        // la politique de la capacité s'applique toujours
        let a = call(br#"{"cap":"vfs","op":"read","path":"/root/.ssh/id_rsa"}"#, &["vfs"], &caps);
        assert_eq!(answer(&a)["error"], "denied");
        assert!(a.denied.is_some());
    }

    // ── cas d'attaque ──
    #[test]
    fn undeclared_cap_is_refused_even_if_granted() {
        let caps = CapSet { vfs: Some(&Etc), ..CapSet::default() };
        let a = call(br#"{"cap":"vfs","op":"read","path":"/etc/hostname"}"#, &[], &caps);
        assert_eq!(answer(&a)["error"], "undeclared_cap");
        assert!(a.denied.is_some());
    }

    #[test]
    fn declared_but_not_granted_cap_is_refused() {
        let a = call(br#"{"cap":"vfs","op":"read","path":"/etc/hostname"}"#, &["vfs"], &CapSet::default());
        assert_eq!(answer(&a)["error"], "missing_cap");
    }

    #[test]
    fn garbage_unknown_ops_and_unknown_caps_are_refused() {
        let caps = CapSet { vfs: Some(&Etc), ..CapSet::default() };
        assert_eq!(answer(&call(b"\xff{", &["vfs"], &caps))["error"], "bad_request");
        assert_eq!(answer(&call(br#"{"cap":"vfs","op":"write","path":"/etc/x"}"#, &["vfs"], &caps))["error"], "bad_arg");
        assert_eq!(answer(&call(br#"{"cap":"exec","op":"run"}"#, &["vfs"], &caps))["error"], "undeclared_cap");
        // même déclarée (manifeste trafiqué hors validation), une capacité inconnue est refusée
        assert_eq!(answer(&call(br#"{"cap":"sql-rw","op":"query"}"#, &["sql-rw"], &caps))["error"], "denied");
    }

    /// Un `sql-ro` factice qui note ce qu'on lui demande.
    struct Sql(std::sync::Mutex<Vec<(String, Vec<String>, u64)>>);
    impl raidee_plugin_api::SqlRo for Sql {
        fn query(&self, sql: &str, params: &[&str], max_rows: u64) -> Result<raidee_plugin_api::SqlRows, ToolError> {
            if let Ok(mut l) = self.0.lock() {
                l.push((sql.into(), params.iter().map(|p| p.to_string()).collect(), max_rows));
            }
            Ok(raidee_plugin_api::SqlRows {
                columns: vec![raidee_plugin_api::SqlColumn { name: "n".into(), type_name: "int4".into() }],
                rows: vec![vec![Some("1".into())], vec![None]],
                truncated: None,
            })
        }
        fn check(&self) -> Result<String, ToolError> {
            Ok("ok".into())
        }
    }

    #[test]
    fn sql_ro_is_bounded_and_needs_declaration_and_grant() {
        let sql = Sql(std::sync::Mutex::new(Vec::new()));
        let caps = CapSet { sql: Some(&sql), ..CapSet::default() };
        let a = call(br#"{"cap":"sql-ro","op":"query","sql":"SELECT $1::int","params":["1"],"max_rows":999999999}"#, &["sql-ro"], &caps);
        let r = answer(&a);
        assert_eq!(r["result"]["rows"], json!([["1"], [null]]));
        assert_eq!(r["result"]["columns"][0]["type"], "int4");
        let seen = sql.0.lock().map(|l| l.clone()).unwrap_or_default();
        assert_eq!(seen[0].2, MAX_SQL_ROWS, "max_rows plafonné par l'hôte");
        // non déclarée par l'outil : refus, même accordée
        assert_eq!(answer(&call(br#"{"cap":"sql-ro","op":"query","sql":"SELECT 1"}"#, &["vfs"], &caps))["error"], "undeclared_cap");
        // déclarée mais non accordée par la cible
        let none = CapSet::default();
        assert_eq!(answer(&call(br#"{"cap":"sql-ro","op":"query","sql":"SELECT 1"}"#, &["sql-ro"], &none))["error"], "missing_cap");
        // trop de paramètres, opération inconnue
        let many = format!(r#"{{"cap":"sql-ro","op":"query","sql":"SELECT 1","params":{}}}"#, json!(vec!["x"; 17]));
        assert_eq!(answer(&call(many.as_bytes(), &["sql-ro"], &caps))["error"], "bad_arg");
        assert_eq!(answer(&call(br#"{"cap":"sql-ro","op":"exec","sql":"DELETE FROM t"}"#, &["sql-ro"], &caps))["error"], "bad_arg");
    }

    #[test]
    fn read_size_is_capped_by_the_host() {
        struct Echo;
        impl VfsRo for Echo {
            fn read(&self, _: &str, max: u64, _: bool) -> Result<Vec<u8>, ToolError> {
                Ok(max.to_string().into_bytes())
            }
            fn list(&self, _: &str) -> Result<Vec<DirEntry>, ToolError> {
                Ok(Vec::new())
            }
            fn stat(&self, _: &str) -> Result<FileMeta, ToolError> {
                Err(ToolError::Target("x".into()))
            }
            fn open(&self, _: &str) -> Result<Box<dyn ReadFile>, ToolError> {
                Err(ToolError::Denied("x".into()))
            }
            fn mounts(&self) -> Result<Vec<MountInfo>, ToolError> {
                Ok(Vec::new())
            }
        }
        let caps = CapSet { vfs: Some(&Echo), ..CapSet::default() };
        let a = call(br#"{"cap":"vfs","op":"read","path":"/etc/x","max":99999999999}"#, &["vfs"], &caps);
        assert_eq!(answer(&a)["result"]["text"], MAX_READ.to_string());
    }
}

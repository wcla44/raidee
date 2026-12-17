//! Plugin `obs` : observabilité en lecture. Métriques (`promq`), puits de logs (`logq`), alertes (`alerts`).
//!
//! Construit sur `metrics-ro`, `logs-ro` et `alerts-ro`, qui appliquent la politique de la cible :
//! endpoints de lecture uniquement, et plafonds de coût pour ne pas surcharger le backend.
//! Sorties en JSON Lines, pour `jq`.

use raidee_plugin_api::{
    ArgKind, ArgSpec, CapSet, Effect, Invocation, Output, OutputKind, Plugin, TimeRange, Tool, ToolError, ToolSpec, parse_duration,
};
use serde_json::Value;
use std::time::Duration;

/// Le plugin.
pub struct Obs;

impl Plugin for Obs {
    fn name(&self) -> &'static str {
        "obs"
    }
    fn tools(&self) -> Vec<Box<dyn Tool>> {
        vec![Box::new(PromQ), Box::new(LogQ), Box::new(Alerts)]
    }
}

const WEEK: Duration = Duration::from_secs(7 * 86400);
const DAY: Duration = Duration::from_secs(86400);

/// `promq '<promql>' [--range 1h --step 30s] [--at <ts>]`
pub struct PromQ;

static PROMQ_SPEC: ToolSpec = ToolSpec {
    name: "promq",
    summary: "requête PromQL (instantanée, ou sur une fenêtre avec --range)",
    args: &[
        ArgSpec {
            short: None,
            name: "query",
            kind: ArgKind::Str { pattern: r"[\s\S]{1,4096}" },
            required: true,
            help: "expression PromQL",
        },
        ArgSpec {
            short: None,
            name: "range",
            kind: ArgKind::Duration { max: WEEK },
            required: false,
            help: "fenêtre jusqu'à maintenant (ou jusqu'à --at)",
        },
        ArgSpec {
            short: None,
            name: "step",
            kind: ArgKind::Duration { max: DAY },
            required: false,
            help: "pas (plafonné par la politique : pas minimal)",
        },
        ArgSpec {
            short: None,
            name: "at",
            kind: ArgKind::Int { min: 0, max: i64::MAX },
            required: false,
            help: "instant d'évaluation (secondes Unix)",
        },
        ArgSpec { short: None, name: "json", kind: ArgKind::Flag, required: false, help: "réponse brute de l'API (pour jq)" },
    ],
    caps: &["metrics-ro"],
    effect: Effect::Read,
    output: OutputKind::JsonLines,
};

impl Tool for PromQ {
    fn spec(&self) -> &ToolSpec {
        &PROMQ_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let m = caps.metrics()?;
        let q = inv.get("query").unwrap_or_default();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let at = inv.get("at").and_then(|v| v.parse().ok());
        let raw = match inv.get("range").and_then(parse_duration) {
            Some(r) => {
                let end = at.unwrap_or(now);
                let step = inv.get("step").and_then(parse_duration).map(|d| d.as_secs() as u32).unwrap_or(60);
                m.query_range(q, TimeRange { start: end.saturating_sub(r.as_secs()), end }, step)?
            }
            None => m.query(q, at)?,
        };
        if inv.flag("json") {
            return Ok(Output::text(raw + "\n"));
        }
        let v: Value = serde_json::from_str(&raw).map_err(|e| ToolError::Target(e.to_string()))?;
        if v["status"] != "success" {
            return Err(ToolError::Target(format!("Prometheus : {}", v["error"].as_str().unwrap_or("erreur"))));
        }
        let labels = |m: &Value| {
            let o = m.as_object().cloned().unwrap_or_default();
            let name = o.get("__name__").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let rest: Vec<String> =
                o.iter().filter(|(k, _)| *k != "__name__").map(|(k, v)| format!("{k}=\"{}\"", v.as_str().unwrap_or(""))).collect();
            format!("{name}{{{}}}", rest.join(","))
        };
        let mut out = Vec::new();
        let res = &v["data"]["result"];
        match v["data"]["resultType"].as_str().unwrap_or("") {
            "vector" => {
                for r in res.as_array().into_iter().flatten() {
                    out.push(format!("{}  {}", labels(&r["metric"]), r["value"][1].as_str().unwrap_or("?")));
                }
            }
            "matrix" => {
                for r in res.as_array().into_iter().flatten() {
                    let pts: Vec<f64> = r["values"].as_array().into_iter().flatten().filter_map(|p| p[1].as_str()?.parse().ok()).collect();
                    if pts.is_empty() {
                        continue;
                    }
                    let (min, max) = pts.iter().fold((f64::INFINITY, f64::NEG_INFINITY), |(a, b), x| (a.min(*x), b.max(*x)));
                    let avg = pts.iter().sum::<f64>() / pts.len() as f64;
                    out.push(format!(
                        "{}  n={} min={min:.4} moy={avg:.4} max={max:.4} dernier={:.4}",
                        labels(&r["metric"]),
                        pts.len(),
                        pts[pts.len() - 1]
                    ));
                }
            }
            "scalar" | "string" => out.push(res[1].as_str().unwrap_or("?").to_string()),
            t => out.push(format!("type de résultat inattendu : {t}")),
        }
        if out.is_empty() {
            out.push("aucune série".into());
        }
        Ok(Output::text(out.join("\n") + "\n"))
    }
}

/// `logq '<requête>' [--since 1h] [--limit 5000]`
pub struct LogQ;

static LOGQ_SPEC: ToolSpec = ToolSpec {
    name: "logq",
    summary: "recherche dans le puits de logs (LogQL pour Loki, Lucene pour OpenSearch)",
    args: &[
        ArgSpec {
            short: None,
            name: "query",
            kind: ArgKind::Str { pattern: r"[\s\S]{1,4096}" },
            required: true,
            help: "requête dans le langage du backend",
        },
        ArgSpec {
            short: None,
            name: "since",
            kind: ArgKind::Duration { max: DAY },
            required: false,
            help: "ancienneté (défaut 1h, plafonnée par la politique)",
        },
        ArgSpec {
            short: None,
            name: "limit",
            kind: ArgKind::Int { min: 1, max: 5_000 },
            required: false,
            help: "nombre maximal d'entrées (défaut 200)",
        },
        ArgSpec { short: None, name: "json", kind: ArgKind::Flag, required: false, help: "une entrée JSON par ligne (pour jq)" },
    ],
    caps: &["logs-ro"],
    effect: Effect::Read,
    output: OutputKind::JsonLines,
};

impl Tool for LogQ {
    fn spec(&self) -> &ToolSpec {
        &LOGQ_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let l = caps.logs()?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let since = inv.get("since").and_then(parse_duration).map(|d| d.as_secs()).unwrap_or(3600);
        let limit = inv.get("limit").and_then(|v| v.parse().ok()).unwrap_or(200);
        let rows = l.search(inv.get("query").unwrap_or_default(), TimeRange { start: now.saturating_sub(since), end: now }, limit)?;
        if inv.flag("json") {
            return Ok(Output::text(rows.join("\n") + "\n"));
        }
        let mut out = Vec::new();
        for r in &rows {
            let v: Value = serde_json::from_str(r).unwrap_or_default();
            if v.get("line").is_some() {
                // Loki
                let labels: Vec<String> = v["labels"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(k, _)| *k != "detected_level")
                    .map(|(k, x)| format!("{k}={}", x.as_str().unwrap_or("")))
                    .collect();
                let ts = v["ts_ns"].as_str().and_then(|t| t.get(..10)).and_then(|t| t.parse::<u64>().ok()).unwrap_or(0);
                out.push(format!("{ts} {{{}}} {}", labels.join(","), v["line"].as_str().unwrap_or("")));
            } else {
                // Graylog
                out.push(format!(
                    "{} {} [{}] {}",
                    v["timestamp"].as_str().unwrap_or("?"),
                    v["source"].as_str().unwrap_or("?"),
                    v["service"].as_str().or(v["level"].as_i64().map(|_| "")).unwrap_or(""),
                    v["message"].as_str().unwrap_or("")
                ));
            }
        }
        Ok(Output::text(if out.is_empty() { "aucune entrée\n".into() } else { out.join("\n") + "\n" }))
    }
}

/// `alerts [--match 'k=v'] [--all] [--silences]`
pub struct Alerts;

static ALERTS_SPEC: ToolSpec = ToolSpec {
    name: "alerts",
    summary: "alertes en cours (et silences) de l'alerting, en lecture",
    args: &[
        ArgSpec {
            short: None,
            name: "match",
            kind: ArgKind::Str { pattern: r"[A-Za-z_][A-Za-z0-9_]*(=|!=|=~|!~).{1,256}" },
            required: false,
            help: "filtre d'étiquette (répétable)",
        },
        ArgSpec { short: None, name: "all", kind: ArgKind::Flag, required: false, help: "inclure les alertes inhibées ou silencieuses" },
        ArgSpec { short: None, name: "silences", kind: ArgKind::Flag, required: false, help: "lister les silences au lieu des alertes" },
    ],
    caps: &["alerts-ro"],
    effect: Effect::Read,
    output: OutputKind::JsonLines,
};

impl Tool for Alerts {
    fn spec(&self) -> &ToolSpec {
        &ALERTS_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let a = caps.alerts()?;
        if inv.flag("silences") {
            let mut out = Vec::new();
            for s in a.silences()? {
                let v: Value = serde_json::from_str(&s).unwrap_or_default();
                let m: Vec<String> = v["matchers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|m| {
                        format!(
                            "{}{}{}",
                            m["name"].as_str().unwrap_or(""),
                            if m["isEqual"] == false { "!=" } else { "=" },
                            m["value"].as_str().unwrap_or("")
                        )
                    })
                    .collect();
                out.push(format!(
                    "{:<8} jusqu'à {}  {}  — {} ({})",
                    v["status"]["state"].as_str().unwrap_or("?"),
                    v["endsAt"].as_str().unwrap_or("?"),
                    m.join(","),
                    v["comment"].as_str().unwrap_or(""),
                    v["createdBy"].as_str().unwrap_or("")
                ));
            }
            return Ok(Output::text(if out.is_empty() { "aucun silence\n".into() } else { out.join("\n") + "\n" }));
        }
        let matchers: Vec<String> = inv.all("match").into_iter().map(str::to_string).collect();
        let mut out = Vec::new();
        for s in a.alerts(&matchers, !inv.flag("all"))? {
            let v: Value = serde_json::from_str(&s).unwrap_or_default();
            let l = &v["labels"];
            let extra: Vec<String> = l
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(k, _)| *k != "alertname" && *k != "severity")
                .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("")))
                .collect();
            out.push(format!(
                "{:<10} {:<9} {:<28} depuis {}  {}\n           {}",
                v["status"]["state"].as_str().unwrap_or("?"),
                l["severity"].as_str().unwrap_or("-"),
                l["alertname"].as_str().unwrap_or("?"),
                v["startsAt"].as_str().unwrap_or("?"),
                extra.join(" "),
                v["annotations"]["summary"].as_str().or(v["annotations"]["description"].as_str()).unwrap_or("")
            ));
        }
        Ok(Output::text(if out.is_empty() { "aucune alerte\n".into() } else { out.join("\n") + "\n" }))
    }
}

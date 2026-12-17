//! Capacités `metrics-ro` (API Prometheus) et `alerts-ro` (Alertmanager) : lecture seule.
//!
//! Seuls des endpoints de lecture **listés** sont appelés : `/api/v1/query`, `/api/v1/query_range`
//! (Prometheus), `/api/v2/alerts`, `/api/v2/silences` en GET (Alertmanager). Jamais
//! `/api/v1/admin/*` (suppression de séries), `/-/reload`, `/-/quit`, ni création de silence.
//! Une requête trop lourde est un effet de bord sur le backend : fenêtre, pas, nombre de points,
//! délai et taille de réponse sont plafonnés.

use crate::http::Auth;
use crate::http::Getter;
use raidee_plugin_api::{AlertsRo, LogsRo, MetricsRo, TimeRange, ToolError};
use std::path::PathBuf;
use std::time::Duration;

fn bearer(f: &Option<PathBuf>) -> Result<Option<String>, ToolError> {
    match f {
        Some(p) => std::fs::read_to_string(p).map(|s| Some(s.trim().to_string())).map_err(|e| ToolError::Target(format!("jeton : {e}"))),
        None => Ok(None),
    }
}

/// Prometheus (ou compatible : Thanos, Mimir, VictoriaMetrics).
#[derive(Debug, Clone)]
pub struct Prometheus {
    /// URL de base.
    pub url: String,
    /// Fichier de jeton (facultatif).
    pub token_file: Option<PathBuf>,
    /// Fenêtre maximale d'une requête sur une plage.
    pub max_range: Duration,
    /// Pas minimal.
    pub min_step: Duration,
    /// Nombre maximal de points par série.
    pub max_points: u64,
    getter: Getter,
}

impl Prometheus {
    /// Avec les plafonds par défaut (7 j, 15 s, 11 000 points, 20 s, 8 Mio).
    pub fn new(url: &str, token_file: Option<PathBuf>, ca_file: Option<PathBuf>) -> Result<Prometheus, String> {
        Ok(Prometheus {
            url: url.trim_end_matches('/').to_string(),
            token_file,
            max_range: Duration::from_secs(7 * 86400),
            min_step: Duration::from_secs(15),
            max_points: 11_000,
            getter: Getter::new(ca_file.as_deref(), Duration::from_secs(25), 8 << 20)?,
        })
    }
}

impl MetricsRo for Prometheus {
    fn query(&self, promql: &str, at: Option<u64>) -> Result<String, ToolError> {
        let mut q = vec![("query", promql.to_string()), ("timeout", "20s".to_string())];
        if let Some(t) = at {
            q.push(("time", t.to_string()));
        }
        let b = self.getter.get(&format!("{}/api/v1/query", self.url), &q, bearer(&self.token_file)?.as_deref())?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    fn query_range(&self, promql: &str, range: TimeRange, step_s: u32) -> Result<String, ToolError> {
        let span = range.end.saturating_sub(range.start);
        if span > self.max_range.as_secs() {
            return Err(ToolError::Denied(format!("fenêtre trop large (max {} h)", self.max_range.as_secs() / 3600)));
        }
        let step = u64::from(step_s).max(self.min_step.as_secs()).max(span / self.max_points + 1);
        let q = [
            ("query", promql.to_string()),
            ("start", range.start.to_string()),
            ("end", range.end.to_string()),
            ("step", step.to_string()),
            ("timeout", "20s".to_string()),
        ];
        let b = self.getter.get(&format!("{}/api/v1/query_range", self.url), &q, bearer(&self.token_file)?.as_deref())?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }
}

/// Alertmanager (API v2).
#[derive(Debug, Clone)]
pub struct Alertmanager {
    /// URL de base.
    pub url: String,
    /// Fichier de jeton (facultatif).
    pub token_file: Option<PathBuf>,
    getter: Getter,
}

impl Alertmanager {
    /// Client.
    pub fn new(url: &str, token_file: Option<PathBuf>, ca_file: Option<PathBuf>) -> Result<Alertmanager, String> {
        Ok(Alertmanager {
            url: url.trim_end_matches('/').to_string(),
            token_file,
            getter: Getter::new(ca_file.as_deref(), Duration::from_secs(15), 8 << 20)?,
        })
    }
}

impl AlertsRo for Alertmanager {
    fn alerts(&self, matchers: &[String], active_only: bool) -> Result<Vec<String>, ToolError> {
        let mut q: Vec<(&str, String)> = matchers.iter().map(|m| ("filter", m.clone())).collect();
        if active_only {
            q.extend([("active", "true".into()), ("silenced", "false".into()), ("inhibited", "false".into())]);
        }
        let b = self.getter.get(&format!("{}/api/v2/alerts", self.url), &q, bearer(&self.token_file)?.as_deref())?;
        let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| ToolError::Target(e.to_string()))?;
        Ok(v.as_array().into_iter().flatten().map(|a| a.to_string()).collect())
    }

    fn silences(&self) -> Result<Vec<String>, ToolError> {
        let b = self.getter.get(&format!("{}/api/v2/silences", self.url), &[], bearer(&self.token_file)?.as_deref())?;
        let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| ToolError::Target(e.to_string()))?;
        Ok(v.as_array().into_iter().flatten().map(|a| a.to_string()).collect())
    }
}

/// Plafonds communs des puits de logs.
const MAX_LOG_RANGE_S: u64 = 24 * 3600;
const MAX_LOG_LINES: u32 = 5000;

/// Loki (directement, ou via le proxy de datasources de Grafana) : `query_range` uniquement.
#[derive(Debug, Clone)]
pub struct Loki {
    /// URL de base (Loki, ou `…/api/datasources/proxy/uid/<uid>`).
    pub url: String,
    /// Fichier de jeton porteur (facultatif ; jeton Viewer de Grafana via le proxy).
    pub token_file: Option<PathBuf>,
    getter: Getter,
}

impl Loki {
    /// Client.
    pub fn new(url: &str, token_file: Option<PathBuf>, ca_file: Option<PathBuf>) -> Result<Loki, String> {
        Ok(Loki {
            url: url.trim_end_matches('/').to_string(),
            token_file,
            getter: Getter::new(ca_file.as_deref(), Duration::from_secs(30), 16 << 20)?,
        })
    }
}

impl LogsRo for Loki {
    fn search(&self, query: &str, range: TimeRange, limit: u32) -> Result<Vec<String>, ToolError> {
        if range.end.saturating_sub(range.start) > MAX_LOG_RANGE_S {
            return Err(ToolError::Denied("fenêtre trop large (24 h max)".into()));
        }
        let q = [
            ("query", query.to_string()),
            ("start", format!("{}000000000", range.start)),
            ("end", format!("{}000000000", range.end)),
            ("limit", limit.clamp(1, MAX_LOG_LINES).to_string()),
            ("direction", "backward".to_string()),
        ];
        let b = self.getter.get(&format!("{}/loki/api/v1/query_range", self.url), &q, bearer(&self.token_file)?.as_deref())?;
        let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| ToolError::Target(e.to_string()))?;
        if v["data"]["resultType"] != "streams" {
            return Ok(vec![v["data"].to_string()]);
        }
        let mut out: Vec<(String, String)> = Vec::new();
        for s in v["data"]["result"].as_array().into_iter().flatten() {
            for val in s["values"].as_array().into_iter().flatten() {
                let ts = val[0].as_str().unwrap_or("0").to_string();
                out.push((ts.clone(), serde_json::json!({"ts_ns": ts, "labels": s["stream"], "line": val[1]}).to_string()));
            }
        }
        out.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(b.0.cmp(&a.0)));
        Ok(out.into_iter().map(|(_, l)| l).collect())
    }
}

/// Graylog : `GET /api/search/universal/relative` uniquement (lecture), jeton d'accès en
/// authentification basique (`<jeton>:token`) d'un utilisateur au rôle de recherche minimal.
#[derive(Debug, Clone)]
pub struct Graylog {
    /// URL de base.
    pub url: String,
    /// Fichier du jeton d'accès Graylog.
    pub token_file: PathBuf,
    getter: Getter,
}

impl Graylog {
    /// Client.
    pub fn new(url: &str, token_file: PathBuf, ca_file: Option<PathBuf>) -> Result<Graylog, String> {
        Ok(Graylog {
            url: url.trim_end_matches('/').to_string(),
            token_file,
            getter: Getter::new(ca_file.as_deref(), Duration::from_secs(30), 16 << 20)?,
        })
    }
}

impl LogsRo for Graylog {
    fn search(&self, query: &str, range: TimeRange, limit: u32) -> Result<Vec<String>, ToolError> {
        let span = range.end.saturating_sub(range.start).max(1);
        if span > MAX_LOG_RANGE_S {
            return Err(ToolError::Denied("fenêtre trop large (24 h max)".into()));
        }
        let token = std::fs::read_to_string(&self.token_file).map_err(|e| ToolError::Target(format!("jeton : {e}")))?;
        let q = [
            ("query", query.to_string()),
            ("range", span.to_string()),
            ("limit", limit.clamp(1, MAX_LOG_LINES).to_string()),
            ("sort", "timestamp:desc".to_string()),
        ];
        let b = self.getter.get_auth(
            &format!("{}/api/search/universal/relative", self.url),
            &q,
            Auth::Basic(token.trim().to_string(), "token".into()),
        )?;
        let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| ToolError::Target(e.to_string()))?;
        Ok(v["messages"].as_array().into_iter().flatten().map(|m| m["message"].to_string()).collect())
    }
}

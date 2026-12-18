//! Capacités `metrics-ro` (API Prometheus) et `alerts-ro` (Alertmanager) : lecture seule.
//!
//! Seuls des endpoints de lecture **listés** sont appelés : `/api/v1/query`, `/api/v1/query_range`
//! (Prometheus), `/api/v2/alerts`, `/api/v2/silences` en GET (Alertmanager). Jamais
//! `/api/v1/admin/*` (suppression de séries), `/-/reload`, `/-/quit`, ni création de silence.
//! Une requête trop lourde est un effet de bord sur le backend : fenêtre, pas, nombre de points,
//! délai et taille de réponse sont plafonnés.
//!
//! Backends multi-tenant (Grafana Mimir, Loki, l'Alertmanager de Mimir) : un [`Access`] ajoute
//! l'en-tête `X-Scope-OrgID` (tenant validé à la configuration : jeu de caractères de Mimir, pas
//! de CR/LF, longueur bornée) et une authentification porteuse ou basique dont le secret est lu
//! par référence ([`Secret`]) et retiré de tout message d'erreur.

use crate::http::Auth;
use crate::http::Getter;
use crate::secret::{Secret, scrub_error};
use raidee_plugin_api::{AlertsRo, LogsRo, MetricsRo, TimeRange, ToolError};
use std::path::PathBuf;
use std::time::Duration;

fn bearer(f: &Option<PathBuf>) -> Result<Option<String>, ToolError> {
    match f {
        Some(p) => std::fs::read_to_string(p).map(|s| Some(s.trim().to_string())).map_err(|e| ToolError::Target(format!("jeton : {e}"))),
        None => Ok(None),
    }
}

/// Longueur maximale d'un identifiant de tenant (celle de Mimir).
const MAX_TENANT: usize = 150;

/// Authentification d'un backend d'observabilité.
#[derive(Debug, Clone, Default)]
pub enum BackendAuth {
    /// Comportement historique : jeton porteur lu dans `token_file`, s'il y en a un.
    #[default]
    Legacy,
    /// `Authorization: Bearer <secret>`.
    Bearer(Secret),
    /// Authentification basique (Mimir derrière une passerelle : utilisateur = tenant,
    /// mot de passe = jeton).
    Basic {
        /// Utilisateur.
        user: String,
        /// Mot de passe, par référence.
        password: Secret,
    },
}

/// Accès à un backend : tenant (`X-Scope-OrgID`) et authentification.
#[derive(Debug, Clone, Default)]
pub struct Access {
    tenant: Option<String>,
    auth: BackendAuth,
}

/// Un identifiant de tenant valide : 1 à 150 caractères parmi ceux que Mimir admet
/// (`[A-Za-z0-9!-_.*'()]`), plus `|` (requêtes fédérées sur plusieurs tenants). Empêche
/// l'injection d'en-tête (CR/LF) et les valeurs démesurées.
pub fn valid_tenant(t: &str) -> Result<(), String> {
    let ok = |c: char| c.is_ascii_alphanumeric() || "!-_.*'()|".contains(c);
    if t.is_empty() || t.len() > MAX_TENANT || !t.chars().all(ok) || t == "." || t == ".." {
        return Err(format!("tenant invalide (1 à {MAX_TENANT} caractères parmi A-Z a-z 0-9 ! - _ . * ' ( ) |)"));
    }
    Ok(())
}

impl Access {
    /// Valide le tenant et l'utilisateur de l'authentification basique.
    pub fn new(tenant: Option<String>, auth: BackendAuth) -> Result<Access, String> {
        if let Some(t) = &tenant {
            valid_tenant(t)?;
        }
        if let BackendAuth::Basic { user, .. } = &auth {
            // `:` est le séparateur de l'en-tête basique ; les caractères de contrôle, une injection
            if user.is_empty() || user.len() > 256 || user.chars().any(|c| c == ':' || c.is_control()) {
                return Err("utilisateur invalide pour l'authentification basique".into());
            }
        }
        Ok(Access { tenant, auth })
    }

    /// GET authentifié, avec le tenant ; le secret n'apparaît dans aucune erreur.
    fn get(&self, getter: &Getter, url: &str, q: &[(&str, String)], legacy: &Option<PathBuf>) -> Result<Vec<u8>, ToolError> {
        let (auth, secrets) = match &self.auth {
            BackendAuth::Legacy => match bearer(legacy)? {
                Some(t) => (Auth::Bearer(t.clone()), vec![t]),
                None => (Auth::None, vec![]),
            },
            BackendAuth::Bearer(s) => {
                let t = s.read()?;
                (Auth::Bearer(t.clone()), vec![t])
            }
            BackendAuth::Basic { user, password } => {
                use base64::Engine;
                let p = password.read()?;
                // la forme encodée circule aussi : un backend qui la renverrait ne la ferait pas fuir
                let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{p}"));
                (Auth::Basic(user.clone(), p.clone()), vec![p, b64])
            }
        };
        let headers: Vec<(&str, String)> = self.tenant.iter().map(|t| ("X-Scope-OrgID", t.clone())).collect();
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        getter.get_with(url, q, auth, &headers).map_err(|e| scrub_error(e, &refs))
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
    access: Access,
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
            access: Access::default(),
            getter: Getter::new(ca_file.as_deref(), Duration::from_secs(25), 8 << 20)?,
        })
    }

    /// Tenant et authentification (Mimir) ; remplace le jeton de `token_file`.
    pub fn with_access(mut self, access: Access) -> Prometheus {
        self.access = access;
        self
    }
}

impl MetricsRo for Prometheus {
    fn query(&self, promql: &str, at: Option<u64>) -> Result<String, ToolError> {
        let mut q = vec![("query", promql.to_string()), ("timeout", "20s".to_string())];
        if let Some(t) = at {
            q.push(("time", t.to_string()));
        }
        let b = self.access.get(&self.getter, &format!("{}/api/v1/query", self.url), &q, &self.token_file)?;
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
        let b = self.access.get(&self.getter, &format!("{}/api/v1/query_range", self.url), &q, &self.token_file)?;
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
    access: Access,
    getter: Getter,
}

impl Alertmanager {
    /// Client.
    pub fn new(url: &str, token_file: Option<PathBuf>, ca_file: Option<PathBuf>) -> Result<Alertmanager, String> {
        Ok(Alertmanager {
            url: url.trim_end_matches('/').to_string(),
            token_file,
            access: Access::default(),
            getter: Getter::new(ca_file.as_deref(), Duration::from_secs(15), 8 << 20)?,
        })
    }

    /// Tenant et authentification (Alertmanager de Mimir) ; remplace le jeton de `token_file`.
    pub fn with_access(mut self, access: Access) -> Alertmanager {
        self.access = access;
        self
    }
}

impl AlertsRo for Alertmanager {
    fn alerts(&self, matchers: &[String], active_only: bool) -> Result<Vec<String>, ToolError> {
        let mut q: Vec<(&str, String)> = matchers.iter().map(|m| ("filter", m.clone())).collect();
        if active_only {
            q.extend([("active", "true".into()), ("silenced", "false".into()), ("inhibited", "false".into())]);
        }
        let b = self.access.get(&self.getter, &format!("{}/api/v2/alerts", self.url), &q, &self.token_file)?;
        let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| ToolError::Target(e.to_string()))?;
        Ok(v.as_array().into_iter().flatten().map(|a| a.to_string()).collect())
    }

    fn silences(&self) -> Result<Vec<String>, ToolError> {
        let b = self.access.get(&self.getter, &format!("{}/api/v2/silences", self.url), &[], &self.token_file)?;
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
    access: Access,
    getter: Getter,
}

impl Loki {
    /// Client.
    pub fn new(url: &str, token_file: Option<PathBuf>, ca_file: Option<PathBuf>) -> Result<Loki, String> {
        Ok(Loki {
            url: url.trim_end_matches('/').to_string(),
            token_file,
            access: Access::default(),
            getter: Getter::new(ca_file.as_deref(), Duration::from_secs(30), 16 << 20)?,
        })
    }

    /// Tenant et authentification (Loki multi-tenant) ; remplace le jeton de `token_file`.
    pub fn with_access(mut self, access: Access) -> Loki {
        self.access = access;
        self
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
        let b = self.access.get(&self.getter, &format!("{}/loki/api/v1/query_range", self.url), &q, &self.token_file)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// Un serveur HTTP d'un seul échange : renvoie la requête reçue (ligne + en-têtes).
    fn mock(status: &str, body: &'static str) -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").expect("test");
        let url = format!("http://{}", l.local_addr().expect("test"));
        let (tx, rx) = mpsc::channel();
        let status = status.to_string();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().expect("test");
            let mut buf = Vec::new();
            let mut b = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut b).expect("test");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&b[..n]);
            }
            let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        });
        (url, rx)
    }

    fn secret_file(name: &str, v: &str) -> Secret {
        let dir = std::env::temp_dir().join(format!("raidee-obs-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test");
        let f = dir.join(name);
        std::fs::write(&f, v).expect("test");
        Secret::File(f)
    }

    const OK: &str = r#"{"status":"success","data":{"resultType":"vector","result":[]}}"#;

    #[test]
    fn mimir_tenant_et_basique_envoyes() {
        let (url, rx) = mock("200 OK", OK);
        let access = Access::new(
            Some("team-a".into()),
            BackendAuth::Basic { user: "team-a".into(), password: secret_file("basic", "mimir-s3cret\n") },
        )
        .expect("test");
        let p = Prometheus::new(&format!("{url}/prometheus"), None, None).expect("test").with_access(access);
        p.query("up", None).expect("test");
        let req = rx.recv().expect("test").to_ascii_lowercase();
        assert!(req.starts_with("get /prometheus/api/v1/query?"), "{req}");
        assert!(req.contains("x-scope-orgid: team-a\r\n"), "{req}");
        // base64("team-a:mimir-s3cret")
        assert!(req.contains("authorization: basic dgvhbs1hom1pbwlylxmzy3jlda=="), "{req}");
    }

    #[test]
    fn porteur_et_alertmanager_avec_tenant() {
        let (url, rx) = mock("200 OK", "[]");
        let access = Access::new(Some("team-a|team-b".into()), BackendAuth::Bearer(secret_file("bearer", "tok-123"))).expect("test");
        let a = Alertmanager::new(&format!("{url}/alertmanager"), None, None).expect("test").with_access(access);
        a.silences().expect("test");
        let req = rx.recv().expect("test").to_ascii_lowercase();
        assert!(req.starts_with("get /alertmanager/api/v2/silences"), "{req}");
        assert!(req.contains("x-scope-orgid: team-a|team-b\r\n"), "{req}");
        assert!(req.contains("authorization: bearer tok-123\r\n"), "{req}");
    }

    #[test]
    fn compatibilite_sans_tenant() {
        let (url, rx) = mock("200 OK", OK);
        let tok = std::env::temp_dir().join(format!("raidee-obs-legacy-{}", std::process::id()));
        std::fs::write(&tok, "legacy-tok\n").expect("test");
        Prometheus::new(&url, Some(tok), None).expect("test").query("up", None).expect("test");
        let req = rx.recv().expect("test").to_ascii_lowercase();
        assert!(req.contains("authorization: bearer legacy-tok\r\n"), "{req}");
        assert!(!req.contains("x-scope-orgid"), "{req}");
    }

    #[test]
    fn tenant_invalide_refuse() {
        for t in ["", "a\r\nX-Injected: 1", "a\nb", "a b", "..", &"a".repeat(151), "é"] {
            assert!(Access::new(Some(t.to_string()), BackendAuth::Legacy).is_err(), "{t:?}");
        }
        assert!(Access::new(Some("tenant-1_A.(x)*'!".into()), BackendAuth::Legacy).is_ok());
        let pw = Secret::Env("X".into());
        for u in ["", "a:b", "a\r\nb"] {
            assert!(Access::new(None, BackendAuth::Basic { user: u.into(), password: pw.clone() }).is_err(), "{u:?}");
        }
    }

    /// Un backend qui renverrait l'en-tête d'authentification dans son erreur ne fait pas fuir le
    /// secret, ni en clair ni encodé.
    #[test]
    fn secret_absent_des_erreurs() {
        let (url, _rx) = mock("401 Unauthorized", r#"{"error":"bad creds mimir-s3cret dGVhbS1hOm1pbWlyLXMzY3JldA=="}"#);
        let access =
            Access::new(Some("team-a".into()), BackendAuth::Basic { user: "team-a".into(), password: secret_file("leak", "mimir-s3cret") })
                .expect("test");
        let e = Prometheus::new(&url, None, None)
            .expect("test")
            .with_access(access)
            .query("up", None)
            .expect_err("erreur attendue")
            .to_string();
        assert!(e.contains("401"), "{e}");
        assert!(!e.contains("mimir-s3cret") && !e.contains("dGVhbS1hOm1pbWlyLXMzY3JldA=="), "{e}");
        // secret illisible : l'erreur cite la référence, pas une valeur
        let access = Access::new(None, BackendAuth::Bearer(Secret::Env("RAIDEE_TEST_ABSENT_VAR".into()))).expect("test");
        let e = Prometheus::new(&url, None, None)
            .expect("test")
            .with_access(access)
            .query("up", None)
            .expect_err("erreur attendue")
            .to_string();
        assert!(e.contains("RAIDEE_TEST_ABSENT_VAR"), "{e}");
    }
}

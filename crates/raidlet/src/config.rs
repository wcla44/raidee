//! Configuration du raidlet et presets.
//!
//! La configuration locale est le **plafond** : le serveur peut demander moins, jamais plus.
//! Un preset est le minimum utile pour un type de cible.

use raidee_caps::journal::Journalctl;
use raidee_caps::net::{Allow, Prober};
use raidee_caps::vfs::{HostFs, VfsPolicy};
use raidee_plugin_api::{Plugin, Tool};
use raidee_plugin_host::LoadedPlugin;
use raidee_sandbox::{Caps, Sandbox};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Fichier de configuration complet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Identité et serveur.
    pub raidlet: Main,
    /// Cibles servies.
    #[serde(default)]
    pub target: BTreeMap<String, TargetCfg>,
    /// Plugins hors arbre (modules WASM, ADR 0024), épinglés par leur sha256.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub plugin: BTreeMap<String, PluginCfg>,
}

/// Un plugin hors arbre `[plugin.<nom>]` : un module WASM épinglé par son empreinte.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginCfg {
    /// Chemin absolu du module (`.wasm`).
    pub path: PathBuf,
    /// SHA-256 du module, en hexadécimal : vérifié AVANT toute analyse du module.
    pub sha256: String,
}

/// Plugins chargés, par nom.
pub type Plugins = BTreeMap<String, Arc<LoadedPlugin>>;

/// Section `[raidlet]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Main {
    /// Nom du raidlet (unique pour le serveur).
    pub name: String,
    /// URL du serveur (sinon : tirée du jeton `RAIDLET_JOIN`).
    #[serde(default)]
    pub server_url: String,
    /// Empreinte épinglée du certificat du serveur (sinon : jeton).
    #[serde(default)]
    pub server_cert_fp: String,
    /// Clé publique de signature des missions du serveur, base64 (sinon : jeton).
    #[serde(default)]
    pub server_signing_key: String,
    /// Clé PUBLIQUE de release (ADR 0016) : seules les releases qu'elle signe s'installent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_key: Option<String>,
    /// Socket de l'exécuteur privilégié (`raidlet native-serve`), si l'anneau native est activé.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_socket: Option<PathBuf>,
    /// Fichier de la clé privée (défaut : `<state_dir>/raidlet.key`, créée si absente). En
    /// Kubernetes : un Secret monté, pour garder la même identité d'un redémarrage à l'autre.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Répertoire d'état (clé, audit).
    #[serde(default = "default_state")]
    pub state_dir: PathBuf,
    /// Missions simultanées.
    #[serde(default = "default_in_flight")]
    pub max_in_flight: usize,
    /// Durée de vie maximale acceptée pour une mission.
    #[serde(default = "default_ttl")]
    pub max_mission_ttl_s: u64,
}

fn default_state() -> PathBuf {
    PathBuf::from("/var/lib/raidlet")
}
fn default_in_flight() -> usize {
    4
}
fn default_ttl() -> u64 {
    600
}

/// Une cible `[target.<nom>]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetCfg {
    /// Nature (« node »…), informative.
    pub kind: String,
    /// Capacités accordées.
    pub caps: Vec<String>,
    /// Anneaux acceptés : `sandbox` (défaut) ; `native` (actions en écriture, root, APRÈS validation
    /// humaine) seulement s'il est listé ici. Plafond local : le serveur ne peut pas l'imposer.
    #[serde(default = "default_rings")]
    pub rings: Vec<String>,
    /// Plugins hors arbre dont les outils sont proposés sur cette cible (déclarés dans
    /// `[plugin.<nom>]`). Un outil n'apparaît que si la cible accorde aussi ses capacités.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<String>,
    /// Politique `vfs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vfs: Option<VfsCfg>,
    /// Politique `net-probe`.
    #[serde(default, rename = "net-probe", skip_serializing_if = "Option::is_none")]
    pub net_probe: Option<NetCfg>,
    /// API Kubernetes.
    #[serde(default, rename = "k8s-ro", skip_serializing_if = "Option::is_none")]
    pub k8s_ro: Option<K8sCfg>,
    /// Prometheus.
    #[serde(default, rename = "metrics-ro", skip_serializing_if = "Option::is_none")]
    pub metrics_ro: Option<HttpCfg>,
    /// Alertmanager.
    #[serde(default, rename = "alerts-ro", skip_serializing_if = "Option::is_none")]
    pub alerts_ro: Option<HttpCfg>,
    /// Puits de logs (backend « loki » ou « graylog »).
    #[serde(default, rename = "logs-ro", skip_serializing_if = "Option::is_none")]
    pub logs_ro: Option<HttpCfg>,
    /// PostgreSQL en lecture (ADR 0023).
    #[serde(default, rename = "sql-ro", skip_serializing_if = "Option::is_none")]
    pub sql_ro: Option<SqlCfg>,
}

impl TargetCfg {
    /// La section HTTP d'une capacité d'observabilité.
    fn http_of(&self, cap: &str) -> Option<&HttpCfg> {
        match cap {
            "metrics-ro" => self.metrics_ro.as_ref(),
            "alerts-ro" => self.alerts_ro.as_ref(),
            "logs-ro" => self.logs_ro.as_ref(),
            _ => None,
        }
    }
}

/// `sql-ro` : une base PostgreSQL (ADR 0023). Exactement UNE source d'adresse et de compte ;
/// jamais de mot de passe en clair dans ce fichier (I3).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlCfg {
    /// DSN sans mot de passe (`host=… port=… dbname=… user=…` ou URL `postgresql://…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsn: Option<String>,
    /// Avec `dsn` : fichier du mot de passe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// Avec `dsn` : variable d'environnement du mot de passe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_env: Option<String>,
    /// Fichier contenant un DSN complet (mot de passe compris).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsn_file: Option<PathBuf>,
    /// Variable d'environnement contenant un DSN complet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsn_env: Option<String>,
    /// Fichier d'identifiants JSON (forme « base gérée » : user, password, database, writers…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_file: Option<PathBuf>,
    /// `verify-full` (défaut : TLS obligatoire, certificat et nom vérifiés) ou `disable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<String>,
    /// AC du serveur (sinon : magasin d'AC du système).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Durée maximale d'une instruction (défaut 5s, plafond 60s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_timeout: Option<String>,
    /// Lignes maximales d'un résultat (défaut 1000, plafond 100000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<u64>,
    /// Octets maximaux d'un résultat (défaut 4 Mio, plafond 16 Mio).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Délai de connexion (défaut 5s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout: Option<String>,
}

impl SqlCfg {
    /// Construit la capacité (sans se connecter) ; toute incohérence est une erreur.
    pub fn build(&self) -> Result<raidee_caps::sql::Postgres, String> {
        use raidee_caps::secret::Secret;
        use raidee_caps::sql::{Postgres, SqlPolicy, SqlSource, SqlTls};
        let password = Secret::from_fields("password", self.password_file.as_ref(), self.password_env.as_ref())?;
        let dsn_secret = Secret::from_fields("dsn", self.dsn_file.as_ref(), self.dsn_env.as_ref())?;
        let source = match (&self.dsn, dsn_secret, &self.credentials_file) {
            (Some(dsn), None, None) => SqlSource::Dsn { dsn: dsn.clone(), password },
            (None, Some(s), None) if password.is_none() => SqlSource::DsnSecret(s),
            (None, None, Some(f)) if password.is_none() => SqlSource::Credentials(f.clone()),
            (None, None, None) => return Err("une source requise : dsn, dsn_file, dsn_env ou credentials_file".into()),
            _ => return Err("une seule source : dsn (+ password_file/password_env), dsn_file, dsn_env ou credentials_file".into()),
        };
        let tls = match self.tls.as_deref() {
            None | Some("verify-full") => SqlTls::VerifyFull,
            Some("disable") => SqlTls::Disable,
            Some(o) => return Err(format!("tls : « verify-full » ou « disable » attendu, pas « {o} »")),
        };
        let dur = |v: &Option<String>, what: &str, d: std::time::Duration| match v {
            Some(s) => raidee_plugin_api::parse_duration(s).ok_or_else(|| format!("{what} : durée attendue (5s, 1m)")),
            None => Ok(d),
        };
        let def = SqlPolicy::default();
        let policy = SqlPolicy {
            statement_timeout: dur(&self.statement_timeout, "statement_timeout", def.statement_timeout)?,
            max_rows: self.max_rows.unwrap_or(def.max_rows),
            max_bytes: self.max_bytes.unwrap_or(def.max_bytes),
            connect_timeout: dur(&self.connect_timeout, "connect_timeout", def.connect_timeout)?,
        };
        Postgres::new(source, tls, self.ca_file.as_deref(), policy)
    }
}

/// `k8s-ro`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sCfg {
    /// Compte de service du pod (défaut).
    #[serde(default = "yes")]
    pub in_cluster: bool,
    /// Hors cluster : URL du serveur d'API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Hors cluster : fichier de jeton.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    /// Hors cluster : AC du serveur d'API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

fn default_rings() -> Vec<String> {
    vec!["sandbox".into()]
}

fn yes() -> bool {
    true
}

/// `metrics-ro` / `alerts-ro`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpCfg {
    /// URL de base.
    pub url: String,
    /// Fichier de jeton porteur (facultatif).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    /// AC (HTTPS avec certificat privé).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Informatif (prometheus, alertmanager…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// Plafonds (informatifs en J2 : les valeurs par défaut de la capacité s'appliquent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_range: Option<String>,
    /// Voir `max_range`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_step: Option<String>,
    /// Voir `max_range`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_series: Option<u64>,
    /// Voir `max_range`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    /// Tenant multi-tenant (Mimir, Loki, Alertmanager de Mimir) : en-tête `X-Scope-OrgID`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// `bearer` ou `basic` (défaut : porteur si un jeton est configuré).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// Utilisateur de l'authentification basique (défaut : le tenant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Jeton (ou mot de passe basique) lu dans cette variable d'environnement, au lieu de `token_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
}

impl HttpCfg {
    /// Tenant et authentification (metrics-ro, alerts-ro, logs-ro Loki) ; `None` : comportement
    /// historique (jeton porteur de `token_file`, sans tenant).
    pub fn access(&self) -> Result<Option<raidee_caps::obs::Access>, String> {
        use raidee_caps::obs::{Access, BackendAuth};
        use raidee_caps::secret::Secret;
        if self.tenant.is_none() && self.auth.is_none() && self.user.is_none() && self.token_env.is_none() {
            return Ok(None);
        }
        let secret = Secret::from_fields("jeton", self.token_file.as_ref(), self.token_env.as_ref())?;
        let auth = match (self.auth.as_deref(), secret) {
            (Some("basic"), Some(s)) => {
                let user = self.user.clone().or_else(|| self.tenant.clone()).ok_or("auth basic : user (ou tenant) requis")?;
                BackendAuth::Basic { user, password: s }
            }
            (Some("basic"), None) => return Err("auth basic : token_file ou token_env requis (mot de passe)".into()),
            (Some("bearer") | None, Some(s)) => BackendAuth::Bearer(s),
            (Some("bearer"), None) => return Err("auth bearer : token_file ou token_env requis".into()),
            (None, None) => BackendAuth::Legacy,
            (Some(o), _) => return Err(format!("auth : « bearer » ou « basic » attendu, pas « {o} »")),
        };
        if self.user.is_some() && !matches!(auth, BackendAuth::Basic { .. }) {
            return Err("user : seulement avec auth = \"basic\"".into());
        }
        Access::new(self.tenant.clone(), auth).map(Some)
    }
}

/// Politique `vfs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsCfg {
    /// Arborescences lisibles.
    pub trees: Vec<String>,
    /// Masques (préfixes absolus ou suffixes `*.key`).
    pub mask: Vec<String>,
}

/// Politique `net-probe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetCfg {
    /// Destinations autorisées.
    pub allow: Vec<String>,
}

/// Presets connus.
pub const PRESETS: &[&str] = &["node", "k8s", "grafana", "graylog"];

/// Presets qui ont besoin d'une URL et d'un jeton (`--url`, `--token-file`, dans l'ordre).
pub const PRESETS_WITH_BACKEND: &[&str] = &["grafana", "graylog"];

/// Le preset `k8s` : un cluster, lu par son API (compte de service, rôle `view`) et sondé de
/// l'intérieur (DNS et services du cluster).
pub fn preset_k8s() -> TargetCfg {
    TargetCfg {
        kind: "k8s".into(),
        caps: vec!["k8s-ro".into(), "net-probe".into()],
        rings: default_rings(),
        plugins: Vec::new(),
        vfs: None,
        net_probe: Some(NetCfg {
            allow: ["dns", "*.svc.cluster.local:*", "*.svc:*", "10.0.0.0/8:*", "172.16.0.0/12:*", "192.168.0.0/16:*"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }),
        k8s_ro: Some(K8sCfg { in_cluster: true, server: None, token_file: None, ca_file: None }),
        metrics_ro: None,
        alerts_ro: None,
        logs_ro: None,
        sql_ro: None,
    }
}

/// Le preset `node` : un serveur Linux, lu de l'intérieur.
pub fn preset_node() -> TargetCfg {
    TargetCfg {
        kind: "node".into(),
        caps: vec!["vfs".into(), "journal".into(), "systemd".into(), "net-probe".into()],
        rings: default_rings(),
        plugins: Vec::new(),
        vfs: Some(VfsCfg {
            trees: [
                "/etc",
                "/var/log",
                "/proc",
                "/sys/class/net",
                "/sys/block",
                "/sys/fs/cgroup",
                // cibles de liens courants de /etc (os-release, localtime, resolv.conf)
                "/usr/lib/os-release",
                "/usr/share/zoneinfo",
                "/run/systemd/resolve",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            mask: [
                "/etc/shadow",
                "/etc/shadow-",
                "/etc/gshadow",
                "/etc/gshadow-",
                "/etc/ssh/ssh_host_",
                "/etc/ssl/private",
                "/etc/raidlet",
                "/etc/krb5.keytab",
                "/root",
                "*.key",
                "*.pem",
                "*.keytab",
                "*.p12",
                "*.pfx",
                "*.kdbx",
                "*/environ",
                "*/mem",
                "*/auxv",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        }),
        k8s_ro: None,
        metrics_ro: None,
        alerts_ro: None,
        logs_ro: None,
        sql_ro: None,
        net_probe: Some(NetCfg {
            allow: ["dns", "127.0.0.0/8:*", "::1/128:*", "10.0.0.0/8:*", "172.16.0.0/12:*", "192.168.0.0/16:*"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }),
    }
}

/// Un preset par son nom.
pub fn preset(name: &str) -> Option<TargetCfg> {
    match name {
        "node" => Some(preset_node()),
        "k8s" => Some(preset_k8s()),
        _ => None,
    }
}

impl Config {
    /// Lit et valide un fichier ; complète les champs serveur depuis `RAIDLET_JOIN` si absents.
    pub fn load(path: &Path) -> Result<Config, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{} : {e}", path.display()))?;
        let mut c: Config = toml::from_str(&s).map_err(|e| format!("{} : {e}", path.display()))?;
        if let Some(t) = join_from_env() {
            let m = &mut c.raidlet;
            if m.server_url.is_empty() {
                m.server_url = t.url;
            }
            if m.server_cert_fp.is_empty() {
                m.server_cert_fp = t.fp;
            }
            if m.server_signing_key.is_empty() {
                m.server_signing_key = t.sk;
            }
        }
        if c.raidlet.server_url.is_empty() || c.raidlet.server_cert_fp.is_empty() || c.raidlet.server_signing_key.is_empty() {
            return Err("serveur inconnu : renseigner server_url/server_cert_fp/server_signing_key, ou RAIDLET_JOIN".into());
        }
        c.validate()?;
        Ok(c)
    }

    /// Validation : capacités connues, politiques présentes, règles analysables.
    pub fn validate(&self) -> Result<(), String> {
        if self.target.is_empty() {
            return Err("aucune cible configurée".into());
        }
        for (name, p) in &self.plugin {
            if !raidee_plugin_host::manifest::valid_name(name) {
                return Err(format!("plugin « {name} » : nom invalide ([a-z][a-z0-9-]{{0,31}})"));
            }
            if !p.path.is_absolute() {
                return Err(format!("plugin {name} : chemin absolu attendu ({})", p.path.display()));
            }
            if p.sha256.len() != 64 || !p.sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
                return Err(format!("plugin {name} : sha256 attendu (64 caractères hexadécimaux minuscules)"));
            }
        }
        for (name, t) in &self.target {
            for r in &t.rings {
                if r != "sandbox" && r != "native" {
                    return Err(format!("cible {name} : anneau inconnu : {r}"));
                }
            }
            for p in &t.plugins {
                if !self.plugin.contains_key(p) {
                    return Err(format!("cible {name} : plugin non déclaré : {p} (section [plugin.{p}] attendue)"));
                }
            }
            if t.rings.iter().any(|r| r == "native") && self.raidlet.native_socket.is_none() {
                return Err(format!("cible {name} : anneau native sans [raidlet] native_socket (exécuteur privilégié)"));
            }
            for c in &t.caps {
                if let Some(h) = t.http_of(c) {
                    h.access().map_err(|e| format!("cible {name} : {c} : {e}"))?;
                }
                match c.as_str() {
                    "vfs" if t.vfs.is_none() => return Err(format!("cible {name} : capacité vfs sans section [target.{name}.vfs]")),
                    "net-probe" if t.net_probe.is_none() => return Err(format!("cible {name} : capacité net-probe sans section")),
                    "k8s-ro" if t.k8s_ro.is_none() => return Err(format!("cible {name} : capacité k8s-ro sans section")),
                    "metrics-ro" if t.metrics_ro.is_none() => return Err(format!("cible {name} : capacité metrics-ro sans section (url)")),
                    "alerts-ro" if t.alerts_ro.is_none() => return Err(format!("cible {name} : capacité alerts-ro sans section (url)")),
                    "logs-ro" if t.logs_ro.is_none() => return Err(format!("cible {name} : capacité logs-ro sans section (url, backend)")),
                    "logs-ro" if !matches!(t.logs_ro.as_ref().and_then(|h| h.backend.as_deref()), Some("loki" | "graylog")) => {
                        return Err(format!("cible {name} : logs-ro : backend « loki » ou « graylog » attendu"));
                    }
                    "logs-ro"
                        if t.logs_ro.as_ref().and_then(|h| h.backend.as_deref()) == Some("graylog")
                            && t.logs_ro.as_ref().and_then(|h| h.token_file.as_ref()).is_none() =>
                    {
                        return Err(format!("cible {name} : logs-ro graylog : token_file requis"));
                    }
                    "logs-ro"
                        if t.logs_ro.as_ref().is_some_and(|h| {
                            h.backend.as_deref() == Some("graylog")
                                && (h.tenant.is_some() || h.auth.is_some() || h.user.is_some() || h.token_env.is_some())
                        }) =>
                    {
                        return Err(format!(
                            "cible {name} : logs-ro graylog : ni tenant, ni auth, ni user, ni token_env (token_file seul)"
                        ));
                    }
                    "sql-ro" => {
                        let q = t.sql_ro.as_ref().ok_or_else(|| format!("cible {name} : capacité sql-ro sans section"))?;
                        q.build().map_err(|e| format!("cible {name} : sql-ro : {e}"))?;
                    }
                    "vfs" | "journal" | "systemd" | "net-probe" | "k8s-ro" | "metrics-ro" | "alerts-ro" | "logs-ro" => {}
                    other => return Err(format!("cible {name} : capacité inconnue ou non disponible : {other}")),
                }
            }
            if let Some(n) = &t.net_probe {
                for r in &n.allow {
                    Allow::parse(r).map_err(|e| format!("cible {name} : {e}"))?;
                }
            }
        }
        Ok(())
    }

    /// Texte TOML commenté.
    pub fn to_commented_toml(&self) -> String {
        let body = toml::to_string_pretty(self).unwrap_or_default();
        format!(
            "# raidlet — configuration générée (raidlet install / init).\n\
             # Cette configuration est le PLAFOND de ce que ce raidlet accepte : le serveur peut\n\
             # demander moins, jamais plus. Voir docs/config.md.\n\n{body}"
        )
    }
}

/// Le jeton d'enrôlement passé par l'environnement (`RAIDLET_JOIN`), s'il y en a un.
pub fn join_from_env() -> Option<raidee_trust::JoinToken> {
    std::env::var("RAIDLET_JOIN").ok().filter(|s| !s.trim().is_empty()).and_then(|s| raidee_trust::JoinToken::decode(&s).ok())
}

/// Construit les capacités et la sandbox d'une cible. Une capacité qui ne peut pas être construite
/// (pas dans un pod, URL invalide…) est absente, et ses outils aussi ; l'erreur est journalisée.
/// Les outils des plugins hors arbre listés par la cible s'ajoutent aux outils intégrés.
pub fn build_sandbox(t: &TargetCfg, plugins: &Plugins) -> Sandbox {
    let mut caps = Caps::default();
    let warn = |c: &str, e: String| eprintln!("! capacité {c} indisponible : {e}");
    for c in &t.caps {
        match c.as_str() {
            "vfs" => {
                if let Some(v) = &t.vfs {
                    caps.vfs = Some(Arc::new(HostFs {
                        policy: VfsPolicy { trees: v.trees.iter().map(PathBuf::from).collect(), mask: v.mask.clone() },
                    }));
                }
            }
            "journal" => caps.journal = Some(Arc::new(Journalctl::default())),
            "systemd" => caps.units = Some(Arc::new(raidee_caps::systemd::Systemctl::default())),
            "k8s-ro" => {
                if let Some(k) = &t.k8s_ro {
                    let api = match (&k.server, k.in_cluster) {
                        (Some(s), _) => raidee_caps::k8s::K8sApi::new(
                            s,
                            k.token_file.clone().unwrap_or_default(),
                            k.ca_file.clone().unwrap_or_default(),
                        ),
                        (None, _) => raidee_caps::k8s::K8sApi::in_cluster(),
                    };
                    match api {
                        Ok(a) => caps.k8s = Some(Arc::new(a)),
                        Err(e) => warn("k8s-ro", e),
                    }
                }
            }
            "metrics-ro" => {
                if let Some(h) = &t.metrics_ro {
                    let r = raidee_caps::obs::Prometheus::new(&h.url, h.token_file.clone(), h.ca_file.clone()).and_then(|p| {
                        Ok(match h.access()? {
                            Some(a) => p.with_access(a),
                            None => p,
                        })
                    });
                    match r {
                        Ok(p) => caps.metrics = Some(Arc::new(p)),
                        Err(e) => warn("metrics-ro", e),
                    }
                }
            }
            "logs-ro" => {
                if let Some(h) = &t.logs_ro {
                    let r: Result<Arc<dyn raidee_plugin_api::LogsRo>, String> = match h.backend.as_deref() {
                        Some("graylog") => {
                            raidee_caps::obs::Graylog::new(&h.url, h.token_file.clone().unwrap_or_default(), h.ca_file.clone())
                                .map(|g| Arc::new(g) as _)
                        }
                        _ => raidee_caps::obs::Loki::new(&h.url, h.token_file.clone(), h.ca_file.clone())
                            .and_then(|l| {
                                Ok(match h.access()? {
                                    Some(a) => l.with_access(a),
                                    None => l,
                                })
                            })
                            .map(|g| Arc::new(g) as _),
                    };
                    match r {
                        Ok(l) => caps.logs = Some(l),
                        Err(e) => warn("logs-ro", e),
                    }
                }
            }
            "alerts-ro" => {
                if let Some(h) = &t.alerts_ro {
                    let r = raidee_caps::obs::Alertmanager::new(&h.url, h.token_file.clone(), h.ca_file.clone()).and_then(|a| {
                        Ok(match h.access()? {
                            Some(x) => a.with_access(x),
                            None => a,
                        })
                    });
                    match r {
                        Ok(a) => caps.alerts = Some(Arc::new(a)),
                        Err(e) => warn("alerts-ro", e),
                    }
                }
            }
            "sql-ro" => {
                if let Some(q) = &t.sql_ro {
                    match q.build() {
                        Ok(p) => caps.sql = Some(Arc::new(p)),
                        Err(e) => warn("sql-ro", e),
                    }
                }
            }
            "net-probe" => {
                if let Some(n) = &t.net_probe {
                    caps.net = Some(Arc::new(Prober { allow: n.allow.iter().filter_map(|r| Allow::parse(r).ok()).collect() }));
                }
            }
            _ => {}
        }
    }
    let mut tools = all_tools();
    // `validate` garantit que chaque plugin listé est déclaré, et `load_plugins` qu'il est chargé
    for p in t.plugins.iter().filter_map(|p| plugins.get(p)) {
        tools.extend(p.tools());
    }
    Sandbox::new(caps, tools)
}

/// Lit, vérifie et charge les plugins hors arbre déclarés (ADR 0024). **Fail-closed** : un module
/// absent, trop gros, dont l'empreinte diffère, ou que l'hôte refuse (import interdit, manifeste
/// invalide, nom réservé…) fait échouer le démarrage, avec la raison. Aucun plugin à moitié chargé.
///
/// Ce que l'ordre des opérations empêche : le module est lu UNE fois en mémoire, l'empreinte est
/// calculée sur ces octets-là, puis ces MÊMES octets sont analysés (pas de fenêtre entre la
/// vérification et l'usage) ; rien n'est analysé avant que l'empreinte ne corresponde.
pub fn load_plugins(cfg: &Config) -> Result<Plugins, String> {
    use std::io::Read;
    let limits = raidee_plugin_host::Limits::default();
    // noms réservés : outils intégrés, programmes de la sandbox, puis outils des plugins déjà chargés
    let mut reserved: Vec<String> = all_tools().iter().map(|t| t.spec().name.to_string()).collect();
    reserved.extend(raidee_sandbox::reserved_command_names());
    let mut out = Plugins::new();
    for (name, p) in &cfg.plugin {
        let err = |e: String| format!("plugin {name} ({}) : {e}", p.path.display());
        let meta = std::fs::metadata(&p.path).map_err(|e| err(e.to_string()))?;
        if !meta.is_file() {
            return Err(err("fichier régulier attendu".into()));
        }
        let f = std::fs::File::open(&p.path).map_err(|e| err(e.to_string()))?;
        let mut bytes = Vec::new();
        // lecture bornée : un fichier qui grossit entre stat et lecture ne passe pas non plus
        f.take(limits.module_bytes as u64 + 1).read_to_end(&mut bytes).map_err(|e| err(e.to_string()))?;
        if bytes.len() > limits.module_bytes {
            return Err(err(format!("module de plus de {} octets", limits.module_bytes)));
        }
        let got = raidee_trust::sha256_hex(&bytes);
        if got != p.sha256 {
            return Err(err(format!("empreinte sha256 différente de celle épinglée (attendue {}, obtenue {got})", p.sha256)));
        }
        let names: Vec<&str> = reserved.iter().map(String::as_str).collect();
        let loaded = raidee_plugin_host::load(name, &bytes, &got, &names, limits).map_err(|e| e.to_string())?;
        reserved.extend(loaded.specs().iter().map(|s| s.name.to_string()));
        out.insert(name.clone(), Arc::new(loaded));
    }
    Ok(out)
}

/// Tous les outils des plugins compilés dans ce binaire (liste fermée, relue).
pub fn all_tools() -> Vec<Box<dyn Tool>> {
    let plugins: Vec<Box<dyn Plugin>> = vec![
        Box::new(raidee_plugin_sys::Sys),
        Box::new(raidee_plugin_logs::Logs),
        Box::new(raidee_plugin_net::Net),
        Box::new(raidee_plugin_obs::Obs),
        Box::new(raidee_plugin_files::Files),
        Box::new(raidee_plugin_k8s::K8s),
        Box::new(raidee_plugin_sql::Sql),
    ];
    plugins.iter().flat_map(|p| p.tools()).collect()
}

/// Une section HTTP minimale.
pub fn http(url: String, token_file: Option<PathBuf>, backend: &str) -> HttpCfg {
    HttpCfg {
        url,
        token_file,
        ca_file: None,
        backend: Some(backend.into()),
        max_range: None,
        min_step: None,
        max_series: None,
        timeout: None,
        tenant: None,
        auth: None,
        user: None,
        token_env: None,
    }
}

fn slug(s: &str) -> String {
    let s: String = s.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    s.trim_matches('-').to_string()
}

/// Cibles d'un preset « à backend » (grafana, graylog). Pour Grafana, les datasources sont
/// DÉCOUVERTES ici (GET /api/datasources avec le jeton Viewer) et figées dans la configuration :
/// la configuration reste le plafond, rien n'est ajouté plus tard en silence.
pub fn backend_targets(preset: &str, url: &str, token_file: &Path) -> Result<Vec<(String, TargetCfg)>, String> {
    let url = url.trim_end_matches('/').to_string();
    let base = |kind: &str, caps: &[&str]| TargetCfg {
        kind: kind.into(),
        caps: caps.iter().map(|c| c.to_string()).collect(),
        rings: default_rings(),
        plugins: Vec::new(),
        vfs: None,
        net_probe: None,
        k8s_ro: None,
        metrics_ro: None,
        alerts_ro: None,
        logs_ro: None,
        sql_ro: None,
    };
    match preset {
        "graylog" => {
            let mut t = base("graylog", &["logs-ro"]);
            t.logs_ro = Some(http(url, Some(token_file.to_path_buf()), "graylog"));
            Ok(vec![("graylog".into(), t)])
        }
        "grafana" => {
            let token = std::fs::read_to_string(token_file).map_err(|e| format!("{} : {e}", token_file.display()))?;
            let g = raidee_caps::http::Getter::new(None, std::time::Duration::from_secs(15), 4 << 20)?;
            let b = g.get(&format!("{url}/api/datasources"), &[], Some(token.trim())).map_err(|e| format!("Grafana : {e}"))?;
            let list: serde_json::Value = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for ds in list.as_array().into_iter().flatten() {
                let (Some(uid), Some(name), Some(ty)) = (ds["uid"].as_str(), ds["name"].as_str(), ds["type"].as_str()) else { continue };
                let proxy = format!("{url}/api/datasources/proxy/uid/{uid}");
                let id = format!("grafana-{}", slug(name));
                match ty {
                    "prometheus" => {
                        let mut t = base("prometheus", &["metrics-ro"]);
                        t.metrics_ro = Some(http(proxy, Some(token_file.to_path_buf()), "prometheus"));
                        out.push((id, t));
                    }
                    "loki" => {
                        let mut t = base("loki", &["logs-ro"]);
                        t.logs_ro = Some(http(proxy, Some(token_file.to_path_buf()), "loki"));
                        out.push((id, t));
                    }
                    _ => {}
                }
            }
            let mut t = base("alertmanager", &["alerts-ro"]);
            t.alerts_ro = Some(http(format!("{url}/api/alertmanager/grafana"), Some(token_file.to_path_buf()), "grafana-alerting"));
            out.push(("grafana-alerts".into(), t));
            Ok(out)
        }
        p => Err(format!("preset sans backend : {p}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un module de test de `tests/plugins/`, écrit dans un dossier temporaire ; renvoie (chemin, sha256).
    fn module(name: &str) -> (PathBuf, String) {
        let src = format!("{}/../../tests/plugins/{name}.wat", env!("CARGO_MANIFEST_DIR"));
        let bytes = wat::parse_file(&src).unwrap_or_else(|e| panic!("{src} : {e}"));
        let dir = std::env::temp_dir().join(format!("raidlet-plugin-{}", raidee_trust::random_b64(6)));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("{name}.wasm"));
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{e}"));
        (path, raidee_trust::sha256_hex(&bytes))
    }

    fn config(plugin: &str, path: PathBuf, sha256: String) -> Config {
        let mut node = preset_node();
        node.plugins = vec![plugin.into()];
        // une cible SANS vfs qui liste aussi le plugin
        let mut probe_only = preset_k8s();
        probe_only.kind = "probe".into();
        probe_only.caps = vec!["net-probe".into()];
        probe_only.k8s_ro = None;
        probe_only.plugins = vec![plugin.into()];
        Config {
            raidlet: Main {
                name: "r".into(),
                server_url: "https://x:1".into(),
                server_cert_fp: "sha256:00".into(),
                server_signing_key: "AAAA".into(),
                release_key: None,
                native_socket: None,
                key_file: None,
                state_dir: std::env::temp_dir(),
                max_in_flight: 1,
                max_mission_ttl_s: 60,
            },
            target: [("node".to_string(), node), ("net".to_string(), probe_only)].into_iter().collect(),
            plugin: [(plugin.to_string(), PluginCfg { path, sha256 })].into_iter().collect(),
        }
    }

    fn names(s: &Sandbox) -> Vec<&'static str> {
        s.tools().iter().map(|t| t.spec().name).collect()
    }

    #[test]
    fn a_pinned_plugin_loads_and_its_tools_follow_the_target_caps() {
        let (path, sha) = module("probe");
        let cfg = config("probe", path, sha);
        cfg.validate().unwrap_or_else(|e| panic!("{e}"));
        let plugins = load_plugins(&cfg).unwrap_or_else(|e| panic!("{e}"));
        let node = build_sandbox(&cfg.target["node"], &plugins);
        let net = build_sandbox(&cfg.target["net"], &plugins);
        assert!(names(&node).contains(&"probe-echo") && names(&node).contains(&"probe-declared"));
        assert!(names(&net).contains(&"probe-echo"));
        assert!(!names(&net).contains(&"probe-declared"), "vfs non accordée : l'outil est absent");
        // une cible qui ne liste pas le plugin n'a aucun de ses outils
        let bare = build_sandbox(&preset_node(), &plugins);
        assert!(!names(&bare).iter().any(|n| n.starts_with("probe-")));
        let o = node.run("probe-echo | tr a-z A-Z", raidee_sandbox::Budget::default()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(String::from_utf8_lossy(&o.stdout), "HELLO FROM WASM\n");
    }

    // ── cas d'attaque : le démarrage doit échouer, aucun outil de plugin n'est servi ──
    #[test]
    fn sha256_mismatch_refuses_to_start() {
        let (path, sha) = module("probe");
        let other = if sha.starts_with('0') { sha.replacen('0', "1", 1) } else { format!("0{}", &sha[1..]) };
        let e = load_plugins(&config("probe", path, other)).err().unwrap_or_default();
        assert!(e.contains("empreinte"), "{e}");
    }

    #[test]
    fn tampered_module_on_disk_refuses_to_start() {
        let (path, sha) = module("probe");
        let mut b = std::fs::read(&path).unwrap_or_default();
        b.push(0);
        let _ = std::fs::write(&path, b);
        assert!(load_plugins(&config("probe", path, sha)).is_err());
    }

    #[test]
    fn missing_file_wasi_import_and_shadowing_refuse_to_start() {
        let (path, sha) = module("probe");
        assert!(load_plugins(&config("probe", path.with_extension("absent"), sha)).is_err());
        let (path, sha) = module("wasi");
        assert!(load_plugins(&config("wasi", path, sha)).err().unwrap_or_default().contains("import refusé"));
        let (path, sha) = module("shadow");
        assert!(load_plugins(&config("shadow", path, sha)).err().unwrap_or_default().contains("réservé"));
    }

    #[test]
    fn bad_declarations_are_refused_by_validate() {
        let (path, sha) = module("probe");
        let mut c = config("probe", path.clone(), sha.clone());
        if let Some(t) = c.target.get_mut("node") {
            t.plugins.push("inconnu".into());
        }
        assert!(c.validate().is_err(), "plugin non déclaré");
        assert!(config("probe", PathBuf::from("rel/probe.wasm"), sha.clone()).validate().is_err(), "chemin relatif");
        assert!(config("probe", path.clone(), sha.to_uppercase()).validate().is_err(), "sha256 mal formé");
        assert!(config("probe", path.clone(), "abc".into()).validate().is_err(), "sha256 trop court");
        assert!(config("Probe", path, sha).validate().is_err(), "nom invalide");
    }

    fn cfg(target: &str) -> Result<Config, String> {
        let s =
            format!("[raidlet]\nname = \"r\"\nserver_url = \"wss://s\"\nserver_cert_fp = \"x\"\nserver_signing_key = \"y\"\n\n{target}");
        let c: Config = toml::from_str(&s).map_err(|e| e.to_string())?;
        c.validate()?;
        Ok(c)
    }

    #[test]
    fn mimir_tenant_et_auth() {
        let ok = cfg(r#"[target.mimir]
kind = "prometheus"
caps = ["metrics-ro"]
metrics-ro = { url = "https://mimir.example.internal/prometheus", tenant = "team-a", auth = "basic", token_env = "MIMIR_TOKEN" }
"#)
        .expect("test");
        assert!(build_sandbox(&ok.target["mimir"], &BTreeMap::new()).caps().metrics.is_some());
        // compatibilité : l'ancienne forme reste valide
        cfg("[target.p]\nkind = \"prometheus\"\ncaps = [\"metrics-ro\"]\nmetrics-ro = { url = \"http://p:9090\", token_file = \"/x\" }\n")
            .expect("test");
        for bad in [
            // injection d'en-tête par le tenant : refusée au chargement
            r#"metrics-ro = { url = "http://m", tenant = "a\r\nX-Evil: 1" }"#,
            r#"metrics-ro = { url = "http://m", tenant = "a b" }"#,
            r#"metrics-ro = { url = "http://m", auth = "basic", tenant = "t" }"#,
            r#"metrics-ro = { url = "http://m", auth = "bearer" }"#,
            r#"metrics-ro = { url = "http://m", auth = "digest", token_env = "T" }"#,
            r#"metrics-ro = { url = "http://m", token_env = "T", token_file = "/x" }"#,
            r#"metrics-ro = { url = "http://m", user = "u", token_env = "T" }"#,
        ] {
            let e = cfg(&format!("[target.m]\nkind = \"prometheus\"\ncaps = [\"metrics-ro\"]\n{bad}\n"));
            assert!(e.is_err(), "{bad}");
        }
        let e =
            cfg("[target.a]\nkind = \"alertmanager\"\ncaps = [\"alerts-ro\"]\nalerts-ro = { url = \"http://m\", tenant = \"a\\nb\" }\n");
        assert!(e.is_err());
        let e = cfg(
            "[target.g]\nkind = \"graylog\"\ncaps = [\"logs-ro\"]\nlogs-ro = { url = \"http://g\", backend = \"graylog\", token_file = \"/x\", tenant = \"t\" }\n",
        );
        assert!(e.is_err());
    }

    #[test]
    fn sql_ro_sources() {
        let t = |sql: &str| cfg(&format!("[target.pg]\nkind = \"postgres\"\ncaps = [\"sql-ro\"]\nsql-ro = {{ {sql} }}\n"));
        t(r#"dsn = "host=db.example.internal dbname=billing user=raidlet_ro", password_env = "PG_PW", tls = "disable""#).expect("test");
        t(r#"dsn_file = "/etc/raidlet/creds/pg.dsn", tls = "disable", statement_timeout = "10s", max_rows = 500"#).expect("test");
        t(r#"credentials_file = "/etc/raidlet/creds/pg.json", tls = "disable""#).expect("test");
        for bad in [
            "",
            r#"dsn = "host=h user=u password=hunter22", tls = "disable""#,
            r#"dsn = "postgresql://u:hunter22@h/db", tls = "disable""#,
            r#"dsn = "host=h", dsn_env = "X", tls = "disable""#,
            r#"dsn_file = "/x", password_env = "P", tls = "disable""#,
            r#"credentials_file = "/x", dsn_env = "X", tls = "disable""#,
            r#"dsn_env = "X", tls = "prefer""#,
            r#"dsn_env = "X", tls = "disable", statement_timeout = "5 seconds""#,
        ] {
            let e = t(bad);
            assert!(e.is_err(), "{bad}");
            assert!(!e.expect_err("erreur attendue").contains("hunter22"), "{bad}");
        }
        // champ inconnu (un `password` en clair) : refusé (l'erreur TOML cite la ligne du
        // fichier local, comme pour toute erreur de syntaxe ; rien ne part au serveur)
        assert!(t(r#"dsn_env = "X", tls = "disable", password = "hunter22""#).is_err());
        assert!(cfg("[target.pg]\nkind = \"postgres\"\ncaps = [\"sql-ro\"]\n").is_err());
    }
}

//! Configuration du raidlet et presets.
//!
//! La configuration locale est le **plafond** : le serveur peut demander moins, jamais plus.
//! Un preset est le minimum utile pour un type de cible.

use raidee_caps::journal::Journalctl;
use raidee_caps::net::{Allow, Prober};
use raidee_caps::vfs::{HostFs, VfsPolicy};
use raidee_plugin_api::{Plugin, Tool};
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
}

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
    }
}

/// Le preset `node` : un serveur Linux, lu de l'intérieur.
pub fn preset_node() -> TargetCfg {
    TargetCfg {
        kind: "node".into(),
        caps: vec!["vfs".into(), "journal".into(), "systemd".into(), "net-probe".into()],
        rings: default_rings(),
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
        for (name, t) in &self.target {
            for r in &t.rings {
                if r != "sandbox" && r != "native" {
                    return Err(format!("cible {name} : anneau inconnu : {r}"));
                }
            }
            if t.rings.iter().any(|r| r == "native") && self.raidlet.native_socket.is_none() {
                return Err(format!("cible {name} : anneau native sans [raidlet] native_socket (exécuteur privilégié)"));
            }
            for c in &t.caps {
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
pub fn build_sandbox(t: &TargetCfg) -> Sandbox {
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
                    match raidee_caps::obs::Prometheus::new(&h.url, h.token_file.clone(), h.ca_file.clone()) {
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
                        _ => raidee_caps::obs::Loki::new(&h.url, h.token_file.clone(), h.ca_file.clone()).map(|g| Arc::new(g) as _),
                    };
                    match r {
                        Ok(l) => caps.logs = Some(l),
                        Err(e) => warn("logs-ro", e),
                    }
                }
            }
            "alerts-ro" => {
                if let Some(h) = &t.alerts_ro {
                    match raidee_caps::obs::Alertmanager::new(&h.url, h.token_file.clone(), h.ca_file.clone()) {
                        Ok(a) => caps.alerts = Some(Arc::new(a)),
                        Err(e) => warn("alerts-ro", e),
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
    Sandbox::new(caps, all_tools())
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
        vfs: None,
        net_probe: None,
        k8s_ro: None,
        metrics_ro: None,
        alerts_ro: None,
        logs_ro: None,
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

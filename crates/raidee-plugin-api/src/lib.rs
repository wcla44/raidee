//! SDK des plugins : ce qu'un outil a le droit de voir et de faire.
//!
//! Un **plugin** regroupe des **outils** (commandes typées exposées dans la sandbox).
//! Un outil ne fait **aucune I/O directe** : il reçoit un [`CapSet`] et n'agit sur le monde qu'à
//! travers les poignées de capacités qui lui ont été accordées ([`VfsRo`], [`Journal`],
//! [`NetProbe`]…). Les implémentations de ces poignées vivent dans `raidee-caps`, qui est la
//! frontière de sécurité relue ; les plugins n'en dépendent jamais.
//!
//! La règle « pas d'I/O directe » est vérifiée par clippy (`plugins/clippy.toml`,
//! `disallowed-methods`) et, plus tard, par construction en compilant les plugins en composants
//! WASM. Voir `docs/plugins.md`.

use std::time::Duration;

pub use raidee_proto::Effect;

/// Nom stable d'une capacité (`"vfs"`, `"journal"`, `"net-probe"`…).
pub type CapName = &'static str;

/// Type d'un argument d'outil. Tous les arguments sont bornés : pas de chaîne libre non validée.
#[derive(Debug, Clone)]
pub enum ArgKind {
    /// Chaîne qui doit correspondre au motif (regex ancrée).
    Str {
        /// Motif de validation.
        pattern: &'static str,
    },
    /// Durée (« 15m », « 2h »), plafonnée.
    Duration {
        /// Maximum accepté.
        max: Duration,
    },
    /// Entier borné.
    Int {
        /// Minimum inclus.
        min: i64,
        /// Maximum inclus.
        max: i64,
    },
    /// Une valeur parmi une liste fermée.
    Enum(&'static [&'static str]),
    /// Drapeau booléen.
    Flag,
}

/// Spécification d'un argument.
#[derive(Debug, Clone)]
pub struct ArgSpec {
    /// Forme courte (`-n`), facultative.
    pub short: Option<char>,
    /// Nom (`--unit`).
    pub name: &'static str,
    /// Type et bornes.
    pub kind: ArgKind,
    /// Obligatoire ?
    pub required: bool,
    /// Aide.
    pub help: &'static str,
}

/// Format de sortie d'un outil.
#[derive(Debug, Clone, Copy)]
pub enum OutputKind {
    /// Texte, une ligne par enregistrement.
    Text,
    /// JSON Lines (un objet par ligne), pour `jq`.
    JsonLines,
}

/// Le contrat public d'un outil. C'est ce qui est relu, documenté et testé.
#[derive(Debug, Clone)]
pub struct ToolSpec {
    /// Nom de la commande dans la sandbox.
    pub name: &'static str,
    /// Une ligne d'aide.
    pub summary: &'static str,
    /// Arguments acceptés.
    pub args: &'static [ArgSpec],
    /// Capacités nécessaires : l'outil n'apparaît que si toutes sont accordées à la cible.
    pub caps: &'static [CapName],
    /// Effet maximal.
    pub effect: Effect,
    /// Format de sortie par défaut (`--json` bascule en JSON Lines si supporté).
    pub output: OutputKind,
}

/// Analyse et valide `args` (sans `argv[0]`) contre la spécification d'un outil.
///
/// Formes acceptées : `--nom valeur`, `--nom=valeur`, `--drapeau`, et des positionnels, affectés
/// dans l'ordre aux arguments non encore fournis. Toute valeur est validée (motif ancré, bornes,
/// liste fermée) ; un argument inconnu est refusé.
pub fn parse_args(spec: &ToolSpec, args: &[String]) -> Result<Invocation, ToolError> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let short = a.strip_prefix('-').filter(|r| r.chars().count() == 1 && !a.starts_with("--")).and_then(|r| r.chars().next());
        if let Some(c) = short {
            let arg = spec.args.iter().find(|x| x.short == Some(c)).ok_or_else(|| ToolError::BadArg(format!("option inconnue : -{c}")))?;
            let value = if matches!(arg.kind, ArgKind::Flag) {
                "true".to_string()
            } else {
                i += 1;
                args.get(i).cloned().ok_or_else(|| ToolError::BadArg(format!("-{c} attend une valeur")))?
            };
            out.push((arg.name.to_string(), value));
        } else if let Some(rest) = a.strip_prefix("--") {
            let (name, inline) = match rest.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (rest, None),
            };
            let arg = spec.args.iter().find(|x| x.name == name).ok_or_else(|| ToolError::BadArg(format!("option inconnue : --{name}")))?;
            let value = if matches!(arg.kind, ArgKind::Flag) {
                "true".to_string()
            } else if let Some(v) = inline {
                v
            } else {
                i += 1;
                args.get(i).cloned().ok_or_else(|| ToolError::BadArg(format!("--{name} attend une valeur")))?
            };
            out.push((name.to_string(), value));
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }
    let given: Vec<String> = out.iter().map(|(n, _)| n.clone()).collect();
    let mut free = spec.args.iter().filter(|x| !matches!(x.kind, ArgKind::Flag) && !given.iter().any(|n| n == x.name));
    for p in positional {
        let arg = free.next().ok_or_else(|| ToolError::BadArg(format!("argument en trop : {p}")))?;
        out.push((arg.name.to_string(), p));
    }
    for (name, value) in &out {
        let arg = spec.args.iter().find(|x| x.name == name).ok_or_else(|| ToolError::BadArg(name.clone()))?;
        validate(arg, value)?;
    }
    for a in spec.args.iter().filter(|a| a.required) {
        if !out.iter().any(|(n, _)| n == a.name) {
            return Err(ToolError::BadArg(format!("argument requis : {}", a.name)));
        }
    }
    Ok(Invocation { args: out, stdin: Vec::new() })
}

/// Durée textuelle (`30s`, `15m`, `2h`, `7d`) en secondes.
pub fn parse_duration(v: &str) -> Option<Duration> {
    let (num, unit) = v.split_at(v.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = num.parse().ok()?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    };
    Some(Duration::from_secs(n.checked_mul(mult)?))
}

fn validate(arg: &ArgSpec, v: &str) -> Result<(), ToolError> {
    let bad = |why: &str| ToolError::BadArg(format!("--{} {v:?} : {why}", arg.name));
    match &arg.kind {
        ArgKind::Str { pattern } => {
            let re = regex::Regex::new(&format!("^(?:{pattern})$")).map_err(|_| bad("motif invalide"))?;
            if !re.is_match(v) {
                return Err(bad("valeur refusée"));
            }
        }
        ArgKind::Duration { max } => {
            let d = parse_duration(v).ok_or_else(|| bad("durée attendue (30s, 15m, 2h, 7d)"))?;
            if d > *max {
                return Err(bad("durée trop longue"));
            }
        }
        ArgKind::Int { min, max } => {
            let n: i64 = v.parse().map_err(|_| bad("entier attendu"))?;
            if n < *min || n > *max {
                return Err(bad(&format!("hors bornes [{min}, {max}]")));
            }
        }
        ArgKind::Enum(values) => {
            if !values.contains(&v) {
                return Err(bad(&format!("valeurs possibles : {}", values.join(", "))));
            }
        }
        ArgKind::Flag => {}
    }
    Ok(())
}

/// Aide d'un outil, générée depuis sa spécification.
pub fn usage(spec: &ToolSpec) -> String {
    let mut s = format!("{} — {}\n\nusage : {}", spec.name, spec.summary, spec.name);
    for a in spec.args {
        let v = if matches!(a.kind, ArgKind::Flag) { String::new() } else { format!(" <{}>", a.name) };
        if a.required {
            s.push_str(&format!(" --{}{v}", a.name));
        } else {
            s.push_str(&format!(" [--{}{v}]", a.name));
        }
    }
    s.push_str("\n\n");
    for a in spec.args {
        let kind = match &a.kind {
            ArgKind::Str { .. } => "texte".to_string(),
            ArgKind::Duration { max } => format!("durée ≤ {}h", max.as_secs() / 3600),
            ArgKind::Int { min, max } => format!("{min}..{max}"),
            ArgKind::Enum(v) => v.join("|"),
            ArgKind::Flag => "drapeau".into(),
        };
        s.push_str(&format!("  --{:<10} {} ({kind})\n", a.name, a.help));
    }
    s.push_str(&format!("\neffet : {:?} · capacités : {}\n", spec.effect, spec.caps.join(", ")));
    s
}

impl Invocation {
    /// Première valeur d'un argument.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.args.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    /// Toutes les valeurs d'un argument répétable.
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.args.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
    }
    /// Drapeau présent ?
    pub fn flag(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
}

/// Arguments validés d'une invocation (déjà vérifiés contre la [`ToolSpec`] par la sandbox).
#[derive(Debug, Default)]
pub struct Invocation {
    /// Paires nom/valeur, dans l'ordre reçu.
    pub args: Vec<(String, String)>,
    /// Entrée standard, si l'outil la lit.
    pub stdin: Vec<u8>,
}

/// Erreurs d'un outil.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    /// Une capacité requise n'est pas accordée à cette cible.
    #[error("capacité non accordée : {0}")]
    MissingCap(CapName),
    /// Accès refusé par la politique de la capacité (chemin masqué, destination non autorisée…).
    #[error("refusé : {0}")]
    Denied(String),
    /// Argument invalide.
    #[error("argument invalide : {0}")]
    BadArg(String),
    /// Erreur de la cible (fichier absent, connexion refusée…).
    #[error("{0}")]
    Target(String),
}

/// Sortie d'un outil.
#[derive(Debug, Default)]
pub struct Output {
    /// Sortie standard.
    pub stdout: Vec<u8>,
    /// Erreur standard.
    pub stderr: Vec<u8>,
    /// Code de sortie.
    pub exit: i32,
}

impl Output {
    /// Succès avec ce texte.
    pub fn text(s: impl Into<String>) -> Output {
        Output { stdout: s.into().into_bytes(), stderr: Vec::new(), exit: 0 }
    }
}

/// Un outil : une commande typée, sans effet de bord, construite sur des capacités.
pub trait Tool: Send + Sync {
    /// Son contrat.
    fn spec(&self) -> &ToolSpec;
    /// L'exécuter.
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError>;
}

/// Un plugin : un ensemble d'outils d'un même domaine (sys, logs, net, k8s, sql…).
pub trait Plugin: Send + Sync {
    /// Nom du plugin.
    fn name(&self) -> &'static str;
    /// Ses outils.
    fn tools(&self) -> Vec<Box<dyn Tool>>;
}

// ---------------------------------------------------------------------------------------------
// Poignées de capacités. Implémentées par `raidee-caps` ; chacune applique sa propre politique
// (chemins autorisés, destinations, plafonds) avant de toucher au monde.
// ---------------------------------------------------------------------------------------------

/// Métadonnées d'une entrée de répertoire.
#[derive(Debug, Clone)]
pub struct DirEntry {
    /// Nom.
    pub name: String,
    /// Répertoire ?
    pub is_dir: bool,
    /// Taille en octets.
    pub size: u64,
}

/// Métadonnées d'un chemin.
#[derive(Debug, Clone)]
pub struct FileMeta {
    /// Répertoire ?
    pub is_dir: bool,
    /// Taille en octets (0 pour les pseudo-fichiers de /proc).
    pub size: u64,
    /// Permissions (bits bas du mode).
    pub mode: u32,
    /// Date de modification (secondes Unix).
    pub mtime: i64,
}

/// Un fichier ouvert en lecture seule.
pub trait ReadFile: std::io::Read + std::io::Seek + Send {}
impl<T: std::io::Read + std::io::Seek + Send> ReadFile for T {}

/// `vfs` : lecture de fichiers de la cible, selon une politique (arborescences autorisées,
/// fichiers réguliers uniquement, liens résolus avant masquage, ouverture non bloquante, plafonds).
pub trait VfsRo: Send + Sync {
    /// Lire un fichier (au plus `max` octets, depuis la fin si `tail`).
    fn read(&self, path: &str, max: u64, tail: bool) -> Result<Vec<u8>, ToolError>;
    /// Lister un répertoire.
    fn list(&self, path: &str) -> Result<Vec<DirEntry>, ToolError>;
    /// Métadonnées d'un chemin.
    fn stat(&self, path: &str) -> Result<FileMeta, ToolError>;
    /// Ouvrir un fichier en lecture seule (flux).
    fn open(&self, path: &str) -> Result<Box<dyn ReadFile>, ToolError>;
    /// Systèmes de fichiers montés, avec leur occupation (statvfs). Sans paramètre de chemin :
    /// ne révèle que des tailles, jamais de contenu.
    fn mounts(&self) -> Result<Vec<MountInfo>, ToolError>;
}

/// Un système de fichiers monté.
#[derive(Debug, Clone)]
pub struct MountInfo {
    /// Périphérique ou source.
    pub source: String,
    /// Point de montage.
    pub target: String,
    /// Type (ext4, xfs, tmpfs…).
    pub fstype: String,
    /// Options (ro, rw…).
    pub options: String,
    /// Octets au total, utilisés, disponibles (pour un non-root).
    pub bytes: Option<(u64, u64, u64)>,
    /// Inodes au total et libres.
    pub inodes: Option<(u64, u64)>,
}

/// `k8s-ro` : API Kubernetes en lecture. Seul GET existe ; la capacité refuse tout chemin hors
/// d'une liste fermée (jamais `secrets`, `exec`, `attach`, `portforward`, `proxy`, ni `watch`).
pub trait K8sRo: Send + Sync {
    /// GET `path` avec ces paramètres ; renvoie le corps (JSON, ou texte pour les logs).
    fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Vec<u8>, ToolError>;
}

/// Une unité systemd.
#[derive(Debug, Clone)]
pub struct UnitRow {
    /// Nom.
    pub name: String,
    /// loaded, not-found…
    pub load: String,
    /// active, inactive, failed…
    pub active: String,
    /// running, exited, dead…
    pub sub: String,
    /// Description.
    pub description: String,
}

/// `systemd` : état des unités, en lecture (`systemctl list-units` et `show`, argv fixe).
pub trait Units: Send + Sync {
    /// Unités d'un type (`service`, `timer`, `socket`, `mount`, `all`), toutes ou seulement en échec.
    fn list(&self, kind: &str, failed_only: bool) -> Result<Vec<UnitRow>, ToolError>;
    /// Propriétés d'une unité (liste fermée de propriétés utiles au diagnostic).
    fn show(&self, unit: &str) -> Result<Vec<(String, String)>, ToolError>;
}

/// Requête au journal.
#[derive(Debug, Clone, Default)]
pub struct JournalQuery {
    /// Unités systemd.
    pub units: Vec<String>,
    /// Depuis (secondes Unix).
    pub since: Option<u64>,
    /// Priorité maximale (0 = emerg … 7 = debug).
    pub priority: Option<u8>,
    /// Nombre maximal d'entrées.
    pub limit: u32,
}

/// `journal` : lecture du journal systemd (lecture seule, jamais `--vacuum`/`--rotate`).
pub trait Journal: Send + Sync {
    /// Entrées formatées (une par ligne, JSON).
    fn query(&self, q: &JournalQuery) -> Result<Vec<String>, ToolError>;
}

/// `net-probe` : sondes réseau bornées vers des destinations autorisées par la configuration.
pub trait NetProbe: Send + Sync {
    /// Résolution DNS.
    fn dns(&self, name: &str, rtype: &str) -> Result<Vec<String>, ToolError>;
    /// Ouverture puis fermeture d'une connexion TCP ; renvoie la latence.
    fn tcp(&self, host: &str, port: u16, timeout: Duration) -> Result<Duration, ToolError>;
    /// Poignée de main TLS ; renvoie la chaîne de certificats résumée.
    fn tls(&self, host: &str, port: u16, sni: Option<&str>) -> Result<String, ToolError>;
}

/// `http` : requêtes GET/HEAD uniquement, vers des URL autorisées.
pub trait HttpRo: Send + Sync {
    /// GET, corps plafonné.
    fn get(&self, url: &str, max: u64) -> Result<(u16, Vec<u8>), ToolError>;
}

/// Fenêtre temporelle d'une requête d'observabilité (secondes Unix).
#[derive(Debug, Clone, Copy)]
pub struct TimeRange {
    /// Début.
    pub start: u64,
    /// Fin.
    pub end: u64,
}

/// `metrics-ro` : API Prometheus en lecture (Prometheus, Thanos, Mimir, VictoriaMetrics…).
///
/// La politique de la capacité ne laisse passer que les endpoints de lecture (`query`,
/// `query_range`, `series`, `labels`, `metadata`, `targets`, `rules`, `alerts`) : jamais
/// `/api/v1/admin/*` (suppression de séries) ni `/-/reload`, `/-/quit`. Elle plafonne aussi le
/// coût : fenêtre maximale, pas minimal, nombre de séries, timeout, concurrence. Une requête trop
/// lourde est un effet de bord sur le backend.
pub trait MetricsRo: Send + Sync {
    /// Requête instantanée (PromQL) ; résultat JSON de l'API.
    fn query(&self, promql: &str, at: Option<u64>) -> Result<String, ToolError>;
    /// Requête sur une fenêtre.
    fn query_range(&self, promql: &str, range: TimeRange, step_s: u32) -> Result<String, ToolError>;
}

/// `logs-ro` : puits de logs en lecture (Loki, OpenSearch/Elasticsearch…).
///
/// Endpoints de recherche uniquement (jamais de suppression, `_delete_by_query`, `flush`),
/// motifs d'index autorisés, fenêtre et volume plafonnés.
pub trait LogsRo: Send + Sync {
    /// Requête dans le langage du backend (LogQL, requête Lucene/DSL) ; une entrée JSON par ligne.
    fn search(&self, query: &str, range: TimeRange, limit: u32) -> Result<Vec<String>, ToolError>;
}

/// `alerts-ro` : alerting en lecture (Alertmanager, Grafana alerting).
///
/// Lister les alertes et les silences, jamais en créer : un silence est une écriture, et il
/// masquerait une panne.
pub trait AlertsRo: Send + Sync {
    /// Alertes (actives par défaut), filtrées par correspondance d'étiquettes (`k=v`, `k=~re`).
    fn alerts(&self, matchers: &[String], active_only: bool) -> Result<Vec<String>, ToolError>;
    /// Silences en cours.
    fn silences(&self) -> Result<Vec<String>, ToolError>;
}

/// Une colonne d'un résultat SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlColumn {
    /// Nom (tel que renvoyé par le serveur ; peut être dupliqué).
    pub name: String,
    /// Nom du type PostgreSQL (`int8`, `text`, `jsonb`, `timestamptz`…).
    pub type_name: String,
}

/// Résultat borné d'une requête SQL : chaque valeur est sa représentation texte côté serveur
/// (`NULL` → `None`), quel que soit son type.
#[derive(Debug, Clone, Default)]
pub struct SqlRows {
    /// Colonnes, dans l'ordre.
    pub columns: Vec<SqlColumn>,
    /// Lignes (autant de valeurs que de colonnes).
    pub rows: Vec<Vec<Option<String>>>,
    /// Résultat tronqué, et pourquoi (plafond de lignes ou d'octets) ; `None` s'il est complet.
    pub truncated: Option<String>,
}

/// `sql-ro` : une base PostgreSQL en lecture (ADR 0023).
///
/// La destination et le compte viennent **uniquement** de la configuration de la cible. Chaque
/// requête est une instruction unique (protocole étendu), exécutée dans une transaction
/// `READ ONLY` annulée à la fin, sous `statement_timeout`, avec des plafonds de lignes et
/// d'octets ; et le compte est vérifié à chaque connexion : un rôle trop privilégié (superuser,
/// droits d'écriture, rôles prédéfinis dangereux…) est refusé.
pub trait SqlRo: Send + Sync {
    /// Exécute une instruction de lecture (`SELECT`, `WITH`, `VALUES`, `TABLE`, `SHOW`,
    /// `EXPLAIN`). `params` : paramètres `$1…`, toujours de type `text` (convertis par le
    /// serveur : `$1::int`).
    /// `max_rows` est ramené au plafond de la cible.
    fn query(&self, sql: &str, params: &[&str], max_rows: u64) -> Result<SqlRows, ToolError>;
    /// Vérifie la connexion et le compte ; renvoie un résumé (rôle, base, version).
    fn check(&self) -> Result<String, ToolError>;
}

/// L'ensemble des capacités accordées à une cible pour une mission.
#[derive(Default)]
pub struct CapSet<'a> {
    /// `vfs`
    pub vfs: Option<&'a dyn VfsRo>,
    /// `journal`
    pub journal: Option<&'a dyn Journal>,
    /// `net-probe`
    pub net: Option<&'a dyn NetProbe>,
    /// `http`
    pub http: Option<&'a dyn HttpRo>,
    /// `metrics-ro`
    pub metrics: Option<&'a dyn MetricsRo>,
    /// `logs-ro`
    pub logs: Option<&'a dyn LogsRo>,
    /// `alerts-ro`
    pub alerts: Option<&'a dyn AlertsRo>,
    /// `systemd`
    pub units: Option<&'a dyn Units>,
    /// `k8s-ro`
    pub k8s: Option<&'a dyn K8sRo>,
    /// `sql-ro`
    pub sql: Option<&'a dyn SqlRo>,
}

impl<'a> CapSet<'a> {
    /// `vfs`, ou [`ToolError::MissingCap`].
    pub fn vfs(&self) -> Result<&'a dyn VfsRo, ToolError> {
        self.vfs.ok_or(ToolError::MissingCap("vfs"))
    }
    /// `journal`, ou [`ToolError::MissingCap`].
    pub fn journal(&self) -> Result<&'a dyn Journal, ToolError> {
        self.journal.ok_or(ToolError::MissingCap("journal"))
    }
    /// `net-probe`, ou [`ToolError::MissingCap`].
    pub fn net(&self) -> Result<&'a dyn NetProbe, ToolError> {
        self.net.ok_or(ToolError::MissingCap("net-probe"))
    }
    /// `http`, ou [`ToolError::MissingCap`].
    pub fn http(&self) -> Result<&'a dyn HttpRo, ToolError> {
        self.http.ok_or(ToolError::MissingCap("http"))
    }
    /// `metrics-ro`, ou [`ToolError::MissingCap`].
    pub fn metrics(&self) -> Result<&'a dyn MetricsRo, ToolError> {
        self.metrics.ok_or(ToolError::MissingCap("metrics-ro"))
    }
    /// `logs-ro`, ou [`ToolError::MissingCap`].
    pub fn logs(&self) -> Result<&'a dyn LogsRo, ToolError> {
        self.logs.ok_or(ToolError::MissingCap("logs-ro"))
    }
    /// `k8s-ro`, ou [`ToolError::MissingCap`].
    pub fn k8s(&self) -> Result<&'a dyn K8sRo, ToolError> {
        self.k8s.ok_or(ToolError::MissingCap("k8s-ro"))
    }
    /// `systemd`, ou [`ToolError::MissingCap`].
    pub fn units(&self) -> Result<&'a dyn Units, ToolError> {
        self.units.ok_or(ToolError::MissingCap("systemd"))
    }
    /// `alerts-ro`, ou [`ToolError::MissingCap`].
    pub fn alerts(&self) -> Result<&'a dyn AlertsRo, ToolError> {
        self.alerts.ok_or(ToolError::MissingCap("alerts-ro"))
    }
    /// `sql-ro`, ou [`ToolError::MissingCap`].
    pub fn sql(&self) -> Result<&'a dyn SqlRo, ToolError> {
        self.sql.ok_or(ToolError::MissingCap("sql-ro"))
    }
}

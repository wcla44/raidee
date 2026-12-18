//! SDK invité des plugins **hors arbre** de raidee (ADR 0024).
//!
//! Un plugin hors arbre est un module WASM (`wasm32-unknown-unknown`, sans WASI) chargé par le
//! raidlet. Il n'a **aucune E/S** : ni fichiers, ni réseau, ni horloge, ni processus. Tout ce qu'il
//! sait du monde, il le demande à l'hôte par les capacités de la cible ([`caps`]), et seulement
//! celles que son manifeste déclare ET que la cible accorde. L'hôte refuse au chargement tout module
//! qui importe autre chose que ses deux fonctions : c'est ce qui fait tenir l'invariant I6 par
//! construction, quel que soit le code du plugin.
//!
//! ```ignore
//! use raidee_plugin_guest::{Arg, Effect, Invocation, Manifest, Output, Plugin, ToolDef, caps};
//!
//! struct Hello;
//! impl Plugin for Hello {
//!     fn manifest() -> Manifest {
//!         Manifest::new("hello", env!("CARGO_PKG_VERSION"))
//!             .tool(ToolDef::new("hello-os", "Distribution de la cible", Effect::Read).cap("vfs"))
//!     }
//!     fn run(inv: &Invocation) -> raidee_plugin_guest::Result<Output> {
//!         let text = caps::vfs_read("/etc/os-release", 64 << 10)?;
//!         Ok(Output::text(text))
//!     }
//! }
//! raidee_plugin_guest::export_plugin!(Hello);
//! ```
//!
//! Construction : `cargo build --release --target wasm32-unknown-unknown` (crate `cdylib`), puis
//! `sha256sum` du `.wasm` à épingler dans `raidlet.toml`. Voir `docs/plugins.md`.

pub use serde_json::{self, Value, json};

use serde::{Deserialize, Serialize};

/// Version de l'ABI que ce SDK parle (doit égaler celle de l'hôte).
pub const ABI_VERSION: u32 = 1;

// ---------------------------------------------------------------------------------------------
// Manifeste
// ---------------------------------------------------------------------------------------------

/// Effet maximal d'un outil. Il n'existe pas de variante d'écriture (I1).
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Lit un état sans le modifier.
    Read,
    /// Émet un trafic réseau borné vers des destinations autorisées.
    Probe,
}

/// Format de sortie.
#[derive(Debug, Clone, Copy, Serialize)]
pub enum Format {
    /// Texte.
    #[serde(rename = "text")]
    Text,
    /// JSON Lines.
    #[serde(rename = "jsonl")]
    JsonLines,
}

/// Le manifeste d'un plugin : son nom (celui déclaré dans `raidlet.toml`), sa version, ses outils.
#[derive(Debug, Clone, Serialize)]
pub struct Manifest {
    abi: u32,
    name: String,
    version: String,
    tools: Vec<ToolDef>,
}

impl Manifest {
    /// Nouveau manifeste.
    pub fn new(name: &str, version: &str) -> Manifest {
        Manifest { abi: ABI_VERSION, name: name.into(), version: version.into(), tools: Vec::new() }
    }
    /// Ajoute un outil.
    pub fn tool(mut self, t: ToolDef) -> Manifest {
        self.tools.push(t);
        self
    }
}

/// Un outil : une commande de la sandbox. Son nom ne doit masquer ni un outil intégré ni un
/// programme de la sandbox (préfixez-le du nom du plugin).
#[derive(Debug, Clone, Serialize)]
pub struct ToolDef {
    name: String,
    summary: String,
    effect: Effect,
    output: Format,
    caps: Vec<String>,
    args: Vec<Arg>,
}

impl ToolDef {
    /// Nouvel outil.
    pub fn new(name: &str, summary: &str, effect: Effect) -> ToolDef {
        ToolDef { name: name.into(), summary: summary.into(), effect, output: Format::Text, caps: Vec::new(), args: Vec::new() }
    }
    /// Capacité requise (`vfs`, `journal`, `systemd`, `net-probe`, `http`, `metrics-ro`,
    /// `logs-ro`, `alerts-ro`, `k8s-ro`). L'outil n'apparaît que sur les cibles qui l'accordent, et
    /// il ne peut appeler QUE les capacités déclarées ici.
    pub fn cap(mut self, c: &str) -> ToolDef {
        self.caps.push(c.into());
        self
    }
    /// Argument.
    pub fn arg(mut self, a: Arg) -> ToolDef {
        self.args.push(a);
        self
    }
    /// Sortie en JSON Lines.
    pub fn json_lines(mut self) -> ToolDef {
        self.output = Format::JsonLines;
        self
    }
}

/// Un argument, borné : l'hôte le valide AVANT d'appeler le plugin.
#[derive(Debug, Clone, Serialize)]
pub struct Arg {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    short: Option<String>,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    values: Option<Vec<String>>,
    required: bool,
    help: String,
}

impl Arg {
    fn base(name: &str, kind: &'static str) -> Arg {
        Arg {
            name: name.into(),
            short: None,
            kind,
            pattern: None,
            max_s: None,
            min: None,
            max: None,
            values: None,
            required: false,
            help: String::new(),
        }
    }
    /// Texte qui doit correspondre à `pattern` (regex, ancrée par l'hôte).
    pub fn str(name: &str, pattern: &str) -> Arg {
        Arg { pattern: Some(pattern.into()), ..Arg::base(name, "str") }
    }
    /// Durée (`30s`, `15m`, `2h`, `7d`) d'au plus `max_s` secondes.
    pub fn duration(name: &str, max_s: u64) -> Arg {
        Arg { max_s: Some(max_s), ..Arg::base(name, "duration") }
    }
    /// Entier dans `[min, max]`.
    pub fn int(name: &str, min: i64, max: i64) -> Arg {
        Arg { min: Some(min), max: Some(max), ..Arg::base(name, "int") }
    }
    /// Une valeur parmi `values`.
    pub fn one_of(name: &str, values: &[&str]) -> Arg {
        Arg { values: Some(values.iter().map(|v| v.to_string()).collect()), ..Arg::base(name, "enum") }
    }
    /// Drapeau.
    pub fn flag(name: &str) -> Arg {
        Arg::base(name, "flag")
    }
    /// Obligatoire.
    pub fn required(mut self) -> Arg {
        self.required = true;
        self
    }
    /// Forme courte (`-n`).
    pub fn short(mut self, c: char) -> Arg {
        self.short = Some(c.to_string());
        self
    }
    /// Aide.
    pub fn help(mut self, h: &str) -> Arg {
        self.help = h.into();
        self
    }
}

// ---------------------------------------------------------------------------------------------
// Invocation, sortie, erreurs
// ---------------------------------------------------------------------------------------------

/// Une invocation : l'outil appelé et ses arguments, déjà validés par l'hôte.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Invocation {
    /// Outil appelé.
    pub tool: String,
    /// Paires nom/valeur, dans l'ordre reçu.
    #[serde(default)]
    pub args: Vec<(String, String)>,
    /// Heure de l'hôte (secondes Unix) : le module n'a pas d'horloge.
    #[serde(default)]
    pub now: u64,
}

impl Invocation {
    /// Première valeur d'un argument.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.args.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    /// Toutes les valeurs d'un argument.
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.args.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
    }
    /// Drapeau présent ?
    pub fn flag(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
}

/// Sortie d'un outil.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Output {
    /// Sortie standard.
    pub stdout: String,
    /// Erreur standard.
    pub stderr: String,
    /// Code de sortie.
    pub exit: i32,
}

impl Output {
    /// Succès avec ce texte.
    pub fn text(s: impl Into<String>) -> Output {
        Output { stdout: s.into(), stderr: String::new(), exit: 0 }
    }
}

/// Erreur d'un outil ou d'un appel de capacité.
#[derive(Debug, Clone)]
pub enum Error {
    /// Refusé par la politique de la capacité, ou capacité non déclarée / non accordée.
    Denied(String),
    /// Paramètre invalide.
    BadArg(String),
    /// Erreur de la cible (fichier absent, connexion refusée…).
    Target(String),
    /// Trop d'appels de capacités dans cette invocation.
    Budget,
    /// Erreur de transport avec l'hôte.
    Host(String),
}

impl Error {
    /// Erreur de l'outil lui-même.
    pub fn msg(m: impl Into<String>) -> Error {
        Error::Target(m.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Denied(m) => write!(f, "refusé : {m}"),
            Error::BadArg(m) => write!(f, "argument invalide : {m}"),
            Error::Target(m) => f.write_str(m),
            Error::Budget => f.write_str("trop d'appels de capacités"),
            Error::Host(m) => write!(f, "hôte : {m}"),
        }
    }
}

/// Résultat d'un outil.
pub type Result<T> = std::result::Result<T, Error>;

/// Un plugin : son manifeste et l'exécution de ses outils.
pub trait Plugin {
    /// Le manifeste.
    fn manifest() -> Manifest;
    /// Exécute l'outil `inv.tool`.
    fn run(inv: &Invocation) -> Result<Output>;
}

// ---------------------------------------------------------------------------------------------
// Capacités
// ---------------------------------------------------------------------------------------------

/// Appels de capacités. Chacun passe par l'hôte, qui vérifie que l'outil l'a déclarée, que la
/// cible l'accorde, puis applique la politique de la capacité.
pub mod caps {
    use super::{Error, Result, Value, json};

    /// Appel brut : `{"cap": "…", "op": "…", …}` → `result`.
    pub fn call(req: &Value) -> Result<Value> {
        let resp = crate::abi::cap_call_bytes(req.to_string().as_bytes())?;
        let v: Value = serde_json::from_slice(&resp).map_err(|e| Error::Host(e.to_string()))?;
        if v["ok"].as_bool() == Some(true) {
            return Ok(v["result"].clone());
        }
        let m = v["message"].as_str().unwrap_or_default().to_string();
        Err(match v["error"].as_str().unwrap_or_default() {
            "denied" | "missing_cap" | "undeclared_cap" => Error::Denied(m),
            "bad_arg" | "bad_request" => Error::BadArg(m),
            "target" => Error::Target(m),
            _ => Error::Host(m),
        })
    }

    fn text(v: Value, k: &str) -> String {
        v[k].as_str().unwrap_or_default().to_string()
    }

    fn lines(v: Value) -> Vec<String> {
        v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    }

    /// `vfs` : lit un fichier (texte, au plus `max` octets ; l'hôte plafonne à 1 Mio).
    pub fn vfs_read(path: &str, max: u64) -> Result<String> {
        call(&json!({"cap": "vfs", "op": "read", "path": path, "max": max})).map(|v| text(v, "text"))
    }
    /// `vfs` : la fin d'un fichier.
    pub fn vfs_tail(path: &str, max: u64) -> Result<String> {
        call(&json!({"cap": "vfs", "op": "read", "path": path, "max": max, "tail": true})).map(|v| text(v, "text"))
    }
    /// `vfs` : liste un répertoire (`[{name, is_dir, size}]`).
    pub fn vfs_list(path: &str) -> Result<Value> {
        call(&json!({"cap": "vfs", "op": "list", "path": path}))
    }
    /// `vfs` : métadonnées (`{is_dir, size, mode, mtime}`).
    pub fn vfs_stat(path: &str) -> Result<Value> {
        call(&json!({"cap": "vfs", "op": "stat", "path": path}))
    }
    /// `journal` : entrées JSON du journal systemd.
    pub fn journal(units: &[&str], since: Option<u64>, priority: Option<u8>, limit: u32) -> Result<Vec<String>> {
        call(&json!({"cap": "journal", "op": "query", "units": units, "since": since, "priority": priority, "limit": limit})).map(lines)
    }
    /// `systemd` : unités d'un type.
    pub fn units_list(kind: &str, failed_only: bool) -> Result<Value> {
        call(&json!({"cap": "systemd", "op": "list", "kind": kind, "failed_only": failed_only}))
    }
    /// `systemd` : propriétés d'une unité (`[[clé, valeur]]`).
    pub fn units_show(unit: &str) -> Result<Value> {
        call(&json!({"cap": "systemd", "op": "show", "unit": unit}))
    }
    /// `net-probe` : résolution DNS.
    pub fn dns(name: &str, rtype: &str) -> Result<Vec<String>> {
        call(&json!({"cap": "net-probe", "op": "dns", "name": name, "rtype": rtype})).map(lines)
    }
    /// `net-probe` : connexion TCP ; latence en millisecondes.
    pub fn tcp(host: &str, port: u16, timeout_ms: u64) -> Result<f64> {
        call(&json!({"cap": "net-probe", "op": "tcp", "host": host, "port": port, "timeout_ms": timeout_ms}))
            .map(|v| v["latency_ms"].as_f64().unwrap_or_default())
    }
    /// `net-probe` : poignée de main TLS ; chaîne résumée.
    pub fn tls(host: &str, port: u16, sni: Option<&str>) -> Result<String> {
        call(&json!({"cap": "net-probe", "op": "tls", "host": host, "port": port, "sni": sni})).map(|v| text(v, "summary"))
    }
    /// `http` : GET vers une URL autorisée ; (statut, corps).
    pub fn http_get(url: &str, max: u64) -> Result<(u16, String)> {
        call(&json!({"cap": "http", "op": "get", "url": url, "max": max}))
            .map(|v| (v["status"].as_u64().unwrap_or_default() as u16, text(v, "body")))
    }
    /// `metrics-ro` : requête PromQL instantanée (réponse JSON de l'API).
    pub fn promql(query: &str, at: Option<u64>) -> Result<Value> {
        call(&json!({"cap": "metrics-ro", "op": "query", "promql": query, "at": at}))
    }
    /// `metrics-ro` : requête PromQL sur une fenêtre.
    pub fn promql_range(query: &str, start: u64, end: u64, step_s: u32) -> Result<Value> {
        call(&json!({"cap": "metrics-ro", "op": "query_range", "promql": query, "start": start, "end": end, "step": step_s}))
    }
    /// `logs-ro` : recherche (une entrée JSON par élément).
    pub fn logs(query: &str, start: u64, end: u64, limit: u32) -> Result<Vec<String>> {
        call(&json!({"cap": "logs-ro", "op": "search", "query": query, "start": start, "end": end, "limit": limit})).map(lines)
    }
    /// `alerts-ro` : alertes filtrées par étiquettes.
    pub fn alerts(matchers: &[&str], active_only: bool) -> Result<Vec<String>> {
        call(&json!({"cap": "alerts-ro", "op": "alerts", "matchers": matchers, "active_only": active_only})).map(lines)
    }
    /// `alerts-ro` : silences.
    pub fn silences() -> Result<Vec<String>> {
        call(&json!({"cap": "alerts-ro", "op": "silences"})).map(lines)
    }
    /// `k8s-ro` : GET sur l'API (corps JSON en texte, ou texte pour les logs).
    pub fn k8s_get(path: &str, query: &[(&str, &str)]) -> Result<String> {
        let q: Vec<[&str; 2]> = query.iter().map(|(k, v)| [*k, *v]).collect();
        call(&json!({"cap": "k8s-ro", "op": "get", "path": path, "query": q})).map(|v| v.as_str().unwrap_or_default().to_string())
    }
}

// ---------------------------------------------------------------------------------------------
// ABI : le seul code `unsafe`, confiné ici. Il ne protège pas l'hôte (qui traite la mémoire de
// l'invité comme des octets non fiables) : il évite seulement au plugin de se corrompre lui-même.
// ---------------------------------------------------------------------------------------------

#[doc(hidden)]
#[allow(unsafe_code)]
pub mod abi {
    use super::{Error, Invocation, Output, Plugin, Result};

    pub use super::ABI_VERSION;

    #[cfg(target_arch = "wasm32")]
    #[link(wasm_import_module = "raidee:v1")]
    unsafe extern "C" {
        fn cap_call(ptr: i32, len: i32) -> i32;
        fn cap_read(ptr: i32, len: i32) -> i32;
    }

    // Hors WASM (tests natifs du SDK, documentation) : pas d'hôte, tout appel échoue.
    #[cfg(not(target_arch = "wasm32"))]
    unsafe fn cap_call(_ptr: i32, _len: i32) -> i32 {
        -1
    }
    #[cfg(not(target_arch = "wasm32"))]
    unsafe fn cap_read(_ptr: i32, _len: i32) -> i32 {
        -1
    }

    /// Envoie une requête à l'hôte et récupère la réponse.
    pub(crate) fn cap_call_bytes(req: &[u8]) -> Result<Vec<u8>> {
        let len = i32::try_from(req.len()).map_err(|_| Error::BadArg("requête trop longue".into()))?;
        // SAFETY : l'hôte lit `len` octets à `req.as_ptr()`, une zone valide et vivante pendant l'appel.
        let n = unsafe { cap_call(req.as_ptr() as usize as i32, len) };
        match n {
            -2 => return Err(Error::Budget),
            n if n < 0 => return Err(Error::Host("requête refusée par l'hôte".into())),
            _ => {}
        }
        let mut buf = vec![0u8; n as usize];
        // SAFETY : l'hôte écrit au plus `n` octets dans `buf`, initialisé et long de `n` octets.
        let got = unsafe { cap_read(buf.as_mut_ptr() as usize as i32, n) };
        if got != n {
            return Err(Error::Host("réponse incomplète".into()));
        }
        Ok(buf)
    }

    /// `raidee_alloc` : réserve `len` octets, laissés à l'hôte (l'instance est jetée après l'appel).
    pub fn alloc(len: i32) -> i32 {
        let Ok(len) = usize::try_from(len) else { return 0 };
        let mut v: Vec<u8> = Vec::with_capacity(len.max(1));
        let p = v.as_mut_ptr() as usize as i32;
        std::mem::forget(v);
        p
    }

    /// Laisse `bytes` en mémoire et renvoie `(adresse << 32) | longueur`.
    fn leak(bytes: Vec<u8>) -> i64 {
        let b = Box::leak(bytes.into_boxed_slice());
        ((b.as_ptr() as usize as u64) << 32 | b.len() as u64) as i64
    }

    /// `raidee_plugin` : le manifeste.
    pub fn plugin<P: Plugin>() -> i64 {
        leak(serde_json::to_vec(&P::manifest()).unwrap_or_default())
    }

    /// `raidee_run` : décode l'invocation, exécute, encode la sortie.
    pub fn run<P: Plugin>(ptr: i32, len: i32) -> i64 {
        let input: &[u8] = match usize::try_from(len) {
            // SAFETY : l'hôte a écrit `len` octets à `ptr`, zone obtenue de `alloc(len)` (jamais libérée).
            Ok(n) if n > 0 => unsafe { std::slice::from_raw_parts(ptr as usize as *const u8, n) },
            _ => &[],
        };
        let out = match serde_json::from_slice::<Invocation>(input) {
            Ok(inv) => match P::run(&inv) {
                Ok(o) => o,
                Err(e) => Output {
                    stdout: String::new(),
                    stderr: format!("{}: {e}\n", inv.tool),
                    exit: if matches!(e, Error::BadArg(_)) { 2 } else { 1 },
                },
            },
            Err(e) => Output { stdout: String::new(), stderr: format!("invocation illisible : {e}\n"), exit: 2 },
        };
        leak(serde_json::to_vec(&out).unwrap_or_default())
    }
}

/// Exporte les fonctions de l'ABI pour le plugin `$t` (qui implémente [`Plugin`]). À appeler une
/// fois, à la racine d'un crate `cdylib`.
#[macro_export]
macro_rules! export_plugin {
    ($t:ty) => {
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "C" fn raidee_abi_version() -> i32 {
            $crate::abi::ABI_VERSION as i32
        }
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "C" fn raidee_alloc(len: i32) -> i32 {
            $crate::abi::alloc(len)
        }
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "C" fn raidee_plugin() -> i64 {
            $crate::abi::plugin::<$t>()
        }
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "C" fn raidee_run(ptr: i32, len: i32) -> i64 {
            $crate::abi::run::<$t>(ptr, len)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_serializes_to_the_host_format() {
        let m = Manifest::new("demo", "1.2.3").tool(
            ToolDef::new("demo-x", "s", Effect::Probe)
                .cap("http")
                .arg(Arg::str("url", "https://.*").required().short('u').help("URL"))
                .arg(Arg::duration("since", 3600))
                .arg(Arg::int("n", 1, 5))
                .arg(Arg::one_of("mode", &["a", "b"]))
                .arg(Arg::flag("json"))
                .json_lines(),
        );
        let v = serde_json::to_value(&m).unwrap_or_default();
        assert_eq!(v["abi"], 1);
        assert_eq!(v["tools"][0]["effect"], "probe");
        assert_eq!(v["tools"][0]["output"], "jsonl");
        assert_eq!(v["tools"][0]["args"][0]["short"], "u");
        assert_eq!(v["tools"][0]["args"][1]["max_s"], 3600);
        assert!(v["tools"][0]["args"][4].get("pattern").is_none());
    }

    #[test]
    fn outside_wasm_capability_calls_fail_cleanly() {
        assert!(matches!(caps::vfs_read("/etc/hostname", 10), Err(Error::Host(_))));
    }
}

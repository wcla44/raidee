//! Hôte des plugins **hors arbre** (ADR 0024) : des modules WASM chargés par le raidlet, qui
//! n'agissent sur le monde QUE par les capacités de la cible.
//!
//! Code de sécurité. L'invariant I6 (« un plugin n'agit que par ses capacités ») tient ici **par
//! construction** : un module ne peut importer que les deux fonctions de l'hôte
//! (`raidee:v1` / `cap_call`, `cap_read`) ; tout autre import (WASI, `env`…) fait refuser le
//! module au chargement. Il n'a ni fichiers, ni réseau, ni horloge, ni processus : il calcule, et
//! demande le reste à l'hôte, qui passe par le `CapSet` de la mission.
//!
//! # ABI v1 (module cœur WASM, `wasm32-unknown-unknown`, sans WASI)
//!
//! Exports exigés :
//! - `memory` ;
//! - `raidee_abi_version() -> i32` : vaut [`ABI_VERSION`] ;
//! - `raidee_alloc(len: i32) -> i32` : réserve `len` octets, renvoie leur adresse (0 : échec).
//!   Pas de `raidee_free` : chaque appel a sa propre instance, jetée ensuite ;
//! - `raidee_plugin() -> i64` : le manifeste JSON (voir [`manifest::RawManifest`]), en
//!   `(adresse << 32) | longueur` ;
//! - `raidee_run(ptr: i32, len: i32) -> i64` : reçoit
//!   `{"tool": "…", "args": [["nom", "valeur"], …], "now": <secondes Unix>}` (arguments DÉJÀ
//!   validés par l'hôte contre le manifeste) et renvoie, au même format packé,
//!   `{"stdout": "…", "stderr": "…", "exit": 0}`.
//!
//! Imports permis (module `raidee:v1`) :
//! - `cap_call(ptr: i32, len: i32) -> i32` : requête `{"cap": "vfs", "op": "read", …}` ; renvoie la
//!   longueur de la réponse (`{"ok": true, "result": …}` ou `{"ok": false, "error": …, "message": …}`),
//!   ou un code négatif ([`CAP_ERR_REQUEST`], [`CAP_ERR_BUDGET`]) ;
//! - `cap_read(ptr: i32, len: i32) -> i32` : copie la réponse en attente à `ptr` (au plus `len`
//!   octets) ; renvoie le nombre d'octets copiés, -1 s'il n'y a rien.
//!
//! # Limites (chacune a son cas d'attaque dans les tests)
//! Voir [`Limits`] : carburant (CPU), mémoire linéaire, taille du module, du manifeste, nombre
//! d'outils, taille de la sortie, nombre et taille des appels de capacités. Un piège de l'invité
//! (panique, accès hors bornes, carburant épuisé) devient une erreur d'outil, jamais un arrêt du
//! raidlet. Chaque invocation a une **instance neuve** : aucun état ne survit d'une mission ou
//! d'une cible à l'autre.

pub mod dispatch;
pub mod manifest;

use raidee_plugin_api::{CapName, CapSet, Invocation, Output, Tool, ToolError, ToolSpec};
use std::cell::RefCell;
use std::sync::Arc;
use wasmi::{
    Caller, CompilationMode, Config, Engine, Extern, ExternType, Instance, Linker, Memory, Module, StoreLimits, StoreLimitsBuilder,
    TypedResumableCall, Val,
};

/// Version de l'ABI invité ↔ hôte.
pub const ABI_VERSION: u32 = 1;
/// Module d'import de l'hôte : le seul qu'un plugin puisse importer.
pub const HOST_MODULE: &str = "raidee:v1";
/// `cap_call` : requête illisible ou trop grande.
pub const CAP_ERR_REQUEST: i32 = -1;
/// `cap_call` : nombre maximal d'appels atteint pour cette invocation.
pub const CAP_ERR_BUDGET: i32 = -2;

/// Limites d'un plugin. Les valeurs par défaut sont celles du raidlet.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Carburant par invocation (≈ instructions WASM) : borne le CPU, une boucle infinie s'arrête.
    pub fuel: u64,
    /// Mémoire linéaire maximale d'une instance.
    pub memory_bytes: usize,
    /// Taille maximale du module.
    pub module_bytes: usize,
    /// Taille maximale du manifeste.
    pub manifest_bytes: usize,
    /// Nombre maximal d'outils par plugin.
    pub tools: usize,
    /// Taille maximale du JSON de sortie lu dans la mémoire de l'invité (au-delà : erreur).
    pub output_json_bytes: usize,
    /// Taille maximale de stdout et de stderr rendus à la sandbox (au-delà : tronqués).
    pub output_bytes: usize,
    /// Appels de capacités par invocation.
    pub cap_calls: u32,
    /// Taille maximale d'une requête de capacité.
    pub cap_request_bytes: usize,
    /// Taille maximale d'une réponse de capacité.
    pub cap_response_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            fuel: 1_000_000_000,
            memory_bytes: 64 << 20,
            module_bytes: 16 << 20,
            manifest_bytes: 64 << 10,
            tools: 32,
            output_json_bytes: 8 << 20,
            output_bytes: 1 << 20,
            cap_calls: 64,
            cap_request_bytes: 64 << 10,
            cap_response_bytes: 4 << 20,
        }
    }
}

/// Erreur de chargement : le module est refusé.
#[derive(Debug)]
pub struct LoadError(pub String);

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoadError {}

/// État d'une instance : limites de ressources et appel de capacité en cours.
struct HostState {
    limits: StoreLimits,
    request: Option<Vec<u8>>,
    response: Option<Vec<u8>>,
    max_request: usize,
}

/// Un plugin chargé et validé. Ses outils partagent le module compilé ; chaque appel instancie.
pub struct LoadedPlugin {
    inner: Arc<Shared>,
    tools: Vec<ToolSpec>,
}

struct Shared {
    name: String,
    version: String,
    sha256: String,
    engine: Engine,
    module: Module,
    linker: Linker<HostState>,
    limits: Limits,
}

/// Charge et valide un module : taille, imports, exports, version d'ABI, manifeste.
///
/// `name` : nom déclaré dans la configuration ; `sha256` : empreinte DÉJÀ vérifiée par l'appelant
/// sur ces mêmes octets (reportée dans l'audit) ; `reserved` : noms d'outils interdits.
pub fn load(name: &str, wasm: &[u8], sha256: &str, reserved: &[&str], limits: Limits) -> Result<LoadedPlugin, LoadError> {
    let err = |m: String| LoadError(format!("plugin {name} : {m}"));
    if wasm.len() > limits.module_bytes {
        return Err(err(format!("module de {} octets (maximum {})", wasm.len(), limits.module_bytes)));
    }
    let mut config = Config::default();
    config
        .consume_fuel(true)
        // tout est validé et traduit au chargement : un corps de fonction invalide refuse le module
        // tout de suite, et la consommation de carburant ne dépend pas de l'histoire de l'instance
        .compilation_mode(CompilationMode::Eager)
        // pas de fonction `start` : rien ne s'exécute à l'instanciation, hors carburant compté
        .allow_start_fn(false)
        // l'interpréteur consomme de la pile de l'hôte par cadre invité : profondeur bornée
        .set_max_recursion_depth(1024);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, wasm).map_err(|e| err(format!("module invalide : {e}")))?;
    check_imports(&module).map_err(err)?;
    check_exports(&module).map_err(err)?;
    let linker = linker(&engine).map_err(|e| err(e.to_string()))?;
    let shared = Shared { name: name.to_string(), version: String::new(), sha256: sha256.to_string(), engine, module, linker, limits };
    // manifeste : lu dans une instance jetable, avec les mêmes limites qu'un appel
    let (mut store, instance, memory) = shared.instantiate().map_err(|e| err(e.to_string()))?;
    let abi = instance
        .get_typed_func::<(), i32>(&store, "raidee_abi_version")
        .and_then(|f| f.call(&mut store, ()))
        .map_err(|e| err(format!("raidee_abi_version : {e}")))?;
    if abi != ABI_VERSION as i32 {
        return Err(err(format!("ABI {abi} non prise en charge (attendue : {ABI_VERSION})")));
    }
    let packed = instance
        .get_typed_func::<(), i64>(&store, "raidee_plugin")
        .and_then(|f| f.call(&mut store, ()))
        .map_err(|e| err(format!("raidee_plugin : {e}")))?;
    let bytes = read_packed(&store, memory, packed, limits.manifest_bytes).map_err(|e| err(format!("manifeste : {e}")))?;
    let raw: manifest::RawManifest = serde_json::from_slice(&bytes).map_err(|e| err(format!("manifeste illisible : {e}")))?;
    let (version, tools) = manifest::validate(raw, name, reserved, limits.tools).map_err(err)?;
    let tools = tools
        .into_iter()
        .map(|mut t| {
            // provenance visible par l'agent et dans la liste des outils de la cible
            t.summary = Box::leak(format!("{} (plugin {name} {version})", t.summary).into_boxed_str());
            t
        })
        .collect();
    Ok(LoadedPlugin { inner: Arc::new(Shared { version, ..shared }), tools })
}

/// Seuls `raidee:v1/cap_call` et `raidee:v1/cap_read`, en fonctions. C'est ce contrôle qui fait
/// tenir I6 par construction : sans import, pas d'E/S.
fn check_imports(module: &Module) -> Result<(), String> {
    for i in module.imports() {
        let allowed = i.module() == HOST_MODULE && matches!(i.name(), "cap_call" | "cap_read") && matches!(i.ty(), ExternType::Func(_));
        if !allowed {
            return Err(format!(
                "import refusé : {}::{} (seuls {HOST_MODULE}::cap_call et cap_read sont permis ; pas de WASI)",
                manifest::esc(i.module()),
                manifest::esc(i.name())
            ));
        }
    }
    Ok(())
}

fn check_exports(module: &Module) -> Result<(), String> {
    for want in ["memory", "raidee_abi_version", "raidee_alloc", "raidee_plugin", "raidee_run"] {
        if !module.exports().any(|e| e.name() == want) {
            return Err(format!("export manquant : {want}"));
        }
    }
    Ok(())
}

/// Les deux fonctions de l'hôte. `cap_call` ne fait RIEN elle-même : elle copie la requête et
/// suspend l'invité ; la boucle de [`Shared::call`] l'exécute avec le `CapSet` de la mission.
fn linker(engine: &Engine) -> Result<Linker<HostState>, wasmi::Error> {
    let mut l: Linker<HostState> = Linker::new(engine);
    l.func_wrap(HOST_MODULE, "cap_call", |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> Result<i32, wasmi::Error> {
        let max = caller.data().max_request;
        let Some(mem) = caller.get_export("memory").and_then(Extern::into_memory) else {
            return Ok(CAP_ERR_REQUEST);
        };
        let len = match usize::try_from(len) {
            Ok(n) if n <= max => n,
            _ => return Ok(CAP_ERR_REQUEST),
        };
        let mut buf = vec![0u8; len];
        if mem.read(&caller, ptr as u32 as usize, &mut buf).is_err() {
            return Ok(CAP_ERR_REQUEST);
        }
        caller.data_mut().request = Some(buf);
        // suspension : l'appel reprend avec la longueur de la réponse
        Err(wasmi::Error::new("raidee: cap_call"))
    })?;
    l.func_wrap(HOST_MODULE, "cap_read", |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> i32 {
        let Some(resp) = caller.data_mut().response.take() else { return -1 };
        let Some(mem) = caller.get_export("memory").and_then(Extern::into_memory) else { return -1 };
        let n = resp.len().min(usize::try_from(len).unwrap_or(0));
        match mem.write(&mut caller, ptr as u32 as usize, &resp[..n]) {
            Ok(()) => n as i32,
            Err(_) => -1,
        }
    })?;
    Ok(l)
}

/// Lit `(adresse << 32) | longueur` dans la mémoire de l'invité, au plus `max` octets.
fn read_packed(store: &wasmi::Store<HostState>, memory: Memory, packed: i64, max: usize) -> Result<Vec<u8>, String> {
    let (ptr, len) = ((packed as u64 >> 32) as usize, (packed as u64 & 0xffff_ffff) as usize);
    if len > max {
        return Err(format!("{len} octets (maximum {max})"));
    }
    let mut buf = vec![0u8; len];
    memory.read(store, ptr, &mut buf).map_err(|_| "adresse hors de la mémoire de l'invité".to_string())?;
    Ok(buf)
}

impl Shared {
    /// Instance neuve : magasin neuf, limites de mémoire, carburant plein.
    fn instantiate(&self) -> Result<(wasmi::Store<HostState>, Instance, Memory), String> {
        let state = HostState {
            limits: StoreLimitsBuilder::new()
                .memory_size(self.limits.memory_bytes)
                .memories(1)
                .tables(1)
                .table_elements(100_000)
                .instances(1)
                .build(),
            request: None,
            response: None,
            max_request: self.limits.cap_request_bytes,
        };
        let mut store = wasmi::Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store.set_fuel(self.limits.fuel).map_err(|e| e.to_string())?;
        let instance = self.linker.instantiate_and_start(&mut store, &self.module).map_err(|e| format!("instanciation refusée : {e}"))?;
        let memory = instance.get_memory(&store, "memory").ok_or("export memory absent")?;
        Ok((store, instance, memory))
    }

    /// Une invocation d'outil, dans une instance neuve.
    fn call(
        &self,
        tool: &str,
        declared: &[CapName],
        inv: &Invocation,
        caps: &CapSet<'_>,
        rec: &mut CallRecord,
    ) -> Result<Output, ToolError> {
        let trap = |what: &str, e: String| ToolError::Target(format!("plugin {} : {what} : {e}", self.name));
        let (mut store, instance, memory) = self.instantiate().map_err(|e| trap("instance", e))?;
        // `now` : le module n'a pas d'horloge ; il reçoit celle de l'hôte (fenêtres « depuis 1h »)
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let input = serde_json::json!({"tool": tool, "args": inv.args, "now": now}).to_string().into_bytes();
        let len = i32::try_from(input.len()).map_err(|_| ToolError::BadArg("arguments trop longs".into()))?;
        let ptr = instance
            .get_typed_func::<i32, i32>(&store, "raidee_alloc")
            .and_then(|f| f.call(&mut store, len))
            .map_err(|e| trap("raidee_alloc", fuel_msg(e)))?;
        if ptr == 0 {
            return Err(trap("raidee_alloc", "mémoire insuffisante".into()));
        }
        memory.write(&mut store, ptr as u32 as usize, &input).map_err(|e| trap("raidee_alloc", e.to_string()))?;
        let run = instance.get_typed_func::<(i32, i32), i64>(&store, "raidee_run").map_err(|e| trap("raidee_run", e.to_string()))?;
        let mut step = run.call_resumable(&mut store, (ptr, len)).map_err(|e| trap("raidee_run", fuel_msg(e)))?;
        let packed = loop {
            match step {
                TypedResumableCall::Finished(p) => break p,
                TypedResumableCall::OutOfFuel(_) => return Err(trap("raidee_run", "carburant épuisé (boucle infinie ?)".into())),
                TypedResumableCall::HostTrap(t) => {
                    // seule une suspension de `cap_call` se reprend ; toute autre erreur est fatale
                    let Some(req) = store.data_mut().request.take() else {
                        return Err(trap("raidee_run", t.host_error().to_string()));
                    };
                    let code = if rec.cap_calls >= self.limits.cap_calls {
                        rec.cap_denied += 1;
                        rec.note(format!("plus de {} appels de capacités", self.limits.cap_calls));
                        CAP_ERR_BUDGET
                    } else {
                        rec.cap_calls += 1;
                        let a = dispatch::call(&req, declared, caps);
                        if let Some(why) = a.denied {
                            rec.cap_denied += 1;
                            rec.note(why);
                        }
                        let body = if a.body.len() > self.limits.cap_response_bytes {
                            serde_json::json!({"ok": false, "error": "too_large", "message": format!("réponse de plus de {} octets", self.limits.cap_response_bytes)})
                                .to_string()
                                .into_bytes()
                        } else {
                            a.body
                        };
                        let n = body.len() as i32;
                        store.data_mut().response = Some(body);
                        n
                    };
                    step = t.resume(&mut store, &[Val::I32(code)]).map_err(|e| trap("raidee_run", fuel_msg(e)))?;
                }
            }
        };
        let raw = read_packed(&store, memory, packed, self.limits.output_json_bytes).map_err(|e| trap("sortie", e))?;
        let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| trap("sortie illisible", e.to_string()))?;
        let text = |k: &str| v[k].as_str().unwrap_or_default();
        let exit = v["exit"].as_i64().and_then(|x| i32::try_from(x).ok()).unwrap_or(1);
        Ok(Output { stdout: cap(text("stdout"), self.limits.output_bytes), stderr: cap(text("stderr"), self.limits.output_bytes), exit })
    }
}

/// Message d'erreur d'exécution, avec le carburant reconnu comme tel.
fn fuel_msg(e: wasmi::Error) -> String {
    if matches!(e.as_trap_code(), Some(wasmi::TrapCode::OutOfFuel)) {
        "carburant épuisé (boucle infinie ?)".into()
    } else {
        e.to_string()
    }
}

/// Tronque à `max` octets (sur une frontière de caractère) et le signale.
fn cap(s: &str, max: usize) -> Vec<u8> {
    if s.len() <= max {
        return s.as_bytes().to_vec();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s.as_bytes()[..end].to_vec();
    out.extend_from_slice(format!("\n[raidee : sortie du plugin tronquée à {max} octets]\n").as_bytes());
    out
}

impl LoadedPlugin {
    /// Nom.
    pub fn name(&self) -> &str {
        &self.inner.name
    }
    /// Version annoncée par le manifeste.
    pub fn version(&self) -> &str {
        &self.inner.version
    }
    /// Empreinte du module.
    pub fn sha256(&self) -> &str {
        &self.inner.sha256
    }
    /// Spécifications de ses outils.
    pub fn specs(&self) -> &[ToolSpec] {
        &self.tools
    }
    /// Ses outils, prêts pour la sandbox.
    pub fn tools(&self) -> Vec<Box<dyn Tool>> {
        self.tools.iter().map(|s| Box::new(WasmTool { spec: s.clone(), plugin: self.inner.clone() }) as Box<dyn Tool>).collect()
    }
}

/// Un outil de plugin, vu de la sandbox comme un outil intégré.
struct WasmTool {
    spec: ToolSpec,
    plugin: Arc<Shared>,
}

impl Tool for WasmTool {
    fn spec(&self) -> &ToolSpec {
        &self.spec
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let p = &self.plugin;
        let mut rec = CallRecord {
            plugin: p.name.clone(),
            version: p.version.clone(),
            sha256: p.sha256.clone(),
            tool: self.spec.name.to_string(),
            ..CallRecord::default()
        };
        let r = p.call(self.spec.name, self.spec.caps, inv, caps, &mut rec);
        rec.outcome = match &r {
            Ok(o) => format!("exit={}", o.exit),
            Err(e) => format!("error: {e}"),
        };
        record(rec);
        r
    }
}

// ---------------------------------------------------------------------------------------------
// Journal des appels de plugins, pour l'audit de la mission (I8). La sandbox exécute les commandes
// sur le fil de l'appelant : le raidlet encadre `Sandbox::run` par `capture_calls`.
// ---------------------------------------------------------------------------------------------

/// Nombre maximal d'appels gardés par capture (un script qui boucle ne fait pas grossir l'audit).
pub const MAX_RECORDS: usize = 64;

/// Un appel d'outil de plugin, tel qu'audité.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct CallRecord {
    /// Plugin.
    pub plugin: String,
    /// Sa version.
    pub version: String,
    /// Empreinte de son module.
    pub sha256: String,
    /// Outil.
    pub tool: String,
    /// `exit=N` ou `error: …`.
    pub outcome: String,
    /// Appels de capacités effectués.
    pub cap_calls: u32,
    /// Appels refusés (non déclarée, non accordée, refus de politique, budget).
    pub cap_denied: u32,
    /// Premiers motifs de refus.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub denials: Vec<String>,
}

impl CallRecord {
    fn note(&mut self, why: String) {
        if self.denials.len() < 4 {
            self.denials.push(why.chars().take(200).collect());
        }
    }
}

/// Appels capturés, et combien n'ont pas été gardés.
#[derive(Debug, Default)]
pub struct Captured {
    /// Appels gardés (au plus [`MAX_RECORDS`]).
    pub calls: Vec<CallRecord>,
    /// Appels au-delà.
    pub dropped: u64,
}

thread_local! {
    static CALLS: RefCell<Option<Captured>> = const { RefCell::new(None) };
}

fn record(r: CallRecord) {
    CALLS.with(|c| {
        if let Some(cap) = c.borrow_mut().as_mut() {
            if cap.calls.len() < MAX_RECORDS {
                cap.calls.push(r);
            } else {
                cap.dropped += 1;
            }
        }
    });
}

/// Exécute `f` en capturant les appels d'outils de plugins faits sur ce fil.
pub fn capture_calls<R>(f: impl FnOnce() -> R) -> (R, Captured) {
    let previous = CALLS.with(|c| c.borrow_mut().replace(Captured::default()));
    let r = f();
    let got = CALLS.with(|c| std::mem::replace(&mut *c.borrow_mut(), previous)).unwrap_or_default();
    (r, got)
}

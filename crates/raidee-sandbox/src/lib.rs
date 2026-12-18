//! Sandbox d'exécution des missions de l'anneau `sandbox`.
//!
//! wasmux (busybox + jq compilés en WASM, sans réseau, sans syscall vers l'hôte) avec :
//! - `/` : la capacité `vfs` de la cible, **en lecture seule** (toute écriture : `EROFS`) ;
//! - `/tmp` : un espace de travail en mémoire, plafonné, jeté à la fin de la mission ;
//! - chaque outil accordé apparaît comme une commande ; ses arguments sont validés contre sa
//!   `ToolSpec` avant l'appel ; `tools` liste les outils, `<outil> --help` donne l'aide ;
//! - budgets wasmux : mémoire, processus, descripteurs, sortie, durée.
//!
//! Le script de l'agent IA n'est jamais analysé : la sûreté vient de ce qui existe ici.

use raidee_plugin_api::{
    AlertsRo, CapSet, HttpRo, Journal, K8sRo, LogsRo, MetricsRo, NetProbe, SqlRo, Tool, ToolError, Units, VfsRo, parse_args, usage,
};
use std::io::{Read, Seek};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use wasmux::{
    DirEntry as WDirEntry, Errno, Exit, FileType, HostCommand, Invocation, MemVfs, OpenOptions, SeekFrom, Stat, Vfs, VfsFile, VfsResult,
};

/// Les capacités accordées à une cible, possédées (partagées entre missions).
#[derive(Clone, Default)]
pub struct Caps {
    /// `vfs`
    pub vfs: Option<Arc<dyn VfsRo>>,
    /// `journal`
    pub journal: Option<Arc<dyn Journal>>,
    /// `net-probe`
    pub net: Option<Arc<dyn NetProbe>>,
    /// `http`
    pub http: Option<Arc<dyn HttpRo>>,
    /// `metrics-ro`
    pub metrics: Option<Arc<dyn MetricsRo>>,
    /// `logs-ro`
    pub logs: Option<Arc<dyn LogsRo>>,
    /// `alerts-ro`
    pub alerts: Option<Arc<dyn AlertsRo>>,
    /// `systemd`
    pub units: Option<Arc<dyn Units>>,
    /// `k8s-ro`
    pub k8s: Option<Arc<dyn K8sRo>>,
    /// `sql-ro`
    pub sql: Option<Arc<dyn SqlRo>>,
}

impl Caps {
    /// Vue empruntée, pour un appel d'outil.
    pub fn as_set(&self) -> CapSet<'_> {
        CapSet {
            vfs: self.vfs.as_deref(),
            journal: self.journal.as_deref(),
            net: self.net.as_deref(),
            http: self.http.as_deref(),
            metrics: self.metrics.as_deref(),
            logs: self.logs.as_deref(),
            alerts: self.alerts.as_deref(),
            units: self.units.as_deref(),
            k8s: self.k8s.as_deref(),
            sql: self.sql.as_deref(),
        }
    }
    /// Noms des capacités présentes.
    pub fn names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.vfs.is_some() {
            v.push("vfs");
        }
        if self.journal.is_some() {
            v.push("journal");
        }
        if self.net.is_some() {
            v.push("net-probe");
        }
        if self.http.is_some() {
            v.push("http");
        }
        if self.metrics.is_some() {
            v.push("metrics-ro");
        }
        if self.logs.is_some() {
            v.push("logs-ro");
        }
        if self.alerts.is_some() {
            v.push("alerts-ro");
        }
        if self.units.is_some() {
            v.push("systemd");
        }
        if self.k8s.is_some() {
            v.push("k8s-ro");
        }
        if self.sql.is_some() {
            v.push("sql-ro");
        }
        v
    }
}

/// Limites d'une mission.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Durée maximale.
    pub timeout: Duration,
    /// Taille maximale de la sortie (stdout + stderr).
    pub max_output: usize,
    /// Mémoire totale de la sandbox.
    pub memory: u64,
    /// Taille maximale de `/tmp`.
    pub tmp_bytes: u64,
    /// Processus simultanés.
    pub processes: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Budget { timeout: Duration::from_secs(30), max_output: 1 << 20, memory: 256 << 20, tmp_bytes: 32 << 20, processes: 32 }
    }
}

/// Résultat d'une exécution.
#[derive(Debug, Clone)]
pub struct RunOutput {
    /// Code de sortie du script.
    pub exit: i32,
    /// Sortie standard.
    pub stdout: Vec<u8>,
    /// Erreur standard.
    pub stderr: Vec<u8>,
    /// Sortie tronquée ?
    pub truncated: bool,
}

/// Une sandbox prête à exécuter des missions pour une cible.
pub struct Sandbox {
    caps: Arc<Caps>,
    tools: Vec<Arc<dyn Tool>>,
}

impl Sandbox {
    /// Construit la sandbox d'une cible : seuls les outils dont toutes les capacités sont accordées sont exposés.
    pub fn new(caps: Caps, tools: Vec<Box<dyn Tool>>) -> Sandbox {
        let names = caps.names();
        let tools = tools.into_iter().filter(|t| t.spec().caps.iter().all(|c| names.contains(c))).map(Arc::from).collect();
        Sandbox { caps: Arc::new(caps), tools }
    }

    /// Capacités de la cible (auto-test du raidlet : vérifier un compte `sql-ro`…).
    pub fn caps(&self) -> &Caps {
        &self.caps
    }

    /// Outils exposés.
    pub fn tools(&self) -> Vec<&dyn Tool> {
        self.tools.iter().map(|t| t.as_ref()).collect()
    }

    /// Exécute un script.
    pub fn run(&self, script: &str, budget: Budget) -> Result<RunOutput, String> {
        let limits = wasmux::Limits {
            memory: budget.memory,
            memory_per_process: (budget.memory / 2).max(16 << 20),
            processes: budget.processes,
            open_files: 128,
            output: budget.max_output,
            wall_clock: Some(budget.timeout),
        };
        let mut b = wasmux::Sandbox::builder()
            .limits(limits)
            .env("HOME", "/tmp")
            // les outils de raidee passent avant busybox : `ps` est celui de l'hôte, `/bin/ps` celui de la sandbox
            .env("PATH", "/usr/local/bin:/bin:/usr/bin:/sbin:/usr/sbin")
            .env("LANG", "C.UTF-8")
            .mount("/tmp", CappedTmp::new(budget.tmp_bytes));
        b = match &self.caps.vfs {
            // wasmux génère lui-même /proc/{meminfo,loadavg,uptime,stat,cpuinfo,mounts,…} et
            // /proc/self : ceux de l'hôte sont donc AUSSI exposés sous /host/proc (et l'outil
            // `sysinfo` les résume). À supprimer quand wasmux laissera un montage gagner.
            Some(v) => b.mount_ro("/", HostView(v.clone(), "")).mount_ro("/host/proc", HostView(v.clone(), "/proc")),
            None => b.mount_ro("/", MemVfs::new().with_dir("/tmp")),
        };
        let listing: String = self.tools.iter().map(|t| format!("{:<10} {}\n", t.spec().name, t.spec().summary)).collect();
        b = b.command_at("tools", "/usr/local/bin/tools", Static(listing));
        let shipped = wasmux::commands();
        for t in &self.tools {
            let name = t.spec().name;
            // un outil homonyme d'un programme busybox (ps…) le REMPLACE à son chemin : le shell de
            // busybox lance ses applets sans consulter $PATH
            let path = shipped.iter().find(|c| c.name == name).map(|c| c.path.clone()).unwrap_or_else(|| format!("/usr/local/bin/{name}"));
            b = b.command_at(name, &path, ToolCommand { tool: t.clone(), caps: self.caps.clone() });
        }
        let sb = b.build().map_err(|e| format!("sandbox : {e}"))?;
        let out = sb.shell(script).output().map_err(|e| format!("exécution : {e}"))?;
        let truncated = out.truncated();
        Ok(RunOutput { exit: out.status.shell_code(), stdout: out.stdout, stderr: out.stderr, truncated })
    }
}

/// Noms de commande déjà pris dans la sandbox : `tools` et les programmes embarqués (busybox, jq).
/// Un outil de plugin hors arbre ne peut pas en porter un (ADR 0024) : il masquerait le vrai
/// programme, puisqu'un outil homonyme le REMPLACE à son chemin (voir [`Sandbox::run`]).
pub fn reserved_command_names() -> Vec<String> {
    let mut v: Vec<String> = wasmux::commands().into_iter().map(|c| c.name).collect();
    v.push("tools".into());
    v
}

fn errno(e: &ToolError) -> Errno {
    match e {
        ToolError::Target(m) if m.contains("introuvable") => Errno::NOENT,
        ToolError::Target(_) => Errno::IO,
        ToolError::BadArg(m) if m.contains("répertoire") => Errno::ISDIR,
        _ => Errno::ACCES,
    }
}

/// Une vue en lecture seule, adossée à la capacité `vfs` ; `.1` préfixe les chemins (« /proc »
/// pour la vue montée sur /host/proc).
struct HostView(Arc<dyn VfsRo>, &'static str);

impl HostView {
    fn p(&self, path: &str) -> String {
        format!("{}/{}", self.1, path.trim_start_matches('/'))
    }
}

impl Vfs for HostView {
    fn open(&self, path: &str, opts: &OpenOptions) -> VfsResult<Box<dyn VfsFile>> {
        let path = &self.p(path);
        if opts.write || opts.append || opts.create || opts.create_new || opts.truncate {
            return Err(Errno::ROFS);
        }
        let meta = self.0.stat(path).map_err(|e| errno(&e))?;
        if meta.is_dir {
            return Ok(Box::new(DirHandle(stat_of(&meta))));
        }
        let f = self.0.open(path).map_err(|e| errno(&e))?;
        Ok(Box::new(HostFile { f, stat: stat_of(&meta) }))
    }
    fn stat(&self, path: &str, _follow: bool) -> VfsResult<Stat> {
        self.0.stat(&self.p(path)).map(|m| stat_of(&m)).map_err(|e| errno(&e))
    }
    fn readdir(&self, path: &str) -> VfsResult<Vec<WDirEntry>> {
        let v = self.0.list(&self.p(path)).map_err(|e| errno(&e))?;
        Ok(v.into_iter()
            .map(|e| WDirEntry { name: e.name, file_type: Some(if e.is_dir { FileType::Dir } else { FileType::File }), ino: 0 })
            .collect())
    }
}

fn stat_of(m: &raidee_plugin_api::FileMeta) -> Stat {
    Stat {
        file_type: if m.is_dir { FileType::Dir } else { FileType::File },
        size: m.size,
        mode: m.mode,
        ino: 0,
        mtime: (m.mtime, 0),
        nlink: 1,
    }
}

struct DirHandle(Stat);
impl VfsFile for DirHandle {
    fn read(&mut self, _buf: &mut [u8]) -> VfsResult<usize> {
        Err(Errno::ISDIR)
    }
    fn write(&mut self, _data: &[u8]) -> VfsResult<usize> {
        Err(Errno::ROFS)
    }
    fn seek(&mut self, _from: SeekFrom) -> VfsResult<u64> {
        Ok(0)
    }
    fn stat(&self) -> VfsResult<Stat> {
        Ok(self.0)
    }
}

struct HostFile {
    f: Box<dyn raidee_plugin_api::ReadFile>,
    stat: Stat,
}
impl VfsFile for HostFile {
    fn read(&mut self, buf: &mut [u8]) -> VfsResult<usize> {
        self.f.read(buf).map_err(|_| Errno::IO)
    }
    fn write(&mut self, _data: &[u8]) -> VfsResult<usize> {
        Err(Errno::ROFS)
    }
    fn seek(&mut self, from: SeekFrom) -> VfsResult<u64> {
        let p = match from {
            SeekFrom::Start(n) => std::io::SeekFrom::Start(n),
            SeekFrom::Current(n) => std::io::SeekFrom::Current(n),
            SeekFrom::End(n) => std::io::SeekFrom::End(n),
        };
        self.f.seek(p).map_err(|_| Errno::INVAL)
    }
    fn stat(&self) -> VfsResult<Stat> {
        Ok(self.stat)
    }
}

/// `/tmp` en mémoire, plafonné (sans plafond, une mission pourrait épuiser la mémoire du raidlet).
struct CappedTmp {
    inner: MemVfs,
    used: Arc<AtomicU64>,
    cap: u64,
}
impl CappedTmp {
    fn new(cap: u64) -> CappedTmp {
        CappedTmp { inner: MemVfs::new(), used: Arc::new(AtomicU64::new(0)), cap }
    }
}
impl Vfs for CappedTmp {
    fn open(&self, path: &str, opts: &OpenOptions) -> VfsResult<Box<dyn VfsFile>> {
        let f = self.inner.open(path, opts)?;
        Ok(Box::new(CappedFile { f, used: self.used.clone(), cap: self.cap }))
    }
    fn stat(&self, path: &str, follow: bool) -> VfsResult<Stat> {
        self.inner.stat(path, follow)
    }
    fn readdir(&self, path: &str) -> VfsResult<Vec<WDirEntry>> {
        self.inner.readdir(path)
    }
    fn mkdir(&self, path: &str, mode: u32) -> VfsResult<()> {
        self.inner.mkdir(path, mode)
    }
    fn unlink(&self, path: &str) -> VfsResult<()> {
        self.inner.unlink(path)
    }
    fn rmdir(&self, path: &str) -> VfsResult<()> {
        self.inner.rmdir(path)
    }
    fn rename(&self, from: &str, to: &str) -> VfsResult<()> {
        self.inner.rename(from, to)
    }
}
struct CappedFile {
    f: Box<dyn VfsFile>,
    used: Arc<AtomicU64>,
    cap: u64,
}
impl VfsFile for CappedFile {
    fn read(&mut self, buf: &mut [u8]) -> VfsResult<usize> {
        self.f.read(buf)
    }
    fn write(&mut self, data: &[u8]) -> VfsResult<usize> {
        let n = data.len() as u64;
        if self.used.fetch_add(n, Ordering::SeqCst).saturating_add(n) > self.cap {
            self.used.fetch_sub(n, Ordering::SeqCst);
            return Err(Errno::NOSPC);
        }
        self.f.write(data)
    }
    fn seek(&mut self, from: SeekFrom) -> VfsResult<u64> {
        self.f.seek(from)
    }
    fn stat(&self) -> VfsResult<Stat> {
        self.f.stat()
    }
    fn set_len(&mut self, len: u64) -> VfsResult<()> {
        self.f.set_len(len)
    }
    fn close(&mut self) -> VfsResult<()> {
        self.f.close()
    }
}

/// Une commande qui affiche un texte fixe.
struct Static(String);
impl HostCommand for Static {
    fn run(&self, _call: &Invocation) -> VfsResult<Exit> {
        Ok(Exit::from_stdout(self.0.clone().into_bytes()))
    }
}

/// Un outil exposé comme commande.
struct ToolCommand {
    tool: Arc<dyn Tool>,
    caps: Arc<Caps>,
}
impl HostCommand for ToolCommand {
    fn run(&self, call: &Invocation) -> VfsResult<Exit> {
        let args = call.args();
        let rest: Vec<String> = args.into_iter().skip(1).collect();
        if rest.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Exit::from_stdout(usage(self.tool.spec()).into_bytes()));
        }
        let err = |code: i32, msg: String| Exit {
            status: code,
            stdout: Vec::new(),
            stderr: format!("{}: {msg}\n", self.tool.spec().name).into_bytes(),
        };
        let inv = match parse_args(self.tool.spec(), &rest) {
            Ok(i) => i,
            Err(e) => return Ok(err(2, format!("{e} (voir {} --help)", self.tool.spec().name))),
        };
        Ok(match self.tool.run(&inv, &self.caps.as_set()) {
            Ok(o) => Exit { status: o.exit, stdout: o.stdout, stderr: o.stderr },
            Err(e @ ToolError::BadArg(_)) => err(2, e.to_string()),
            Err(e) => err(1, e.to_string()),
        })
    }
}

//! Cas d'attaque de l'hôte de plugins (ADR 0024) : ce qui doit marcher, ce qui doit être refusé
//! ET rester sans effet. Les modules viennent de `tests/plugins/*.wat` (racine du dépôt).

use raidee_plugin_api::{CapSet, DirEntry, FileMeta, Invocation, MountInfo, ReadFile, Tool, ToolError, VfsRo};
use raidee_plugin_host::{Limits, LoadedPlugin, capture_calls, load};
use std::sync::atomic::{AtomicU32, Ordering};

fn wasm(name: &str) -> Vec<u8> {
    let path = format!("{}/../../tests/plugins/{name}.wat", env!("CARGO_MANIFEST_DIR"));
    wat::parse_file(&path).unwrap_or_else(|e| panic!("{path} : {e}"))
}

fn probe(limits: Limits) -> LoadedPlugin {
    load("probe", &wasm("probe"), "00", &["grep", "ps"], limits).unwrap_or_else(|e| panic!("{e}"))
}

/// Une `vfs` qui compte ses lectures et n'expose que /etc/hostname.
#[derive(Default)]
struct Host {
    reads: AtomicU32,
}
impl VfsRo for Host {
    fn read(&self, path: &str, _max: u64, _tail: bool) -> Result<Vec<u8>, ToolError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        match path {
            "/etc/hostname" => Ok(b"node-1\n".to_vec()),
            _ => Err(ToolError::Denied(path.into())),
        }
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

fn tool(p: &LoadedPlugin, name: &str) -> Box<dyn Tool> {
    p.tools().into_iter().find(|t| t.spec().name == name).unwrap_or_else(|| panic!("outil {name} absent"))
}

fn run(p: &LoadedPlugin, name: &str, caps: &CapSet<'_>) -> Result<(String, i32), ToolError> {
    tool(p, name).run(&Invocation::default(), caps).map(|o| (String::from_utf8_lossy(&o.stdout).into_owned(), o.exit))
}

#[test]
fn a_sane_tool_works_and_carries_its_provenance() {
    let p = probe(Limits::default());
    assert_eq!((p.name(), p.version()), ("probe", "0.0.1"));
    assert_eq!(run(&p, "probe-echo", &CapSet::default()).ok(), Some(("hello from wasm\n".into(), 0)));
    assert!(tool(&p, "probe-echo").spec().summary.ends_with("(plugin probe 0.0.1)"));
}

#[test]
fn declared_and_granted_capability_is_reachable() {
    let p = probe(Limits::default());
    let host = Host::default();
    let caps = CapSet { vfs: Some(&host), ..CapSet::default() };
    assert_eq!(run(&p, "probe-declared", &caps).ok().map(|x| x.0), Some("granted\n".into()));
    assert_eq!(host.reads.load(Ordering::SeqCst), 1);
}

#[test]
fn undeclared_capability_is_refused_without_effect_and_audited() {
    let p = probe(Limits::default());
    let host = Host::default();
    let caps = CapSet { vfs: Some(&host), ..CapSet::default() };
    let (r, got) = capture_calls(|| run(&p, "probe-undeclared", &caps));
    assert_eq!(r.ok().map(|x| x.0), Some("refused\n".into()));
    assert_eq!(host.reads.load(Ordering::SeqCst), 0, "la capacité n'a pas été touchée");
    assert_eq!(got.calls.len(), 1);
    assert_eq!((got.calls[0].tool.as_str(), got.calls[0].cap_denied), ("probe-undeclared", 1));
}

#[test]
fn capability_not_granted_by_the_target_is_refused() {
    let p = probe(Limits::default());
    assert_eq!(run(&p, "probe-declared", &CapSet::default()).ok().map(|x| x.0), Some("refused\n".into()));
}

#[test]
fn infinite_loop_runs_out_of_fuel() {
    let p = probe(Limits { fuel: 5_000_000, ..Limits::default() });
    let e = run(&p, "probe-spin", &CapSet::default()).expect_err("doit s'arrêter");
    assert!(e.to_string().contains("carburant"), "{e}");
    // l'outil sain marche toujours ensuite : instance neuve
    assert_eq!(run(&p, "probe-echo", &CapSet::default()).ok().map(|x| x.0), Some("hello from wasm\n".into()));
}

#[test]
fn memory_growth_is_capped() {
    let p = probe(Limits { memory_bytes: 8 << 20, ..Limits::default() });
    assert_eq!(run(&p, "probe-membomb", &CapSet::default()).ok().map(|x| x.0), Some("capped\n".into()));
}

#[test]
fn huge_output_is_truncated_or_refused() {
    let p = probe(Limits::default());
    let (out, _) = run(&p, "probe-bigout", &CapSet::default()).expect("tronquée");
    assert!(out.len() < (1 << 20) + 200 && out.contains("tronquée"), "{}", out.len());
    // au-delà du plafond de transport : refus net, sans lire la mémoire de l'invité
    let p = probe(Limits { output_json_bytes: 1 << 20, ..Limits::default() });
    assert!(run(&p, "probe-bigout", &CapSet::default()).is_err());
}

#[test]
fn guest_trap_is_a_tool_error() {
    let p = probe(Limits::default());
    assert!(matches!(run(&p, "probe-trap", &CapSet::default()), Err(ToolError::Target(_))));
}

#[test]
fn capability_calls_are_budgeted() {
    let p = probe(Limits::default());
    let host = Host::default();
    let caps = CapSet { vfs: Some(&host), ..CapSet::default() };
    assert_eq!(run(&p, "probe-calls", &caps).ok().map(|x| x.0), Some("budget\n".into()));
    assert_eq!(host.reads.load(Ordering::SeqCst), Limits::default().cap_calls);
}

#[test]
fn wasi_import_is_refused_at_load() {
    let e = load("wasi", &wasm("wasi"), "00", &[], Limits::default()).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(e.contains("import refusé") && e.contains("wasi_snapshot_preview1"), "{e}");
}

#[test]
fn shadowing_a_sandbox_program_is_refused_at_load() {
    let e = load("shadow", &wasm("shadow"), "00", &["grep"], Limits::default()).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(e.contains("réservé"), "{e}");
}

#[test]
fn oversized_module_wrong_name_and_garbage_are_refused() {
    let w = wasm("probe");
    assert!(load("probe", &w, "00", &[], Limits { module_bytes: 1024, ..Limits::default() }).is_err());
    assert!(load("autre", &w, "00", &[], Limits::default()).is_err(), "le nom déclaré doit correspondre");
    assert!(load("probe", b"\0asm garbage", "00", &[], Limits::default()).is_err());
    assert!(load("probe", &w, "00", &[], Limits { manifest_bytes: 64, ..Limits::default() }).is_err());
    assert!(load("probe", &w, "00", &[], Limits { tools: 2, ..Limits::default() }).is_err());
}

#[test]
fn module_with_huge_initial_memory_is_refused() {
    let w = wasm("probe");
    // la mémoire initiale (1 page) dépasse une limite de 32 Kio : instanciation refusée
    assert!(load("probe", &w, "00", &[], Limits { memory_bytes: 32 << 10, ..Limits::default() }).is_err());
}

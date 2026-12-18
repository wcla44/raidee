//! Exécuteur privilégié de l'anneau native (ADR 0015).
//!
//! **Code de sécurité.** C'est le SEUL composant de raidee qui écrit sur une machine. Il tourne en
//! root, séparé du raidlet (qui reste non privilégié et sans écriture), et n'écoute que sur une
//! socket Unix locale. Il ne fait confiance à personne, raidlet compris : il revérifie lui-même
//! chaque mission. Il empêche :
//! - l'exécution d'une mission non signée par le serveur épinglé (clé lue dans la config locale) ;
//! - l'exécution sans validation, auto-validée, ou d'un script différent de celui approuvé
//!   (`raidee_trust::check_approval`) ;
//! - l'exécution sur une cible où l'anneau native n'est pas activé localement (plafond local) ;
//! - l'exécution d'une mission expirée, ou d'une même proposition DEUX fois, même après un
//!   redémarrage (registre persistant des propositions exécutées).

use raidee_proto::Mission;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Délai maximal d'exécution (secondes).
pub const MAX_TIMEOUT_S: u32 = 300;
/// Sortie maximale conservée par flux.
pub const MAX_OUTPUT: usize = 1 << 20;
/// Tolérance d'horloge (secondes).
const CLOCK_SKEW_S: u64 = 60;

/// La partie de la config du raidlet que l'exécuteur lit (le reste est ignoré).
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// Section `[raidlet]`.
    pub raidlet: Main,
    /// Cibles.
    #[serde(default)]
    pub target: BTreeMap<String, Target>,
}

/// `[raidlet]`.
#[derive(Debug, Clone, Deserialize)]
pub struct Main {
    /// Nom du raidlet (les missions doivent lui être adressées).
    pub name: String,
    /// Clé publique de signature du serveur, épinglée à l'enrôlement.
    pub server_signing_key: String,
    /// Durée de vie maximale d'une mission.
    #[serde(default = "default_ttl")]
    pub max_mission_ttl_s: u64,
    /// Dossier d'état du raidlet : on y lit la clé hybride du serveur qu'il a adoptée (ADR 0029).
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
}

fn default_ttl() -> u64 {
    600
}

/// `[target.<nom>]`.
#[derive(Debug, Clone, Deserialize)]
pub struct Target {
    /// Anneaux acceptés localement.
    #[serde(default)]
    pub rings: Vec<String>,
}

/// Réponse renvoyée au raidlet.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reply {
    /// Mission acceptée et exécutée.
    pub ok: bool,
    /// Code de refus (si `ok` est faux).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Message.
    #[serde(default)]
    pub message: String,
    /// Code de sortie.
    #[serde(default)]
    pub exit: i32,
    /// Sortie standard (UTF-8 avec remplacement).
    #[serde(default)]
    pub stdout: String,
    /// Sortie d'erreur.
    #[serde(default)]
    pub stderr: String,
    /// Sortie tronquée.
    #[serde(default)]
    pub truncated: bool,
}

impl Reply {
    fn refused(code: &str, message: impl Into<String>) -> Reply {
        Reply { ok: false, code: Some(code.into()), message: message.into(), ..Reply::default() }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// L'exécuteur : config, registre des propositions déjà exécutées, audit.
pub struct Native {
    cfg: Config,
    state_dir: PathBuf,
    executed: HashSet<String>,
    last_hash: String,
}

impl Native {
    /// Ouvre l'exécuteur ; `state_dir` contient le registre `executed` et l'audit `audit.jsonl`.
    pub fn open(cfg: Config, state_dir: &Path) -> Result<Native, String> {
        std::fs::create_dir_all(state_dir).map_err(|e| format!("{} : {e}", state_dir.display()))?;
        let executed = std::fs::read_to_string(state_dir.join("executed"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        let last_hash = std::fs::read_to_string(state_dir.join("audit.jsonl"))
            .ok()
            .and_then(|s| s.lines().last().and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok()))
            .and_then(|v| v["hash"].as_str().map(String::from))
            .unwrap_or_else(|| "genesis".into());
        Ok(Native { cfg, state_dir: state_dir.to_path_buf(), executed, last_hash })
    }

    /// Vérifie une mission (sans l'exécuter). Ordre : signature, destinataire, cible et plafond
    /// local, validation, fenêtre de temps, unicité de la proposition.
    pub fn verify(&self, m: &Mission) -> Result<(), (&'static str, String)> {
        let pin = raidee_trust::effective_server_pin(&self.cfg.raidlet.server_signing_key, self.cfg.raidlet.state_dir.as_deref());
        raidee_trust::verify_mission(&pin, m).map_err(|_| ("bad_signature", "signature de mission invalide".to_string()))?;
        if m.raidlet.0 != self.cfg.raidlet.name {
            return Err(("wrong_raidlet", format!("mission adressée à {}", m.raidlet.0)));
        }
        let t = self.cfg.target.get(&m.target.0).ok_or(("unknown_target", format!("cible inconnue : {}", m.target.0)))?;
        if !t.rings.iter().any(|r| r == "native") {
            return Err(("ring_denied", format!("anneau native non activé localement pour {}", m.target.0)));
        }
        let a = raidee_trust::check_approval(m).map_err(|e| ("not_approved", e.to_string()))?;
        let n = now();
        if m.issued_at > n + CLOCK_SKEW_S
            || m.expires_at <= n
            || m.expires_at.saturating_sub(m.issued_at) > self.cfg.raidlet.max_mission_ttl_s
        {
            return Err(("expired", "mission expirée ou durée de vie excessive".into()));
        }
        if self.executed.contains(&a.proposal) {
            return Err(("replayed", format!("proposition {} déjà exécutée", a.proposal)));
        }
        Ok(())
    }

    /// Vérifie, enregistre (AVANT d'exécuter : en cas de panne, on n'exécute pas deux fois), exécute.
    pub fn handle(&mut self, m: &Mission) -> Reply {
        if let Err((code, msg)) = self.verify(m) {
            self.audit(serde_json::json!({"event": "native.refused", "mission": m.id, "code": code, "message": msg,
                "proposal": m.approval.as_ref().map(|a| a.proposal.clone())}));
            return Reply::refused(code, msg);
        }
        let Some(a) = m.approval.clone() else { return Reply::refused("not_approved", "validation absente") };
        if let Err(e) = self.mark_executed(&a.proposal) {
            return Reply::refused("internal", format!("registre des exécutions inaccessible : {e}"));
        }
        self.audit(serde_json::json!({"event": "native.start", "mission": m.id, "target": m.target.0, "proposal": a.proposal,
            "proposed_by": a.proposed_by, "approved_by": a.approved_by, "script": m.script, "script_sha256": a.script_sha256}));
        let start = Instant::now();
        let r = run_shell(&m.script, Duration::from_secs(u64::from(m.limits.timeout_s.clamp(1, MAX_TIMEOUT_S))));
        self.audit(serde_json::json!({"event": "native.done", "mission": m.id, "proposal": a.proposal, "exit": r.exit,
            "duration_ms": start.elapsed().as_millis() as u64, "stdout_sha256": raidee_trust::sha256_hex(r.stdout.as_bytes()),
            "stderr_sha256": raidee_trust::sha256_hex(r.stderr.as_bytes())}));
        r
    }

    fn mark_executed(&mut self, proposal: &str) -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(self.state_dir.join("executed"))?;
        writeln!(f, "{proposal}")?;
        f.sync_data()?;
        self.executed.insert(proposal.to_string());
        Ok(())
    }

    fn audit(&mut self, mut entry: serde_json::Value) {
        entry["ts"] = now().into();
        entry["prev"] = self.last_hash.clone().into();
        let hash = raidee_trust::chain_hash(&self.last_hash, &entry.to_string());
        entry["hash"] = hash.clone().into();
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(self.state_dir.join("audit.jsonl")) {
            let _ = writeln!(f, "{entry}");
            let _ = f.sync_data();
        }
        self.last_hash = hash;
    }
}

/// Lit au plus `MAX_OUTPUT` octets, puis vide le reste (pour ne pas bloquer le processus).
fn capture(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        let mut truncated = false;
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                break;
            }
            let room = MAX_OUTPUT.saturating_sub(out.len());
            out.extend_from_slice(&buf[..n.min(room)]);
            truncated |= n > room;
        }
        (out, truncated)
    })
}

/// Exécute `script` avec `/bin/sh -c`, environnement minimal, dans son propre groupe de processus
/// (tué en entier au délai).
pub fn run_shell(script: &str, timeout: Duration) -> Reply {
    use std::os::unix::process::CommandExt;
    let child = Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C.UTF-8")
        .env("HOME", "/root")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return Reply { ok: true, exit: 127, stderr: format!("lancement impossible : {e}"), ..Reply::default() },
    };
    let (Some(o), Some(e)) = (child.stdout.take(), child.stderr.take()) else {
        return Reply { ok: true, exit: 125, stderr: "flux indisponibles".into(), ..Reply::default() };
    };
    let (ho, he) = (capture(o), capture(e));
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() >= deadline => {
                timed_out = true;
                let pid = nix::unistd::Pid::from_raw(child.id() as i32);
                let _ = nix::sys::signal::killpg(pid, nix::sys::signal::Signal::SIGKILL);
                break child.wait().ok();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break None,
        }
    };
    let (out, t1) = ho.join().unwrap_or_default();
    let (err, t2) = he.join().unwrap_or_default();
    let mut stderr = String::from_utf8_lossy(&err).into_owned();
    if timed_out {
        stderr.push_str(&format!("\n[raidee-executor] délai de {} s dépassé : groupe de processus tué", timeout.as_secs()));
    }
    let exit = if timed_out { 124 } else { status.and_then(|s| s.code()).unwrap_or(128) };
    Reply {
        ok: true,
        code: None,
        message: String::new(),
        exit,
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr,
        truncated: t1 || t2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use raidee_proto::{Approval, Limits, RaidletId, Ring, TargetId};
    use raidee_trust::{Keypair, sha256_hex, sign_mission};

    fn setup(rings: &[&str]) -> (Native, Keypair, PathBuf) {
        let server = Keypair::generate();
        let dir = std::env::temp_dir().join(format!("raidee-executor-test-{}", raidee_trust::random_b64(6)));
        let mut target = BTreeMap::new();
        target.insert("n1".to_string(), Target { rings: rings.iter().map(|r| r.to_string()).collect() });
        let cfg = Config {
            raidlet: Main { name: "r1".into(), server_signing_key: server.public_b64(), max_mission_ttl_s: 600, state_dir: None },
            target,
        };
        let n = Native::open(cfg, &dir).expect("open");
        (n, server, dir)
    }

    fn mission(server: &Keypair, script: &str, f: impl FnOnce(&mut Mission)) -> Mission {
        let t = now();
        let mut m = Mission {
            id: format!("m-{}", raidee_trust::random_b64(6)),
            raidlet: RaidletId("r1".into()),
            target: TargetId("n1".into()),
            script: script.into(),
            ring: Ring::Native,
            limits: Limits { timeout_s: 10, max_output_bytes: 1 << 20 },
            issued_at: t,
            expires_at: t + 120,
            nonce: raidee_trust::random_b64(12),
            on_behalf_of: "claude".into(),
            approval: Some(Approval {
                proposal: format!("p-{}", raidee_trust::random_b64(6)),
                proposed_by: "claude".into(),
                approved_by: "alice".into(),
                script_sha256: sha256_hex(script.as_bytes()),
                approved_at: t,
            }),
            session: None,
            signature: None,
        };
        f(&mut m);
        sign_mission(server, &mut m);
        m
    }

    fn code(r: &Reply) -> &str {
        r.code.as_deref().unwrap_or("ok")
    }

    #[test]
    fn runs_an_approved_mission_once() {
        let (mut n, s, dir) = setup(&["sandbox", "native"]);
        let m = mission(&s, "echo bonjour; echo oups >&2; exit 3", |_| {});
        let r = n.handle(&m);
        assert!(r.ok, "{r:?}");
        assert_eq!((r.exit, r.stdout.trim(), r.stderr.trim()), (3, "bonjour", "oups"));
        // rejeu de la même mission : refusé, et toujours refusé après redémarrage
        assert_eq!(code(&n.handle(&m)), "replayed");
        let cfg = n.cfg.clone();
        let mut n2 = Native::open(cfg, &dir).expect("open");
        assert_eq!(code(&n2.handle(&m)), "replayed");
    }

    #[test]
    fn refuses_what_it_must() {
        let (mut n, s, _) = setup(&["sandbox", "native"]);
        let mark = std::env::temp_dir().join(format!("raidee-executor-pwned-{}", raidee_trust::random_b64(6)));
        let script = format!("touch {}", mark.display());
        // signature d'un autre serveur
        let other = Keypair::generate();
        assert_eq!(code(&n.handle(&mission(&other, &script, |_| {}))), "bad_signature");
        // mission modifiée après signature (script substitué)
        let mut m = mission(&s, "true", |_| {});
        m.script = script.clone();
        assert_eq!(code(&n.handle(&m)), "bad_signature");
        // sans validation, auto-validée, script ≠ script approuvé (même signés par le serveur)
        assert_eq!(code(&n.handle(&mission(&s, &script, |m| m.approval = None))), "not_approved");
        let self_ok = mission(&s, &script, |m| {
            if let Some(a) = m.approval.as_mut() {
                a.approved_by = "claude".into();
            }
        });
        assert_eq!(code(&n.handle(&self_ok)), "not_approved");
        let swapped = mission(&s, &script, |m| {
            if let Some(a) = m.approval.as_mut() {
                a.script_sha256 = sha256_hex(b"true");
            }
        });
        assert_eq!(code(&n.handle(&swapped)), "not_approved");
        // anneau sandbox, autre raidlet, cible inconnue, mission expirée
        assert_eq!(code(&n.handle(&mission(&s, &script, |m| m.ring = Ring::Sandbox))), "not_approved");
        assert_eq!(code(&n.handle(&mission(&s, &script, |m| m.raidlet = RaidletId("r2".into())))), "wrong_raidlet");
        assert_eq!(code(&n.handle(&mission(&s, &script, |m| m.target = TargetId("x".into())))), "unknown_target");
        assert_eq!(
            code(&n.handle(&mission(&s, &script, |m| {
                m.issued_at -= 1000;
                m.expires_at = m.issued_at + 100;
                if let Some(a) = m.approval.as_mut() {
                    a.approved_at = m.issued_at;
                }
            }))),
            "expired"
        );
        assert!(!mark.exists(), "aucune mission refusée ne doit avoir d'effet");
    }

    #[test]
    fn local_ceiling_wins() {
        let (mut n, s, _) = setup(&["sandbox"]);
        assert_eq!(code(&n.handle(&mission(&s, "true", |_| {}))), "ring_denied");
    }

    #[test]
    fn timeout_kills_the_whole_group() {
        let r = run_shell("sleep 30 & sleep 30; echo jamais", Duration::from_secs(1));
        assert_eq!(r.exit, 124);
        assert!(!r.stdout.contains("jamais"));
    }
}

//! Vérification et exécution des missions (I4, I5, I7, I8).

use crate::config::{Config, TargetCfg, build_sandbox};
use crate::redact::redact;
use raidee_proto::{FromRaidlet, Mission, MissionResult, RaidletId, Ring};
use raidee_sandbox::{Budget, Sandbox};
use raidee_trust::{Keypair, chain_hash, sha256_hex, sign_result, verify_mission};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Tolérance d'horloge entre serveur et raidlet.
const CLOCK_SKEW_S: u64 = 60;
/// Plafonds absolus du raidlet, quelle que soit la demande.
const MAX_TIMEOUT_S: u32 = 300;
const MAX_OUTPUT: u32 = 4 << 20;

/// Secondes Unix.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Une cible prête : sa configuration et sa sandbox.
pub struct Target {
    /// Configuration.
    pub cfg: TargetCfg,
    /// Sandbox.
    pub sandbox: Sandbox,
}

/// Tout ce qu'il faut pour traiter des missions.
pub struct Executor {
    name: String,
    server_key: String,
    max_ttl: u64,
    key: Keypair,
    targets: BTreeMap<String, Target>,
    nonces: Mutex<HashMap<String, u64>>,
    native_socket: Option<PathBuf>,
    audit: Mutex<Audit>,
    /// Protections critiques inactives (I7) : si non vide, toute mission est refusée.
    pub critical: Vec<String>,
    /// Protections secondaires inactives.
    pub degraded: Vec<String>,
}

/// Sortie brute d'une exécution : code, stdout, stderr, tronquée (avant caviardage).
type RawOutput = (i32, Vec<u8>, Vec<u8>, bool);

/// Journal d'audit local, chaîné (I8).
pub struct Audit {
    path: PathBuf,
    last: String,
    seq: u64,
}

impl Audit {
    /// Ouvre (et reprend la chaîne de) `path`.
    pub fn open(path: PathBuf) -> Audit {
        let (mut last, mut seq) = ("genesis".to_string(), 0u64);
        if let Ok(s) = std::fs::read_to_string(&path) {
            if let Some(l) = s.lines().last() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(l) {
                    last = v["hash"].as_str().unwrap_or("genesis").to_string();
                    seq = v["seq"].as_u64().unwrap_or(0);
                }
            }
        }
        Audit { path, last, seq }
    }

    /// Ajoute une entrée ; renvoie son hash.
    pub fn append(&mut self, mut entry: serde_json::Value) -> String {
        self.seq += 1;
        entry["seq"] = self.seq.into();
        entry["prev"] = self.last.clone().into();
        let body = entry.to_string();
        let hash = chain_hash(&self.last, &body);
        entry["hash"] = hash.clone().into();
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(f, "{entry}");
            let _ = f.sync_data();
        }
        self.last = hash.clone();
        hash
    }
}

impl Executor {
    /// Prépare les cibles et lance l'auto-test.
    pub fn new(cfg: &Config, key: Keypair) -> Executor {
        let targets = cfg.target.iter().map(|(n, t)| (n.clone(), Target { cfg: t.clone(), sandbox: build_sandbox(t) })).collect();
        let mut e = Executor {
            name: cfg.raidlet.name.clone(),
            server_key: cfg.raidlet.server_signing_key.clone(),
            max_ttl: cfg.raidlet.max_mission_ttl_s,
            native_socket: cfg.raidlet.native_socket.clone(),
            key,
            targets,
            nonces: Mutex::new(HashMap::new()),
            audit: Mutex::new(Audit::open(cfg.raidlet.state_dir.join("audit.jsonl"))),
            critical: Vec::new(),
            degraded: Vec::new(),
        };
        let (c, d) = e.selftest();
        e.critical = c;
        e.degraded = d;
        e
    }

    /// Cibles servies.
    pub fn targets(&self) -> &BTreeMap<String, Target> {
        &self.targets
    }

    /// Auto-test : on vérifie que les protections tiennent **vraiment**, au lieu de le supposer.
    pub fn selftest(&self) -> (Vec<String>, Vec<String>) {
        let (mut crit, mut warn) = (Vec::new(), Vec::new());
        // SAFETY-free : getuid via /proc/self/status pour ne pas dépendre de libc ici
        let uid0 = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).map(|l| l.split_whitespace().nth(2) == Some("0")))
            .unwrap_or(false);
        if uid0 {
            warn.push("le raidlet tourne en root (attendu : utilisateur dédié, voir l'unité systemd)".into());
        }
        let b = Budget { timeout: Duration::from_secs(10), ..Budget::default() };
        for (name, t) in &self.targets {
            if t.cfg.caps.iter().any(|c| c == "vfs") {
                let probe = "/etc/.raidee-selftest";
                // la sandbox doit d'abord FONCTIONNER (un shell, des programmes)…
                match t.sandbox.run("true", b) {
                    Ok(o) if o.exit == 0 => {}
                    Ok(o) => crit.push(format!("{name} : sandbox inutilisable : {}", String::from_utf8_lossy(&o.stderr).trim())),
                    Err(e) => crit.push(format!("{name} : sandbox inutilisable : {e}")),
                }
                // … et ne pas pouvoir écrire sur l'hôte
                let r = t.sandbox.run(&format!("echo x > {probe}"), b);
                if std::path::Path::new(probe).exists() || matches!(r, Ok(ref o) if o.exit == 0) {
                    crit.push(format!("{name} : la sandbox a pu écrire sur l'hôte"));
                }
                if std::path::Path::new("/etc/shadow").exists() {
                    if let Ok(o) = t.sandbox.run("cat /etc/shadow", b) {
                        if o.exit == 0 {
                            crit.push(format!("{name} : /etc/shadow lisible malgré le masque"));
                        }
                    }
                }
            }
        }
        (crit, warn)
    }

    fn check(&self, m: &Mission) -> Result<&Target, (String, String)> {
        let err = |c: &str, msg: String| (c.to_string(), msg);
        verify_mission(&self.server_key, m).map_err(|_| err("bad_signature", "signature de mission invalide".into()))?;
        if m.raidlet.0 != self.name {
            return Err(err("wrong_raidlet", format!("mission adressée à {}", m.raidlet.0)));
        }
        let t = self.targets.get(&m.target.0).ok_or_else(|| err("unknown_target", format!("cible inconnue : {}", m.target.0)))?;
        if m.ring == Ring::Native {
            // plafond LOCAL d'abord : le serveur ne peut pas activer l'anneau native à distance
            if !t.cfg.rings.iter().any(|r| r == "native") || self.native_socket.is_none() {
                return Err(err("ring_denied", format!("anneau native non activé sur la cible {}", m.target.0)));
            }
            // validation humaine (ou politique) liée au script exact ; l'exécuteur la revérifie
            raidee_trust::check_approval(m).map_err(|e| err("not_approved", e.to_string()))?;
        }
        let n = now();
        if m.issued_at > n + CLOCK_SKEW_S || m.expires_at <= n || m.expires_at.saturating_sub(m.issued_at) > self.max_ttl {
            return Err(err("expired", "mission expirée ou durée de vie excessive".into()));
        }
        let mut nonces = self.nonces.lock().map_err(|_| err("internal", "verrou".into()))?;
        nonces.retain(|_, exp| *exp + CLOCK_SKEW_S > n);
        if nonces.insert(m.nonce.clone(), m.expires_at).is_some() {
            return Err(err("replayed", "nonce déjà vu (rejeu)".into()));
        }
        if !self.critical.is_empty() {
            return Err(err("degraded", format!("protections critiques inactives : {}", self.critical.join("; "))));
        }
        Ok(t)
    }

    /// Traite une mission : vérifier, exécuter, caviarder, auditer, signer.
    pub fn handle(&self, m: Mission) -> FromRaidlet {
        let t = match self.check(&m) {
            Ok(t) => t,
            Err((code, message)) => {
                self.audit_append(serde_json::json!({"ts": now(), "event": "mission.refused", "mission": m.id, "code": code, "on_behalf_of": m.on_behalf_of}));
                return FromRaidlet::Error { id: Some(m.id), code, message };
            }
        };
        let budget = Budget {
            timeout: Duration::from_secs(u64::from(m.limits.timeout_s.clamp(1, MAX_TIMEOUT_S))),
            max_output: m.limits.max_output_bytes.clamp(1024, MAX_OUTPUT) as usize,
            ..Budget::default()
        };
        let start = Instant::now();
        let (exit, out, err, truncated) = if m.ring == Ring::Native {
            match self.forward_native(&m) {
                Ok(x) => x,
                Err((code, message)) => {
                    self.audit_append(serde_json::json!({"ts": now(), "event": "mission.refused", "mission": m.id, "code": code, "on_behalf_of": m.on_behalf_of, "ring": "native"}));
                    return FromRaidlet::Error { id: Some(m.id), code, message };
                }
            }
        } else {
            match t.sandbox.run(&m.script, budget) {
                Ok(o) => (o.exit, o.stdout, o.stderr, o.truncated),
                Err(e) => (125, Vec::new(), e.into_bytes(), false),
            }
        };
        let duration_ms = start.elapsed().as_millis() as u64;
        let (stdout, r1) = redact(&String::from_utf8_lossy(&out));
        let (stderr, r2) = redact(&String::from_utf8_lossy(&err));
        let audit_hash = self.audit_append(serde_json::json!({
            "ts": now(), "event": "mission.done", "mission": m.id, "target": m.target.0,
            "on_behalf_of": m.on_behalf_of, "script": m.script, "exit": exit, "ring": if m.ring == Ring::Native { "native" } else { "sandbox" },
            "proposal": m.approval.as_ref().map(|a| a.proposal.clone()), "approved_by": m.approval.as_ref().map(|a| a.approved_by.clone()), "duration_ms": duration_ms,
            "stdout_sha256": sha256_hex(stdout.as_bytes()), "stderr_sha256": sha256_hex(stderr.as_bytes()),
            "redactions": r1 + r2,
        }));
        let mut r = MissionResult {
            id: m.id,
            raidlet: RaidletId(self.name.clone()),
            exit,
            stdout,
            stderr,
            truncated,
            redactions: r1 + r2,
            duration_ms,
            audit_hash,
            signature: None,
        };
        sign_result(&self.key, &mut r);
        FromRaidlet::Result(r)
    }

    /// Transmet une mission native (déjà vérifiée) à l'exécuteur privilégié local, qui la
    /// revérifie. Le raidlet n'exécute rien lui-même hors sandbox.
    fn forward_native(&self, m: &Mission) -> Result<RawOutput, (String, String)> {
        use std::io::{BufRead, BufReader, Write};
        let e = |c: &str, msg: String| (c.to_string(), msg);
        let path = self.native_socket.as_ref().ok_or_else(|| e("ring_denied", "pas d'exécuteur privilégié".into()))?;
        let mut s = std::os::unix::net::UnixStream::connect(path)
            .map_err(|x| e("native_unavailable", format!("exécuteur privilégié injoignable ({}) : {x}", path.display())))?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(u64::from(m.limits.timeout_s.clamp(1, MAX_TIMEOUT_S)) + 15)));
        let line = serde_json::to_string(m).map_err(|x| e("internal", x.to_string()))?;
        writeln!(s, "{line}").map_err(|x| e("native_unavailable", x.to_string()))?;
        let mut reply = String::new();
        BufReader::new(&s).read_line(&mut reply).map_err(|x| e("native_unavailable", x.to_string()))?;
        let v: serde_json::Value = serde_json::from_str(&reply).map_err(|x| e("native_unavailable", format!("réponse illisible : {x}")))?;
        if v["ok"].as_bool() != Some(true) {
            return Err(e(
                &format!("native_{}", v["code"].as_str().unwrap_or("refused")),
                v["message"].as_str().unwrap_or("refusée par l'exécuteur privilégié").to_string(),
            ));
        }
        let txt = |k: &str| v[k].as_str().unwrap_or_default().as_bytes().to_vec();
        Ok((v["exit"].as_i64().unwrap_or(125) as i32, txt("stdout"), txt("stderr"), v["truncated"].as_bool().unwrap_or(false)))
    }

    fn audit_append(&self, v: serde_json::Value) -> String {
        self.audit.lock().map(|mut a| a.append(v)).unwrap_or_default()
    }
}

/// Partagé entre tâches.
pub type SharedExecutor = Arc<Executor>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Main, preset_node};
    use raidee_proto::{Limits, TargetId};
    use raidee_trust::sign_mission;

    fn setup() -> (Executor, Keypair) {
        setup_with(None)
    }

    /// `native` : chemin de la socket de l'exécuteur privilégié ; active l'anneau native sur srv1.
    fn setup_with(native: Option<std::path::PathBuf>) -> (Executor, Keypair) {
        let server = Keypair::generate();
        let dir = std::env::temp_dir().join(format!("raidlet-test-{}", raidee_trust::random_b64(6)));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = Config {
            raidlet: Main {
                name: "srv1".into(),
                server_url: "https://x:1".into(),
                server_cert_fp: "sha256:00".into(),
                server_signing_key: server.public_b64(),
                state_dir: dir,
                max_in_flight: 1,
                max_mission_ttl_s: 600,
                key_file: None,
                native_socket: native.clone(),
                release_key: None,
            },
            target: [("srv1".to_string(), {
                let mut t = preset_node();
                if native.is_some() {
                    t.rings.push("native".into());
                }
                t
            })]
            .into_iter()
            .collect(),
        };
        (Executor::new(&cfg, Keypair::generate()), server)
    }

    fn mission(server: &Keypair, f: impl FnOnce(&mut Mission)) -> Mission {
        let n = now();
        let mut m = Mission {
            id: format!("m-{}", raidee_trust::random_b64(6)),
            raidlet: RaidletId("srv1".into()),
            target: TargetId("srv1".into()),
            script: "echo ok".into(),
            ring: Ring::Sandbox,
            limits: Limits { timeout_s: 10, max_output_bytes: 4096 },
            issued_at: n,
            expires_at: n + 60,
            nonce: raidee_trust::random_b64(12),
            on_behalf_of: "test".into(),
            approval: None,
            signature: None,
        };
        f(&mut m);
        sign_mission(server, &mut m);
        m
    }

    fn code(r: FromRaidlet) -> String {
        match r {
            FromRaidlet::Result(r) => format!("exit={}", r.exit),
            FromRaidlet::Error { code, .. } => code,
            _ => "?".into(),
        }
    }

    #[test]
    fn valid_mission_runs_and_result_is_signed() {
        let (e, s) = setup();
        match e.handle(mission(&s, |_| {})) {
            FromRaidlet::Result(r) => {
                assert_eq!((r.exit, r.stdout.trim()), (0, "ok"));
                assert!(r.signature.is_some() && !r.audit_hash.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn replay_is_refused() {
        let (e, s) = setup();
        let m = mission(&s, |_| {});
        assert_eq!(code(e.handle(m.clone())), "exit=0");
        assert_eq!(code(e.handle(m)), "replayed");
    }

    #[test]
    fn tampered_mission_is_refused() {
        let (e, s) = setup();
        let mut m = mission(&s, |_| {});
        m.script = "cat /etc/hostname".into();
        assert_eq!(code(e.handle(m)), "bad_signature");
    }

    #[test]
    fn mission_signed_by_another_key_is_refused() {
        let (e, _) = setup();
        assert_eq!(code(e.handle(mission(&Keypair::generate(), |_| {}))), "bad_signature");
    }

    #[test]
    fn wrong_recipient_expired_native_and_unknown_target_are_refused() {
        let (e, s) = setup();
        assert_eq!(code(e.handle(mission(&s, |m| m.raidlet = RaidletId("srv2".into())))), "wrong_raidlet");
        assert_eq!(code(e.handle(mission(&s, |m| m.expires_at = now() - 1))), "expired");
        assert_eq!(code(e.handle(mission(&s, |m| m.expires_at = m.issued_at + 100_000))), "expired");
        assert_eq!(code(e.handle(mission(&s, |m| m.ring = Ring::Native))), "ring_denied");
        assert_eq!(code(e.handle(mission(&s, |m| m.target = TargetId("autre".into())))), "unknown_target");
    }

    fn approved(m: &mut Mission) {
        m.ring = Ring::Native;
        m.approval = Some(raidee_proto::Approval {
            proposal: "p-1".into(),
            proposed_by: "claude".into(),
            approved_by: "alice".into(),
            script_sha256: raidee_trust::sha256_hex(m.script.as_bytes()),
            approved_at: m.issued_at,
        });
    }

    #[test]
    fn native_ring_attack_cases() {
        // plafond local absent : refusé même validé
        let (e, s) = setup();
        assert_eq!(code(e.handle(mission(&s, approved))), "ring_denied");
        // plafond présent, mais validation absente / auto-validation / script substitué
        let sock = std::env::temp_dir().join(format!("raidlet-native-{}.sock", raidee_trust::random_b64(6)));
        let (e, s) = setup_with(Some(sock.clone()));
        assert_eq!(code(e.handle(mission(&s, |m| m.ring = Ring::Native))), "not_approved");
        assert_eq!(
            code(e.handle(mission(&s, |m| {
                approved(m);
                if let Some(a) = m.approval.as_mut() {
                    a.approved_by = "claude".into();
                }
            }))),
            "not_approved"
        );
        assert_eq!(
            code(e.handle(mission(&s, |m| {
                approved(m);
                m.script = "rm -rf /tmp/x".into();
            }))),
            "not_approved"
        );
        // tout est en règle mais aucun exécuteur privilégié n'écoute : refus propre, rien d'exécuté
        assert_eq!(code(e.handle(mission(&s, approved))), "native_unavailable");
    }
}

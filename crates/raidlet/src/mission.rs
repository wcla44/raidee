//! Vérification et exécution des missions (I4, I5, I7, I8).

use crate::config::{Config, Plugins, TargetCfg, build_sandbox};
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
    /// Épingle de la clé du serveur ; devient hybride quand le serveur l'annonce (ADR 0029).
    server_key: std::sync::RwLock<String>,
    state_dir: PathBuf,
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
    /// Prépare les cibles (avec les plugins hors arbre déjà chargés) et lance l'auto-test.
    pub fn new(cfg: &Config, key: Keypair, plugins: &Plugins) -> Executor {
        let targets = cfg.target.iter().map(|(n, t)| (n.clone(), Target { cfg: t.clone(), sandbox: build_sandbox(t, plugins) })).collect();
        let mut e = Executor {
            name: cfg.raidlet.name.clone(),
            server_key: std::sync::RwLock::new(raidee_trust::effective_server_pin(
                &cfg.raidlet.server_signing_key,
                Some(&cfg.raidlet.state_dir),
            )),
            state_dir: cfg.raidlet.state_dir.clone(),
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
            // sql-ro (ADR 0023) : le compte est vérifié dès le démarrage, pour que la cible soit
            // signalée dégradée tout de suite ; la capacité le revérifie à chaque connexion et
            // refuse toute requête tant que le compte est trop privilégié (fail-closed).
            if t.cfg.caps.iter().any(|c| c == "sql-ro") {
                match &t.sandbox.caps().sql {
                    None => warn.push(format!("{name} : sql-ro indisponible (configuration ou AC illisible)")),
                    Some(s) => {
                        if let Err(e) = s.check() {
                            warn.push(format!("{name} : sql-ro refusé : {e}"));
                        }
                    }
                }
            }
        }
        (crit, warn)
    }

    fn check(&self, m: &Mission, session: &str) -> Result<&Target, (String, String)> {
        let err = |c: &str, msg: String| (c.to_string(), msg);
        let pin = self.server_key.read().map_err(|_| err("internal", "verrou".into()))?.clone();
        verify_mission(&pin, m).map_err(|_| err("bad_signature", "signature de mission invalide".into()))?;
        // liée à CETTE connexion (ADR 0027) : une mission captée ne peut être rejouée ni après une
        // reconnexion ni après un redémarrage (le cache des nonces, en mémoire, serait vide)
        if session.is_empty() || m.session.as_deref() != Some(session) {
            return Err(err("wrong_session", "mission d'une autre session (rejeu ?)".into()));
        }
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

    /// Annonce de la clé hybride du serveur (ADR 0029) : adoptée si elle prolonge l'épingle
    /// actuelle (même identité Ed25519, preuve des deux moitiés liée à ce raidlet et à cette
    /// session), puis gardée dans le dossier d'état. Erreur : la connexion est coupée.
    pub fn adopt_server_key(&self, key: &str, proof: &str, session: &str) -> Result<bool, String> {
        let mut pin = self.server_key.write().map_err(|_| "verrou".to_string())?;
        raidee_trust::verify_server_key(&pin, key, &self.name, session, proof)
            .map_err(|_| "clé de serveur annoncée refusée (autre identité, ou preuve invalide)".to_string())?;
        if pin.trim() == key.trim() {
            return Ok(false);
        }
        raidee_trust::write_secret_atomic(&self.state_dir.join(raidee_trust::SERVER_KEY_PIN_FILE), key)?;
        *pin = key.trim().to_string();
        Ok(true)
    }

    /// Traite une mission reçue sur la session `session` (nonce du défi d'authentification de la
    /// connexion) : vérifier, exécuter, caviarder, auditer, signer.
    pub fn handle(&self, m: Mission, session: &str) -> FromRaidlet {
        let t = match self.check(&m, session) {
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
        // appels d'outils de plugins hors arbre faits pendant la mission (ADR 0024), pour l'audit
        let mut plugin_calls = raidee_plugin_host::Captured::default();
        let (exit, out, err, truncated) = if m.ring == Ring::Native {
            match self.forward_native(&m) {
                Ok(x) => x,
                Err((code, message)) => {
                    self.audit_append(serde_json::json!({"ts": now(), "event": "mission.refused", "mission": m.id, "code": code, "on_behalf_of": m.on_behalf_of, "ring": "native"}));
                    return FromRaidlet::Error { id: Some(m.id), code, message };
                }
            }
        } else {
            let (r, calls) = raidee_plugin_host::capture_calls(|| t.sandbox.run(&m.script, budget));
            plugin_calls = calls;
            match r {
                Ok(o) => (o.exit, o.stdout, o.stderr, o.truncated),
                Err(e) => (125, Vec::new(), e.into_bytes(), false),
            }
        };
        let duration_ms = start.elapsed().as_millis() as u64;
        let (stdout, r1) = redact(&String::from_utf8_lossy(&out));
        let (stderr, r2) = redact(&String::from_utf8_lossy(&err));
        let mut entry = serde_json::json!({
            "ts": now(), "event": "mission.done", "mission": m.id, "target": m.target.0,
            "on_behalf_of": m.on_behalf_of, "script": m.script, "exit": exit, "ring": if m.ring == Ring::Native { "native" } else { "sandbox" },
            "proposal": m.approval.as_ref().map(|a| a.proposal.clone()), "approved_by": m.approval.as_ref().map(|a| a.approved_by.clone()), "duration_ms": duration_ms,
            "stdout_sha256": sha256_hex(stdout.as_bytes()), "stderr_sha256": sha256_hex(stderr.as_bytes()),
            "redactions": r1 + r2,
        });
        if !plugin_calls.calls.is_empty() {
            // plugin, version, sha256, outil, issue, appels de capacités et refus
            entry["plugin_calls"] = serde_json::to_value(&plugin_calls.calls).unwrap_or_default();
            entry["plugin_calls_dropped"] = plugin_calls.dropped.into();
        }
        let audit_hash = self.audit_append(entry);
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
        let e = setup_full(&server, native).0;
        (e, server)
    }

    /// Un raidlet neuf (cache des nonces vide, comme après un redémarrage) qui fait confiance à `server`.
    fn setup_with_key(server: &Keypair) -> (Executor, ()) {
        setup_full(server, None)
    }

    fn setup_full(server: &Keypair, native: Option<std::path::PathBuf>) -> (Executor, ()) {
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
            plugin: Default::default(),
        };
        (Executor::new(&cfg, Keypair::generate(), &Default::default()), ())
    }

    const SESSION: &str = "session-de-test";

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
            session: Some(SESSION.into()),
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
        match e.handle(mission(&s, |_| {}), SESSION) {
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
        assert_eq!(code(e.handle(m.clone(), SESSION)), "exit=0");
        assert_eq!(code(e.handle(m, SESSION)), "replayed");
    }

    #[test]
    fn a_mission_is_only_valid_on_its_own_session() {
        // ADR 0027 : le cache des nonces est en mémoire ; sans ce lien, une mission captée
        // pourrait être rejouée après un redémarrage du raidlet, tant qu'elle n'a pas expiré
        let (e, s) = setup();
        let m = mission(&s, |_| {});
        assert_eq!(code(e.handle(m.clone(), "une-autre-session")), "wrong_session", "rejouée sur une autre connexion");
        let (fresh, _) = setup_with_key(&s);
        assert_eq!(code(fresh.handle(m.clone(), "session-apres-redemarrage")), "wrong_session", "rejouée après redémarrage");
        assert_eq!(code(e.handle(mission(&s, |m| m.session = None), SESSION)), "wrong_session", "mission sans session");
        assert_eq!(code(e.handle(mission(&s, |_| {}), "")), "wrong_session", "session vide");
        // la session est couverte par la signature : la changer casse la signature
        let mut forged = mission(&s, |_| {});
        forged.session = Some("une-autre-session".into());
        assert_eq!(code(e.handle(forged, "une-autre-session")), "bad_signature");
        assert_eq!(code(e.handle(m, SESSION)), "exit=0", "sur sa propre session : exécutée");
    }

    #[test]
    fn the_hybrid_server_key_is_adopted_once_and_then_required() {
        // raidlet d'avant l'ADR 0029 : n'épingle que la moitié Ed25519 du serveur
        // base64 de 32 octets 0x05 : une clé Ed25519 seule, au format historique
        let legacy = Keypair::from_b64("BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=").expect("h");
        let (e, _) = setup_full(&legacy, None);
        let hybrid = legacy.upgraded().expect("h");
        // transition : la moitié Ed25519 d'une mission hybride suffit tant que rien n'est adopté
        assert_eq!(code(e.handle(mission(&hybrid, |_| {}), SESSION)), "exit=0");
        // attaque : clé hybride d'une autre identité → refus, l'épingle ne bouge pas
        let evil = Keypair::generate();
        assert!(e.adopt_server_key(&evil.public_b64(), &raidee_trust::sign_server_key(&evil, "srv1", SESSION), SESSION).is_err());
        // attaque : preuve d'une autre session → refus
        assert!(e.adopt_server_key(&hybrid.public_b64(), &raidee_trust::sign_server_key(&hybrid, "srv1", "autre"), SESSION).is_err());
        // l'annonce légitime est adoptée, et gardée sur disque
        assert_eq!(e.adopt_server_key(&hybrid.public_b64(), &raidee_trust::sign_server_key(&hybrid, "srv1", SESSION), SESSION), Ok(true));
        assert_eq!(e.adopt_server_key(&hybrid.public_b64(), &raidee_trust::sign_server_key(&hybrid, "srv1", SESSION), SESSION), Ok(false));
        // désormais : une mission signée en Ed25519 seul (rétrogradation) est refusée…
        assert_eq!(code(e.handle(mission(&legacy, |_| {}), SESSION)), "bad_signature");
        // … la mission hybride passe
        assert_eq!(code(e.handle(mission(&hybrid, |_| {}), SESSION)), "exit=0");
        // et après un redémarrage (nouvel exécuteur, même dossier d'état) l'épingle hybride tient
        let pin = std::fs::read_to_string(e.state_dir.join(raidee_trust::SERVER_KEY_PIN_FILE)).expect("épingle");
        assert_eq!(pin.trim(), hybrid.public_b64());
        assert_eq!(raidee_trust::effective_server_pin(&legacy.public_b64(), Some(&e.state_dir)), hybrid.public_b64());
        // une configuration qui épingle une AUTRE clé (ré-enrôlement) l'emporte sur le fichier
        assert_eq!(raidee_trust::effective_server_pin(&evil.public_b64(), Some(&e.state_dir)), evil.public_b64());
    }

    #[test]
    fn tampered_mission_is_refused() {
        let (e, s) = setup();
        let mut m = mission(&s, |_| {});
        m.script = "cat /etc/hostname".into();
        assert_eq!(code(e.handle(m, SESSION)), "bad_signature");
    }

    #[test]
    fn mission_signed_by_another_key_is_refused() {
        let (e, _) = setup();
        assert_eq!(code(e.handle(mission(&Keypair::generate(), |_| {}), SESSION)), "bad_signature");
    }

    #[test]
    fn wrong_recipient_expired_native_and_unknown_target_are_refused() {
        let (e, s) = setup();
        assert_eq!(code(e.handle(mission(&s, |m| m.raidlet = RaidletId("srv2".into())), SESSION)), "wrong_raidlet");
        assert_eq!(code(e.handle(mission(&s, |m| m.expires_at = now() - 1), SESSION)), "expired");
        assert_eq!(code(e.handle(mission(&s, |m| m.expires_at = m.issued_at + 100_000), SESSION)), "expired");
        assert_eq!(code(e.handle(mission(&s, |m| m.ring = Ring::Native), SESSION)), "ring_denied");
        assert_eq!(code(e.handle(mission(&s, |m| m.target = TargetId("autre".into())), SESSION)), "unknown_target");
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
        assert_eq!(code(e.handle(mission(&s, approved), SESSION)), "ring_denied");
        // plafond présent, mais validation absente / auto-validation / script substitué
        let sock = std::env::temp_dir().join(format!("raidlet-native-{}.sock", raidee_trust::random_b64(6)));
        let (e, s) = setup_with(Some(sock.clone()));
        assert_eq!(code(e.handle(mission(&s, |m| m.ring = Ring::Native), SESSION)), "not_approved");
        assert_eq!(
            code(e.handle(
                mission(&s, |m| {
                    approved(m);
                    if let Some(a) = m.approval.as_mut() {
                        a.approved_by = "claude".into();
                    }
                }),
                SESSION
            )),
            "not_approved"
        );
        assert_eq!(
            code(e.handle(
                mission(&s, |m| {
                    approved(m);
                    m.script = "rm -rf /tmp/x".into();
                }),
                SESSION
            )),
            "not_approved"
        );
        // tout est en règle mais aucun exécuteur privilégié n'écoute : refus propre, rien d'exécuté
        assert_eq!(code(e.handle(mission(&s, approved), SESSION)), "native_unavailable");
    }
}

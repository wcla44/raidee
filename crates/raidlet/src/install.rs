//! `raidlet install` : configuration depuis un preset, clé, enrôlement, service systemd.

use crate::config::{Config, Main, preset};
use crate::conn::{Outcome, connect, handshake};
use raidee_trust::{JoinToken, Keypair};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Unité systemd durcie (source : deploy/systemd/raidlet.service).
pub const UNIT: &str = include_str!("../../../deploy/systemd/raidlet.service");

/// Options d'installation.
pub struct InstallOpts {
    /// Presets demandés.
    pub presets: Vec<String>,
    /// Jeton d'enrôlement.
    pub join: String,
    /// Nom imposé.
    pub name: Option<String>,
    /// Fichier de configuration à écrire.
    pub config: PathBuf,
    /// Ne rien écrire.
    pub dry_run: bool,
    /// Ne pas installer le service.
    pub no_service: bool,
    /// URL des backends, dans l'ordre des presets qui en ont un (grafana, graylog).
    pub urls: Vec<String>,
    /// Jetons (fichiers) des backends, même ordre.
    pub token_files: Vec<PathBuf>,
    /// Clé publique de release à épingler (`raidlet upgrade`).
    pub release_key: Option<String>,
}

fn write_private(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{} : {e}", d.display()))?;
    }
    std::fs::write(path, content).map_err(|e| format!("{} : {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

fn run(cmd: &str, args: &[&str]) -> Result<(), String> {
    let st = Command::new(cmd).args(args).status().map_err(|e| format!("{cmd} : {e}"))?;
    if st.success() { Ok(()) } else { Err(format!("{cmd} {} : code {:?}", args.join(" "), st.code())) }
}

/// Construit la configuration depuis le jeton et les presets, avec les backends des presets grafana/graylog (jetons copiés au préalable).
pub fn build_config_with(tok: &JoinToken, name: &str, presets: &[String], urls: &[String], tokens: &[PathBuf]) -> Result<Config, String> {
    let mut target = BTreeMap::new();
    let mut backend_i = 0;
    for p in presets {
        if crate::config::PRESETS_WITH_BACKEND.contains(&p.as_str()) {
            let url = urls.get(backend_i).ok_or_else(|| format!("preset {p} : --url manquant"))?;
            let tf = tokens.get(backend_i).ok_or_else(|| format!("preset {p} : --token-file manquant"))?;
            backend_i += 1;
            for (id, t) in crate::config::backend_targets(p, url, tf)? {
                target.insert(id, t);
            }
            continue;
        }
        let t = preset(p).ok_or_else(|| format!("preset inconnu ou pas encore disponible : {p}"))?;
        // une cible par preset ; la cible « node » porte le nom du raidlet
        let id = if p == "node" { name.to_string() } else { format!("{p}-{name}") };
        target.insert(id, t);
    }
    let cfg = Config {
        raidlet: Main {
            name: name.to_string(),
            server_url: tok.url.clone(),
            server_cert_fp: tok.fp.clone(),
            server_signing_key: tok.sk.clone(),
            state_dir: PathBuf::from("/var/lib/raidlet"),
            max_in_flight: 4,
            max_mission_ttl_s: 600,
            key_file: None,
            native_socket: None,
            release_key: None,
        },
        target,
        plugin: Default::default(),
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Clé d'avant l'ADR 0029 (Ed25519 seule) : complétée d'une moitié ML-DSA-87 (même identité
/// Ed25519 : le serveur reconnaît le raidlet et enregistre sa clé hybride). Fichier non
/// inscriptible : on continue en Ed25519 seule, en le disant.
pub fn upgrade_key(k: Keypair, path: &Path) -> Keypair {
    let Some(up) = k.upgraded() else { return k };
    // la version hybride ne sert QUE si elle est écrite : sinon le serveur l'enregistrerait et la
    // refuserait au redémarrage suivant (autre moitié ML-DSA)
    match raidee_trust::write_secret_atomic(path, &up.secret_b64()) {
        Ok(()) => {
            eprintln!("raidlet : clé complétée en hybride Ed25519 + ML-DSA-87 (ADR 0029)");
            up
        }
        Err(e) => {
            eprintln!("⚠ raidlet : clé Ed25519 seule, non mise à niveau ({e})");
            k
        }
    }
}

/// Charge la clé du raidlet, ou la crée (0600).
pub fn load_or_create_key(state: &Path) -> Result<Keypair, String> {
    let p = state.join("raidlet.key");
    if let Ok(s) = std::fs::read_to_string(&p) {
        let k = Keypair::from_b64(&s).map_err(|e| format!("{} : {e}", p.display()))?;
        return Ok(upgrade_key(k, &p));
    }
    let k = Keypair::generate();
    std::fs::create_dir_all(state).map_err(|e| format!("{} : {e}", state.display()))?;
    std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    write_private(&p, &k.secret_b64(), 0o600)?;
    Ok(k)
}

/// Enrôlement : une connexion avec le secret du jeton.
pub fn enroll(cfg: &Config, key: &Keypair, secret: &str) -> Result<Outcome, String> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let mut ws = connect(cfg).await?;
        handshake(&mut ws, cfg, key, Some(secret.to_string())).await
    })
}

/// `raidlet install`.
pub fn install(o: InstallOpts) -> Result<(), String> {
    let tok = JoinToken::decode(&o.join).map_err(|e| e.to_string())?;
    if tok.exp <= crate::mission::now() {
        return Err("jeton d'enrôlement expiré : en créer un nouveau (raidee join-token create)".into());
    }
    let name = o.name.clone().unwrap_or_else(|| tok.name.clone());
    // les jetons des backends sont copiés à côté de la configuration, lisibles par le seul service
    let creds = o.config.parent().unwrap_or(Path::new("/etc/raidlet")).join("creds");
    let mut tokens = Vec::new();
    let backends: Vec<&String> = o.presets.iter().filter(|p| crate::config::PRESETS_WITH_BACKEND.contains(&p.as_str())).collect();
    for (i, p) in backends.iter().enumerate() {
        let src = o.token_files.get(i).ok_or_else(|| format!("preset {p} : --token-file manquant"))?;
        let dst = creds.join(format!("{p}.token"));
        if !o.dry_run {
            let t = std::fs::read_to_string(src).map_err(|e| format!("{} : {e}", src.display()))?;
            write_private(&dst, t.trim(), 0o640)?;
        }
        tokens.push(if o.dry_run { src.clone() } else { dst });
    }
    let mut cfg = build_config_with(&tok, &name, &o.presets, &o.urls, &tokens)?;
    cfg.raidlet.release_key = o.release_key.clone();
    let toml = cfg.to_commented_toml();
    if o.dry_run {
        println!("# --- {} ---\n{toml}", o.config.display());
        println!("# --- /etc/systemd/system/raidlet.service ---\n{UNIT}");
        return Ok(());
    }
    write_private(&o.config, &toml, 0o640)?;
    let key = load_or_create_key(&cfg.raidlet.state_dir)?;
    eprintln!("✓ configuration écrite : {}", o.config.display());
    match enroll(&cfg, &key, &tok.secret)? {
        Outcome::Accepted(_) => eprintln!("✓ enrôlé auprès de {} sous le nom « {name} »", tok.url),
        Outcome::Refused(code, _) if code == "pending_approval" => {
            eprintln!("◷ enrôlement en attente d'approbation : raidee raidlet approve {name}")
        }
        Outcome::Refused(code, msg) => return Err(format!("enrôlement refusé ({code}) : {msg}")),
    }
    let systemd = Path::new("/run/systemd/system").exists();
    if o.no_service || !systemd {
        eprintln!("→ lancer le démon : raidlet serve --config {}", o.config.display());
        return Ok(());
    }
    // utilisateur dédié, propriétaire de l'état ; configuration lisible par lui seul (et root)
    if Command::new("id").arg("raidlet").output().map(|x| !x.status.success()).unwrap_or(true) {
        run("useradd", &["--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "raidlet"])?;
    }
    let state = cfg.raidlet.state_dir.display().to_string();
    run("chown", &["-R", "raidlet:raidlet", &state])?;
    run("chgrp", &["raidlet", &o.config.display().to_string()])?;
    if creds.exists() {
        run("chgrp", &["-R", "raidlet", &creds.display().to_string()])?;
        run("chmod", &["0750", &creds.display().to_string()])?;
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dest = Path::new("/usr/local/bin/raidlet");
    if exe != dest {
        std::fs::copy(&exe, dest).map_err(|e| format!("{} : {e}", dest.display()))?;
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    let unit = UNIT.replace("/etc/raidlet/raidlet.toml", &o.config.display().to_string());
    write_private(Path::new("/etc/systemd/system/raidlet.service"), &unit, 0o644)?;
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", "--now", "raidlet.service"])?;
    eprintln!("✓ service raidlet démarré (utilisateur raidlet, profil durci)");
    eprintln!("→ vérifier : raidee targets   ·   sur la machine : raidlet selftest");
    Ok(())
}

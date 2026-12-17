//! `raidee-executor` : exécuteur privilégié de l'anneau native (voir la doc du crate et l'ADR 0015).
//!
//! Écoute sur une socket Unix locale ; une connexion = une mission (une ligne JSON), une réponse
//! (une ligne JSON). Les missions sont traitées UNE PAR UNE (pas d'écritures concurrentes).

use clap::{Parser, Subcommand};
use raidee_executor::{Config, Native, Reply};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::Duration;

/// Taille maximale d'une requête (une mission signée).
const MAX_REQUEST: u64 = 256 << 10;

#[derive(Parser)]
#[command(name = "raidee-executor", version, about = "Exécuteur privilégié de raidee : n'exécute que des missions signées ET validées")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Servir sur la socket Unix (en root, via systemd).
    Serve {
        /// Configuration du raidlet (clé du serveur épinglée, cibles et anneaux).
        #[arg(long, default_value = "/etc/raidlet/raidlet.toml")]
        config: PathBuf,
        /// Socket d'écoute.
        #[arg(long, default_value = "/run/raidee-executor/executor.sock")]
        socket: PathBuf,
        /// Groupe autorisé à se connecter (celui du raidlet).
        #[arg(long, default_value = "raidlet")]
        socket_group: String,
        /// Registre des exécutions et audit.
        #[arg(long, default_value = "/var/lib/raidee-executor")]
        state_dir: PathBuf,
    },
    /// Vérifier une mission (fichier JSON) sans l'exécuter.
    Verify {
        /// Configuration du raidlet.
        #[arg(long, default_value = "/etc/raidlet/raidlet.toml")]
        config: PathBuf,
        /// Mission (JSON).
        mission: PathBuf,
    },
}

fn load(config: &PathBuf) -> Result<Config, String> {
    let s = std::fs::read_to_string(config).map_err(|e| format!("{} : {e}", config.display()))?;
    toml::from_str(&s).map_err(|e| format!("{} : {e}", config.display()))
}

fn serve(config: PathBuf, socket: PathBuf, group: String, state_dir: PathBuf) -> Result<(), String> {
    let cfg = load(&config)?;
    let natives: Vec<&String> = cfg.target.iter().filter(|(_, t)| t.rings.iter().any(|r| r == "native")).map(|(n, _)| n).collect();
    eprintln!("raidee-executor : raidlet {} ; cibles avec l'anneau native : {:?}", cfg.raidlet.name, natives);
    let mut native = Native::open(cfg, &state_dir)?;
    if socket.exists() {
        std::fs::remove_file(&socket).map_err(|e| format!("{} : {e}", socket.display()))?;
    }
    let listener = UnixListener::bind(&socket).map_err(|e| format!("{} : {e}", socket.display()))?;
    // root:<groupe du raidlet> 0660 : seul le raidlet (et root) peut se connecter
    let gid = nix::unistd::Group::from_name(&group).map_err(|e| e.to_string())?.ok_or(format!("groupe inconnu : {group}"))?.gid;
    nix::unistd::chown(&socket, None, Some(gid)).map_err(|e| format!("chown : {e}"))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;
    eprintln!("raidee-executor : en écoute sur {}", socket.display());
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let mut line = String::new();
        let reply = match BufReader::new((&s).take(MAX_REQUEST)).read_line(&mut line) {
            Ok(_) => match serde_json::from_str(&line) {
                Ok(m) => native.handle(&m),
                Err(e) => {
                    Reply { ok: false, code: Some("bad_request".into()), message: format!("mission illisible : {e}"), ..Reply::default() }
                }
            },
            Err(e) => Reply { ok: false, code: Some("bad_request".into()), message: e.to_string(), ..Reply::default() },
        };
        let _ = writeln!(s, "{}", serde_json::to_string(&reply).unwrap_or_default());
    }
    Ok(())
}

fn main() {
    let r = match Cli::parse().cmd {
        Cmd::Serve { config, socket, socket_group, state_dir } => serve(config, socket, socket_group, state_dir),
        Cmd::Verify { config, mission } => (|| {
            let cfg = load(&config)?;
            let m = serde_json::from_str(&std::fs::read_to_string(&mission).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            let dir = std::env::temp_dir().join("raidee-executor-verify");
            Native::open(cfg, &dir)?.verify(&m).map_err(|(c, m)| format!("{c} : {m}"))?;
            println!("mission valide");
            Ok(())
        })(),
    };
    if let Err(e) = r {
        eprintln!("raidee-executor : {e}");
        std::process::exit(1);
    }
}

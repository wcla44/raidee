//! `raidlet` : le démon installé près des cibles (comme `kubelet`).
//!
//! Il se connecte **en sortie** à raidee-server (ou parle sur stdio derrière un bastion), vérifie
//! chaque mission (signature, destinataire, expiration, nonce, policy locale), l'exécute dans la
//! sandbox de sa cible, caviarde, audite, répond. Sa configuration locale est le **plafond** :
//! le serveur peut demander moins, jamais plus. Voir `docs/cli.md` et `docs/deploy.md`.

mod config;
mod conn;
mod install;
mod mission;
mod redact;
mod upgrade;

use clap::{CommandFactory, Parser, Subcommand};
use config::{Config, PRESETS};
use raidee_cli_kit::{GlobalArgs, Shell, help_styles, print_completion, todo};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

/// raidlet : diagnostique ses cibles en lecture seule, pour le compte de raidee-server.
#[derive(Parser)]
#[command(name = "raidlet", version, styles = help_styles(), propagate_version = true)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,
    /// Fichier de configuration.
    #[arg(short, long, global = true, env = "RAIDLET_CONFIG", default_value = "/etc/raidlet/raidlet.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Installer en une commande : configuration depuis des presets, enrôlement, service, démarrage.
    Install {
        /// Preset(s) à activer (répétable).
        #[arg(long = "preset", required = true, value_parser = PRESETS.to_vec())]
        presets: Vec<String>,
        /// Jeton d'enrôlement (`raidee join-token create`).
        #[arg(long, env = "RAIDLET_JOIN")]
        join: String,
        /// Nom du raidlet (défaut : celui du jeton).
        #[arg(long)]
        name: Option<String>,
        /// URL du backend des presets grafana / graylog (répétable, dans l'ordre de ces presets).
        #[arg(long)]
        url: Vec<String>,
        /// Fichier du jeton en lecture du backend (répétable, même ordre). Copié dans /etc/raidlet/creds.
        #[arg(long)]
        token_file: Vec<PathBuf>,
        /// Ne pas installer le service systemd (lancer `raidlet serve` soi-même).
        #[arg(long)]
        no_service: bool,
        /// Ne rien écrire : afficher la configuration et l'unité qui seraient créées.
        #[arg(long)]
        dry_run: bool,
        /// Clé publique de release à épingler (pour `raidlet upgrade`).
        #[arg(long)]
        release_key: Option<String>,
    },
    /// Mettre à jour le raidlet (et raidee-executor s'il est installé) depuis la release publiée sur
    /// son serveur, signée par la clé de release épinglée. En root ; code 10 si une mise à jour existe (--check).
    Upgrade {
        /// Seulement vérifier s'il y a une mise à jour.
        #[arg(long)]
        check: bool,
        /// Ne pas demander de confirmation.
        #[arg(short, long)]
        yes: bool,
        /// Ne pas redémarrer les services.
        #[arg(long)]
        no_restart: bool,
        /// Exécuteur privilégié à mettre à jour aussi, s'il existe.
        #[arg(long, default_value = "/usr/local/bin/raidee-executor")]
        native_bin: PathBuf,
    },
    /// S'enrôler seulement (la configuration existe déjà).
    Join {
        /// Jeton d'enrôlement.
        token: String,
    },
    /// Lancer le démon (connexion sortante au serveur).
    Serve,
    /// Parler le protocole sur stdio (forced-command derrière un bastion).
    Stdio,
    /// Configuration : valider, afficher.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Presets disponibles et leur contenu.
    #[command(subcommand)]
    Preset(PresetCmd),
    /// Générer des fichiers de déploiement.
    #[command(subcommand)]
    Gen(GenCmd),
    /// Vérifier que les protections tiennent vraiment.
    Selftest,
    /// Diagnostiquer l'installation : configuration, clé, protections, serveur joignable.
    Doctor,
    /// Exécuter un script localement dans la sandbox d'une cible (test, sans serveur).
    Exec {
        /// Cible.
        target: String,
        /// Script.
        script: String,
    },
    /// Script d'autocomplétion.
    Completion {
        /// Shell.
        shell: Shell,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Valider le fichier de configuration.
    Validate,
    /// Afficher la configuration.
    Show,
}

#[derive(Subcommand)]
enum PresetCmd {
    /// Lister les presets.
    Ls,
    /// Afficher ce qu'un preset accorde (capacités, arborescences, masques, destinations).
    Show {
        /// Preset.
        #[arg(value_parser = PRESETS.to_vec())]
        name: String,
    },
}

#[derive(Subcommand)]
enum GenCmd {
    /// Unité systemd durcie.
    Systemd,
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    anstream::eprintln!("✗ {msg}");
    ExitCode::from(1)
}

fn load(path: &std::path::Path) -> Result<(Config, raidee_trust::Keypair), String> {
    let cfg = Config::load(path)?;
    let key = match &cfg.raidlet.key_file {
        Some(f) => install::upgrade_key(
            raidee_trust::Keypair::from_b64(&std::fs::read_to_string(f).map_err(|e| format!("{} : {e}", f.display()))?)
                .map_err(|e| format!("{} : {e}", f.display()))?,
            f,
        ),
        None => install::load_or_create_key(&cfg.raidlet.state_dir)?,
    };
    Ok((cfg, key))
}

/// Charge les plugins hors arbre (fail-closed : une erreur empêche de servir) et les annonce.
fn plugins(cfg: &Config) -> Result<config::Plugins, String> {
    let p = config::load_plugins(cfg)?;
    for l in p.values() {
        let tools: Vec<&str> = l.specs().iter().map(|s| s.name).collect();
        eprintln!("✓ plugin {} {} (sha256 {}) : {}", l.name(), l.version(), l.sha256(), tools.join(", "));
    }
    Ok(p)
}

fn main() -> ExitCode {
    let _ = raidee_trust::tls::provider().install_default();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Completion { shell } => {
            print_completion(shell, &mut Cli::command());
            ExitCode::SUCCESS
        }
        Cmd::Install { presets, join, name, url, token_file, no_service, dry_run, release_key } => {
            match install::install(install::InstallOpts {
                presets,
                join,
                name,
                config: cli.config,
                dry_run,
                no_service,
                urls: url,
                token_files: token_file,
                release_key,
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(e),
            }
        }
        Cmd::Upgrade { check, yes, no_restart, native_bin } => {
            match load(&cli.config).and_then(|(cfg, _)| upgrade::upgrade(&cfg, &native_bin, check, yes, !no_restart)) {
                Ok(true) if check => ExitCode::from(10),
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => fail(e),
            }
        }
        Cmd::Join { token } => {
            let r = (|| -> Result<(), String> {
                let (cfg, key) = load(&cli.config)?;
                let tok = raidee_trust::JoinToken::decode(&token).map_err(|e| e.to_string())?;
                match install::enroll(&cfg, &key, &tok.secret)? {
                    conn::Outcome::Accepted(_) => eprintln!("✓ enrôlé"),
                    conn::Outcome::Refused(c, m) => return Err(format!("{c} : {m}")),
                }
                Ok(())
            })();
            r.map(|_| ExitCode::SUCCESS).unwrap_or_else(fail)
        }
        Cmd::Serve => match load(&cli.config) {
            Ok((cfg, key)) => {
                let exec_key = match raidee_trust::Keypair::from_b64(&key.secret_b64()) {
                    Ok(k) => k,
                    Err(e) => return fail(e),
                };
                let plugins = match plugins(&cfg) {
                    Ok(p) => p,
                    Err(e) => return fail(e),
                };
                let exec = Arc::new(mission::Executor::new(&cfg, exec_key, &plugins));
                for c in &exec.critical {
                    eprintln!("✗ protection critique inactive : {c} — toute mission sera refusée");
                }
                for d in &exec.degraded {
                    eprintln!("! {d}");
                }
                let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => return fail(e),
                };
                rt.block_on(conn::serve(cfg, key, exec));
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Cmd::Stdio => todo("stdio (mode bastion)"),
        Cmd::Config(ConfigCmd::Validate) => match Config::load(&cli.config).and_then(|c| plugins(&c).map(|_| c)) {
            Ok(c) => {
                println!("✓ {} : {} cible(s)", cli.config.display(), c.target.len());
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Cmd::Config(ConfigCmd::Show) => match Config::load(&cli.config) {
            Ok(c) => {
                print!("{}", c.to_commented_toml());
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Cmd::Preset(PresetCmd::Ls) => {
            for p in PRESETS {
                println!("{p}");
            }
            ExitCode::SUCCESS
        }
        Cmd::Preset(PresetCmd::Show { name }) => match config::preset(&name) {
            Some(t) => {
                print!("{}", toml::to_string_pretty(&t).unwrap_or_default());
                ExitCode::SUCCESS
            }
            None => fail(format!("preset inconnu : {name}")),
        },
        Cmd::Gen(GenCmd::Systemd) => {
            print!("{}", install::UNIT);
            ExitCode::SUCCESS
        }
        Cmd::Selftest | Cmd::Doctor => {
            let doctor = matches!(cli.cmd, Cmd::Doctor);
            let (cfg, key) = match load(&cli.config) {
                Ok(x) => x,
                Err(e) => return fail(e),
            };
            println!("✓ configuration : {} cible(s)", cfg.target.len());
            let plugins = match plugins(&cfg) {
                Ok(p) => p,
                Err(e) => return fail(e),
            };
            let exec = mission::Executor::new(&cfg, key, &plugins);
            for c in &exec.critical {
                println!("✗ CRITIQUE : {c}");
            }
            for d in &exec.degraded {
                println!("! {d}");
            }
            if exec.critical.is_empty() {
                println!("✓ protections : écriture sur l'hôte impossible, secrets masqués");
            }
            let mut ok = exec.critical.is_empty();
            if doctor {
                let key2 = match install::load_or_create_key(&cfg.raidlet.state_dir) {
                    Ok(k) => k,
                    Err(e) => return fail(e),
                };
                let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => return fail(e),
                };
                let r = rt.block_on(async {
                    let mut ws = conn::connect(&cfg).await?;
                    conn::handshake(&mut ws, &cfg, &key2, None).await
                });
                match r {
                    Ok(conn::Outcome::Accepted(_)) => println!("✓ serveur {} joignable, identité acceptée", cfg.raidlet.server_url),
                    Ok(conn::Outcome::Refused(c, m)) => {
                        ok = false;
                        println!("✗ serveur : {c} — {m}");
                    }
                    Err(e) => {
                        ok = false;
                        println!("✗ serveur injoignable : {e}");
                    }
                }
            }
            if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        Cmd::Exec { target, script } => match Config::load(&cli.config).and_then(|c| plugins(&c).map(|p| (c, p))) {
            Ok((cfg, plugins)) => match cfg.target.get(&target) {
                Some(t) => match config::build_sandbox(t, &plugins).run(&script, raidee_sandbox::Budget::default()) {
                    Ok(o) => {
                        let (out, _) = redact::redact(&String::from_utf8_lossy(&o.stdout));
                        let (err, _) = redact::redact(&String::from_utf8_lossy(&o.stderr));
                        print!("{out}");
                        eprint!("{err}");
                        ExitCode::from(o.exit.clamp(0, 255) as u8)
                    }
                    Err(e) => fail(e),
                },
                None => fail(format!("cible inconnue : {target}")),
            },
            Err(e) => fail(e),
        },
    }
}

//! `raidee-server` : le point central. Identité, policy, routage des missions, signature, audit,
//! validations humaines, entrée des alertes. **N'exécute rien** : ce crate ne dépend ni de
//! `raidee-caps` ni des plugins (vérifié par `scripts/check-layering.sh`).
//!
//! Un seul port TLS : `/api/v1` (CLI `raidee`), `/mcp` (agents IA), `/raidlet` (connexions
//! sortantes des raidlets). Voir `docs/cli.md` et `docs/deploy.md`.

mod api;
mod inbox;
mod mcp;
mod state;
mod store;
mod ui;
mod updates;
mod ws;

use axum::Router;
use axum::routing::{get, post};
use clap::{CommandFactory, Parser, Subcommand};
use raidee_cli_kit::{GlobalArgs, Shell, help_styles, print_completion};
use raidee_trust::Keypair;
use state::{App, ServerConfig, ServerSection};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use store::{Role, Store};

/// raidee-server : le central de raidee (n'exécute rien).
#[derive(Parser)]
#[command(name = "raidee server", bin_name = "raidee server", version, styles = help_styles(), propagate_version = true)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,
    /// Fichier de configuration.
    #[arg(short, long, global = true, env = "RAIDEE_SERVER_CONFIG", default_value = "/etc/raidee-server/server.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Initialiser un serveur : clés, certificat auto-signé, configuration, premier admin.
    Init {
        /// URL publique, telle que les raidlets et les clients la joindront.
        #[arg(long)]
        url: String,
        /// Adresse d'écoute.
        #[arg(long, default_value = "0.0.0.0:8443")]
        listen: String,
        /// Répertoire des données (base, clés, certificat).
        #[arg(long, default_value = "/var/lib/raidee-server")]
        data_dir: PathBuf,
        /// Nom du premier administrateur.
        #[arg(long, default_value = "admin")]
        admin: String,
        /// Clé publique de release (seules les releases qu'elle signe seront publiées).
        #[arg(long)]
        release_key: Option<String>,
    },
    /// Lancer le serveur.
    Serve,
    /// Administration locale (accès direct à la base : root ou propriétaire des données).
    #[command(subcommand)]
    Admin(AdminCmd),
    /// Mettre à jour ce serveur depuis la release publiée chez lui (signée par la clé de release).
    Upgrade {
        /// Seulement vérifier s'il y a une mise à jour.
        #[arg(long)]
        check: bool,
        /// Ne pas demander de confirmation.
        #[arg(short, long)]
        yes: bool,
        /// Ne pas redémarrer le service.
        #[arg(long)]
        no_restart: bool,
    },
    /// Générer des fichiers de déploiement.
    Gen {
        /// Quoi générer.
        #[arg(value_parser = ["systemd"])]
        what: String,
    },
    /// Script d'autocomplétion.
    Completion {
        /// Shell.
        shell: Shell,
    },
}

#[derive(Subcommand)]
enum AdminCmd {
    /// Créer un utilisateur et afficher son jeton.
    UserAdd {
        /// Nom.
        name: String,
        /// Rôle.
        #[arg(long, default_value = "admin", value_parser = ["viewer", "operator", "approver", "admin"])]
        role: String,
    },
    /// Émettre un jeton de plus pour un utilisateur (accès perdu, nouveau poste…).
    UserToken {
        /// Nom.
        name: String,
        /// Étiquette du jeton.
        #[arg(long, default_value = "admin-issued")]
        label: String,
        /// Révoquer tous les autres jetons de l'utilisateur (jeton compromis).
        #[arg(long)]
        replace: bool,
    },
    /// Lister les jetons d'un utilisateur (id, étiquette, création ; jamais leur valeur).
    UserTokens {
        /// Nom.
        name: String,
    },
    /// Créer un jeton d'enrôlement.
    JoinToken {
        /// Nom attendu du raidlet.
        name: String,
        /// Validité en secondes.
        #[arg(long, default_value_t = 3600)]
        ttl: i64,
        /// Approuver automatiquement l'enrôlement.
        #[arg(long)]
        auto_approve: bool,
    },
    /// Vérifier la chaîne d'audit.
    AuditVerify,
}

const UNIT: &str = include_str!("../../../deploy/systemd/raidee-server.service");

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    anstream::eprintln!("✗ {msg}");
    ExitCode::from(1)
}

fn load_app(config: &Path) -> Result<Arc<App>, String> {
    let s = std::fs::read_to_string(config).map_err(|e| format!("{} : {e}", config.display()))?;
    let cfg: ServerConfig = toml::from_str(&s).map_err(|e| format!("{} : {e}", config.display()))?;
    let d = &cfg.server.data_dir;
    let key = Keypair::from_b64(&std::fs::read_to_string(d.join("signing.key")).map_err(|e| format!("signing.key : {e}"))?)
        .map_err(|e| e.to_string())?;
    let cert_pem = std::fs::read_to_string(d.join("tls.crt")).map_err(|e| format!("tls.crt : {e}"))?;
    let der = pem_der(&cert_pem).ok_or("tls.crt illisible")?;
    let store = Store::open(&d.join("raidee.db"))?;
    Ok(Arc::new(App {
        fingerprint: raidee_trust::tls::fingerprint(&der),
        cfg,
        key,
        store,
        conns: Mutex::new(Default::default()),
        events: tokio::sync::broadcast::channel(1024).0,
    }))
}

/// Demande une confirmation (« oui ») sur le terminal.
pub(crate) fn confirm(q: &str) -> bool {
    use std::io::BufRead;
    eprint!("{q} Tapez « oui » : ");
    let mut l = String::new();
    std::io::stdin().lock().read_line(&mut l).is_ok() && l.trim() == "oui"
}

fn pem_der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let b: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD.decode(b).ok()
}

fn write_mode(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("{} : {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

fn init(config: &Path, url: &str, listen: &str, data_dir: &Path, admin: &str, release_key: Option<String>) -> Result<(), String> {
    if config.exists() {
        return Err(format!("{} existe déjà : rien n'est écrasé", config.display()));
    }
    let host = url
        .strip_prefix("https://")
        .ok_or("l'URL doit commencer par https://")?
        .split(['/', ':'])
        .next()
        .unwrap_or("localhost")
        .to_string();
    std::fs::create_dir_all(data_dir).map_err(|e| format!("{} : {e}", data_dir.display()))?;
    std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let mut names = vec![host.clone(), "localhost".to_string()];
    if host != "127.0.0.1" {
        names.push("127.0.0.1".into());
    }
    let ck = rcgen::generate_simple_self_signed(names).map_err(|e| format!("certificat : {e}"))?;
    write_mode(&data_dir.join("tls.crt"), &ck.cert.pem(), 0o644)?;
    write_mode(&data_dir.join("tls.key"), &ck.key_pair.serialize_pem(), 0o600)?;
    let fp = raidee_trust::tls::fingerprint(ck.cert.der());
    let key = Keypair::generate();
    write_mode(&data_dir.join("signing.key"), &key.secret_b64(), 0o600)?;
    let cfg = ServerConfig {
        server: ServerSection {
            url: url.to_string(),
            listen: listen.to_string(),
            data_dir: data_dir.to_path_buf(),
            max_mission_ttl_s: 600,
            release_key,
        },
    };
    if let Some(d) = config.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{} : {e}", d.display()))?;
    }
    let body = toml::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    write_mode(
        config,
        &format!(
            "# raidee-server — généré par `raidee server init`.\n# Le serveur ne détient aucun identifiant vers la prod (I11) et n'exécute rien (I2).\n\n{body}"
        ),
        0o640,
    )?;
    let store = Store::open(&data_dir.join("raidee.db"))?;
    let token = store.user_add(admin, Role::Admin)?;
    store.audit("init", "server.init", serde_json::json!({"url": url, "fingerprint": fp, "admin": admin}))?;
    println!("◉ raidee-server initialisé\n");
    println!("  URL          {url}");
    println!("  empreinte    {fp}");
    println!("  config       {}", config.display());
    println!("  données      {}", data_dir.display());
    println!("  jeton {admin:<7} {token}   (affiché une seule fois)\n");
    println!("Prochaines étapes :");
    println!("  raidee server serve --config {}", config.display());
    println!("  raidee login {url} --fingerprint {fp} --token-file <fichier contenant le jeton>");
    println!("  raidee join-token create <nom-du-raidlet>");
    Ok(())
}

async fn serve(app: Arc<App>) -> Result<(), String> {
    let d = app.cfg.server.data_dir.clone();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(d.join("tls.crt"), d.join("tls.key"))
        .await
        .map_err(|e| format!("TLS : {e}"))?;
    let addr: std::net::SocketAddr = app.cfg.server.listen.parse().map_err(|e| format!("listen : {e}"))?;
    let router = Router::new()
        .route("/raidlet", get(ws::upgrade))
        .route("/mcp", post(mcp::post))
        .route("/api/v1/whoami", get(api::whoami))
        .route("/api/v1/targets", get(api::targets))
        .route("/api/v1/run", post(api::run))
        .route("/api/v1/join-tokens", post(api::join_token))
        .route("/api/v1/raidlets", get(api::raidlets))
        .route("/api/v1/raidlets/{name}/{action}", post(api::raidlet_action))
        .route("/api/v1/users", get(api::users).post(api::user_add))
        .route("/api/v1/events/history", get(api::events_history))
        .route("/api/v1/missions/{id}", get(api::mission_output))
        .route("/api/v1/me/tokens", get(api::my_tokens).post(api::my_token_create))
        .route("/api/v1/me/tokens/rotate", post(api::my_token_rotate))
        .route("/api/v1/me/tokens/{id}/revoke", post(api::my_token_revoke))
        .route("/api/v1/audit", get(api::audit))
        .route("/api/v1/proposals", get(api::proposals).post(api::propose))
        .route("/api/v1/proposals/{id}", get(api::proposal))
        .route("/api/v1/proposals/{id}/{action}", post(api::proposal_decide))
        .route("/api/v1/policies", get(api::policies).put(api::policy_set))
        .route("/api/v1/raidlets/{name}/group", axum::routing::put(api::raidlet_group))
        .route("/api/v1/updates", get(updates::status))
        .route(
            "/api/v1/updates/{file}",
            axum::routing::put(updates::publish).layer(axum::extract::DefaultBodyLimit::max(updates::MAX_ARTIFACT)),
        )
        .route("/updates/{file}", get(updates::file))
        .route("/api/v1/events", get(ui::events))
        .route("/", get(ui::index))
        .route("/ui/{file}", get(ui::asset))
        .with_state(app.clone());
    eprintln!("◉ raidee-server {} · {} · écoute {addr} · empreinte {}", env!("CARGO_PKG_VERSION"), app.cfg.server.url, app.fingerprint);
    axum_server::bind_rustls(addr, tls).serve(router.into_make_service()).await.map_err(|e| e.to_string())
}

/// Point d'entrée de `raidee server …` (appelé par le binaire `raidee`).
pub fn main_from<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let _ = raidee_trust::tls::provider().install_default();
    let cli = Cli::parse_from(args);
    let _ = &cli.global;
    match cli.cmd {
        Cmd::Completion { shell } => {
            print_completion(shell, &mut Cli::command());
            ExitCode::SUCCESS
        }
        Cmd::Init { url, listen, data_dir, admin, release_key } => {
            init(&cli.config, &url, &listen, &data_dir, &admin, release_key).map(|_| ExitCode::SUCCESS).unwrap_or_else(fail)
        }
        Cmd::Serve => {
            let app = match load_app(&cli.config) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => return fail(e),
            };
            rt.block_on(serve(app)).map(|_| ExitCode::SUCCESS).unwrap_or_else(fail)
        }
        Cmd::Upgrade { check, yes, no_restart } => match load_app(&cli.config) {
            Ok(app) => updates::upgrade_local(&app, check, yes, !no_restart).map(|_| ExitCode::SUCCESS).unwrap_or_else(fail),
            Err(e) => fail(e),
        },
        Cmd::Admin(a) => {
            let app = match load_app(&cli.config) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let r: Result<(), String> = match a {
                AdminCmd::UserAdd { name, role } => {
                    let role = Role::parse(&role).unwrap_or(Role::Viewer);
                    app.store.user_add(&name, role).map(|t| {
                        let _ = app.store.audit("local-admin", "user.added", serde_json::json!({"name": name, "role": role.as_str()}));
                        println!("{t}");
                    })
                }
                AdminCmd::UserToken { name, label, replace } => app.store.token_create(&name, &label).and_then(|(id, t)| {
                    let revoked = if replace { app.store.token_revoke_others(&name, &id)? } else { 0 };
                    app.store.audit(
                        "local-admin",
                        "token.created",
                        serde_json::json!({"user": name, "id": id, "label": label, "revoked_others": revoked}),
                    )?;
                    eprintln!(
                        "jeton {id} ({label}) pour {name}{}",
                        if replace { format!(" · {revoked} autre(s) révoqué(s)") } else { String::new() }
                    );
                    println!("{t}");
                    Ok(())
                }),
                AdminCmd::UserTokens { name } => app.store.tokens(&name).map(|list| {
                    for (id, label, created) in list {
                        println!("{id}\t{label}\t{created}");
                    }
                }),
                AdminCmd::JoinToken { name, ttl, auto_approve } => {
                    api::make_join_token(&app, "local-admin", &api::JoinReq { name, ttl_s: Some(ttl), auto_approve })
                        .map(|t| println!("{t}"))
                        .map_err(|e| e.2)
                }
                AdminCmd::AuditVerify => app.store.audit_verify().map(|n| println!("✓ chaîne d'audit intacte ({n} entrées)")),
            };
            r.map(|_| ExitCode::SUCCESS).unwrap_or_else(fail)
        }
        Cmd::Gen { .. } => {
            print!("{UNIT}");
            ExitCode::SUCCESS
        }
    }
}

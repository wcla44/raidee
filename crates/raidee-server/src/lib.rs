//! `raidee-server` : le point central. Identité, policy, routage des missions, signature, audit,
//! validations humaines, entrée des alertes. **N'exécute rien** : ce crate ne dépend ni de
//! `raidee-caps` ni des plugins (vérifié par `scripts/check-layering.sh`).
//!
//! Un seul port TLS : `/api/v1` (CLI `raidee`), `/mcp` (agents IA), `/raidlet` (connexions
//! sortantes des raidlets). Voir `docs/cli.md` et `docs/deploy.md`.

mod api;
mod inbox;
mod inventory;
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
    /// Schéma de la base (PostgreSQL, ADR 0022) : état, migrations.
    #[command(subcommand)]
    Db(DbCmd),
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
        /// Groupe d'arrivée (doit exister).
        #[arg(long)]
        group: Option<String>,
    },
    /// Vérifier la chaîne d'audit.
    AuditVerify,
}

#[derive(Subcommand)]
enum DbCmd {
    /// Appliquer les migrations manquantes de `deploy/postgres` (développement, tests, banc). En
    /// production, la plateforme de bases gérées les applique ; le serveur n'exécute jamais de DDL.
    Migrate,
    /// État du schéma face à ce binaire (code de sortie 1 s'il n'est pas à jour).
    Status,
    /// Chiffrer en place la base SQLite en clair avec la clé de `[storage.encryption]`
    /// (serveur arrêté ; ADR 0026).
    Encrypt,
    /// Réplication S3 de la base SQLite (ADR 0026).
    #[command(subcommand)]
    Replica(ReplicaCmd),
}

#[derive(Subcommand)]
enum ReplicaCmd {
    /// `CURRENT` et générations du seau.
    Status,
    /// Publier la base locale comme première génération d'un seau vide (amorçage : `init` sur
    /// un poste, puis le serveur démarre dans un pod sans volume et restaure depuis le seau).
    Seed,
    /// Restaurer une génération (défaut : la courante) dans un dossier vide, sans toucher au seau.
    Restore {
        /// Dossier de destination (vide).
        #[arg(long)]
        to: PathBuf,
        /// Génération (défaut : celle de CURRENT).
        #[arg(long)]
        generation: Option<String>,
    },
}

const UNIT: &str = include_str!("../../../deploy/systemd/raidee-server.service");

/// La section `[storage]`, commentée, ajoutée au `server.toml` généré par `init`.
const STORAGE_TEMPLATE: &str = r#"# Stockage (ADR 0022). Par défaut : SQLite, <data_dir>/raidee.db. Pour PostgreSQL, décommenter :
# le schéma est appliqué à part (migrations de deploy/postgres, ou `raidee server db migrate` en
# développement) et le serveur refuse de démarrer s'il ne correspond pas exactement à ce binaire.
# Jamais de DSN ni de mot de passe ici : un fichier (secret monté) ou une variable d'environnement.
# [storage]
# backend = "postgres"
# credentials_file = "/run/secrets/raidee-db/credentials.json"  # JSON : type, user, password, database, ssl, writers
# # dsn_file = "/run/secrets/raidee-db/dsn"                     # ou un DSN dans un fichier
# # dsn_env = "RAIDEE_DB_DSN"                                    # ou dans une variable d'environnement
# tls = "verify-full"                                            # défaut ; "disable" : en clair, sur demande explicite
# # ca_file = "/etc/raidee-server/db-ca.pem"                     # sinon : racines du système
#
# Sans volume ni PostgreSQL (ADR 0026) : SQLite chiffré, répliqué en continu vers S3 et restauré
# au démarrage. Puis `raidee server db encrypt` et `raidee server db replica seed`.
# [storage]
# backend = "sqlite"
# [storage.encryption]
# key_id = "k1"
# key_file = "/etc/raidee/db/master.key"          # 64 chiffres hexadécimaux (openssl rand -hex 32)
# [storage.replica]
# endpoint = "https://s3.example.net"
# region = "eu-west-1"
# bucket = "raidee"
# prefix = "prod/server"
# access_key_file = "/etc/raidee/s3/access_key"
# secret_key_file = "/etc/raidee/s3/secret_key"
"#;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    anstream::eprintln!("✗ {msg}");
    ExitCode::from(1)
}

fn load_config(config: &Path) -> Result<ServerConfig, String> {
    let s = std::fs::read_to_string(config).map_err(|e| format!("{} : {e}", config.display()))?;
    toml::from_str(&s).map_err(|e| format!("{} : {e}", config.display()))
}

/// `replicate` : réplication S3 de la base (ADR 0026) seulement pour `serve` ; les commandes
/// locales (admin, upgrade) n'y touchent pas (elles prendraient la main sur le préfixe et
/// arrêteraient le serveur en marche).
fn load_app(config: &Path, replicate: bool) -> Result<Arc<App>, String> {
    let cfg = load_config(config)?;
    let d = &cfg.server.data_dir;
    let sk = cfg.server.secret("signing.key");
    let mut key =
        Keypair::from_b64(&std::fs::read_to_string(&sk).map_err(|e| format!("{} : {e}", sk.display()))?).map_err(|e| e.to_string())?;
    // clé d'avant l'ADR 0029 (Ed25519 seule) : complétée d'une moitié ML-DSA-87, même identité
    // Ed25519 (les raidlets la reconnaissent et adoptent la version hybride en ligne). Clé montée
    // en lecture seule (secret Kubernetes) : on continue en Ed25519 seule, en le disant.
    if let Some(up) = key.upgraded() {
        // la version hybride ne sert QUE si elle est écrite (sinon : une autre au redémarrage)
        match raidee_trust::write_secret_atomic(&sk, &up.secret_b64()) {
            Ok(()) => {
                eprintln!("◉ clé de signature du serveur complétée en hybride Ed25519 + ML-DSA-87 (ADR 0029)");
                key = up;
            }
            Err(e) => {
                eprintln!("⚠ clé de signature Ed25519 seule, non mise à niveau ({e}) : remplacez {} par une clé hybride", sk.display())
            }
        }
    }
    let crt = cfg.server.secret("tls.crt");
    let cert_pem = std::fs::read_to_string(&crt).map_err(|e| format!("{} : {e}", crt.display()))?;
    let der = pem_der(&cert_pem).ok_or("tls.crt illisible")?;
    let store = if replicate {
        Store::open_configured(cfg.storage.as_ref(), d)?
    } else {
        Store::open_with(cfg.storage.as_ref(), d, false, Box::new(|_: &str| {}))?
    };
    Ok(Arc::new(App {
        fingerprint: raidee_trust::tls::fingerprint(&der),
        cfg,
        key,
        store,
        conns: Mutex::new(Default::default()),
        events: tokio::sync::broadcast::channel(1024).0,
    }))
}

fn replica_cmd(storage: Option<&state::StorageSection>, dir: &Path, r: ReplicaCmd) -> Result<(), String> {
    let s = storage.ok_or("pas de section [storage] : réplication non configurée")?;
    s.validate()?;
    let rep = s.replica.as_ref().ok_or("pas de section [storage.replica]")?;
    let enc = s.encryption.as_ref().ok_or("pas de section [storage.encryption]")?;
    let s3 = store::s3::S3::new(rep)?;
    match r {
        ReplicaCmd::Status => {
            let v = store::replica::describe(&s3)?;
            println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        ReplicaCmd::Seed => {
            if store::replica::has_current(&s3)? {
                return Err(format!("{} a déjà une base (CURRENT) : rien n'est écrasé", s3.root()));
            }
            if !dir.join("raidee.db").exists() {
                return Err(format!("{} absente : lancez d'abord `raidee server init`", dir.join("raidee.db").display()));
            }
            let st = Store::open_configured(storage, dir)?;
            st.shutdown()?;
            println!("✓ base publiée : {}", st.replica_status().and_then(|x| x.generation).unwrap_or_default());
            Ok(())
        }
        ReplicaCmd::Restore { to, generation } => {
            let key = store::crypt::DbKey::load(enc)?;
            let p = store::replica::restore_to(&s3, &key, generation.as_deref(), &to)?;
            println!("✓ restaurée dans {} (chiffrée, même clé ; descripteur {}.key)", p.display(), p.display());
            Ok(())
        }
    }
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
            listen_http: None,
            raidlet_url: None,
            allow_classical_tls: false,
            data_dir: data_dir.to_path_buf(),
            secrets_dir: None,
            max_mission_ttl_s: 600,
            release_key,
        },
        storage: None,
    };
    if let Some(d) = config.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{} : {e}", d.display()))?;
    }
    let body = toml::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    write_mode(
        config,
        &format!(
            "# raidee-server — généré par `raidee server init`.\n# Le serveur ne détient aucun identifiant vers la prod (I11) et n'exécute rien (I2).\n\n{body}\n{STORAGE_TEMPLATE}"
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
    let tls = tls_listener(&app.cfg.server)?;
    let addr: std::net::SocketAddr = app.cfg.server.listen.parse().map_err(|e| format!("listen : {e}"))?;
    let plain: Option<std::net::SocketAddr> =
        app.cfg.server.listen_http.as_deref().map(|l| l.parse().map_err(|e| format!("listen_http : {e}"))).transpose()?;
    let api = routes(app.clone());
    // écoute TLS : tout, dont les raidlets ; écoute en clair (derrière un proxy) : sans `/raidlet`
    let tls_router = Router::new().route("/raidlet", get(ws::upgrade)).with_state(app.clone()).merge(api.clone());
    eprintln!(
        "◉ raidee-server {} · {} · écoute {addr} · empreinte {} · stockage {}",
        env!("CARGO_PKG_VERSION"),
        app.cfg.server.url,
        app.fingerprint,
        app.store.kind()
    );
    if let Some(st) = app.store.replica_status() {
        eprintln!("◉ réplication S3 : génération {}", st.generation.as_deref().unwrap_or("?"));
    }
    // arrêt propre (SIGTERM, SIGINT) : plus de nouvelles connexions, celles en cours ont 10 s,
    // puis la fin du journal part vers S3 (aucune transaction validée perdue, ADR 0026)
    let handle = axum_server::Handle::new();
    let h2 = handle.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        eprintln!("◉ arrêt demandé");
        h2.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
    });
    let tls_server = axum_server::bind_rustls(addr, tls).handle(handle.clone()).serve(tls_router.into_make_service());
    let served = match plain {
        None => tls_server.await.map_err(|e| e.to_string()),
        Some(p) => {
            eprintln!("◉ écoute HTTP en clair {p} (pour le proxy qui termine TLS ; sans /raidlet)");
            let plain_server = axum_server::bind(p).handle(handle).serve(api.into_make_service());
            tokio::try_join!(tls_server, plain_server).map(|_| ()).map_err(|e| e.to_string())
        }
    };
    let a2 = app.clone();
    let flushed = tokio::task::spawn_blocking(move || a2.store.shutdown()).await.map_err(|e| e.to_string())?;
    match (&flushed, app.store.replica_status()) {
        (Ok(()), Some(st)) => eprintln!("◉ fin du journal expédiée (génération {})", st.generation.as_deref().unwrap_or("?")),
        (Err(e), _) => eprintln!("✗ {e}"),
        _ => {}
    }
    served.and(flushed)
}

/// Configuration TLS de l'écoute : hybride post-quantique seulement (ADR 0028), sauf transition
/// explicite (`allow_classical_tls`).
fn tls_listener(s: &state::ServerSection) -> Result<axum_server::tls_rustls::RustlsConfig, String> {
    use rustls::pki_types::pem::PemObject;
    let certs = rustls::pki_types::CertificateDer::pem_file_iter(s.secret("tls.crt"))
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("tls.crt : {e}"))?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(s.secret("tls.key")).map_err(|e| format!("tls.key : {e}"))?;
    let (provider, versions): (_, &[&rustls::SupportedProtocolVersion]) = if s.allow_classical_tls {
        eprintln!(
            "⚠ allow_classical_tls : échange de clés classique accepté (transition ADR 0028) ; à retirer dès que la flotte est à jour"
        );
        (raidee_trust::tls::provider_external(), rustls::DEFAULT_VERSIONS)
    } else {
        (raidee_trust::tls::provider(), raidee_trust::tls::INTERNAL_VERSIONS)
    };
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| format!("TLS : {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS : {e}"))?;
    // comme axum-server : HTTP/1.1 et HTTP/2
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(cfg)))
}

async fn shutdown_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
}

/// Les routes communes aux deux écoutes (tout sauf `/raidlet`).
fn routes(app: Arc<App>) -> Router {
    Router::new()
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
        .route("/api/v1/groups", get(api::groups).post(api::group_create))
        .route("/api/v1/groups/{name}", axum::routing::put(api::group_update).delete(api::group_delete))
        .route("/api/v1/inventory", get(api::inventory_get).post(api::inventory_apply))
        .route("/api/v1/updates", get(updates::status))
        .route(
            "/api/v1/updates/{file}",
            axum::routing::put(updates::publish).layer(axum::extract::DefaultBodyLimit::max(updates::MAX_ARTIFACT)),
        )
        .route("/updates/{file}", get(updates::file))
        .route("/api/v1/events", get(ui::events))
        .route("/", get(ui::index))
        .route("/ui/{file}", get(ui::asset))
        .with_state(app)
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
            let app = match load_app(&cli.config, true) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => return fail(e),
            };
            rt.block_on(serve(app)).map(|_| ExitCode::SUCCESS).unwrap_or_else(fail)
        }
        Cmd::Upgrade { check, yes, no_restart } => match load_app(&cli.config, false) {
            Ok(app) => updates::upgrade_local(&app, check, yes, !no_restart).map(|_| ExitCode::SUCCESS).unwrap_or_else(fail),
            Err(e) => fail(e),
        },
        Cmd::Admin(a) => {
            let app = match load_app(&cli.config, false) {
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
                AdminCmd::JoinToken { name, ttl, auto_approve, group } => {
                    api::make_join_token(&app, "local-admin", &api::JoinReq { name, ttl_s: Some(ttl), auto_approve, group })
                        .map(|t| println!("{t}"))
                        .map_err(|e| e.2)
                }
                AdminCmd::AuditVerify => app.store.audit_verify().map(|n| println!("✓ chaîne d'audit intacte ({n} entrées)")),
            };
            r.map(|_| ExitCode::SUCCESS).unwrap_or_else(fail)
        }
        Cmd::Db(d) => {
            let cfg = match load_config(&cli.config) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let (storage, dir) = (cfg.storage.as_ref(), &cfg.server.data_dir);
            match d {
                DbCmd::Migrate => match store::db_migrate(storage, dir) {
                    Ok(st) if st.backend == "sqlite" => {
                        println!("✓ sqlite {} : schéma créé et migré à l'ouverture", st.location);
                        ExitCode::SUCCESS
                    }
                    Ok(st) if st.applied.is_empty() => {
                        println!("✓ postgres {} : déjà à jour", st.location);
                        ExitCode::SUCCESS
                    }
                    Ok(st) => {
                        println!("✓ postgres {} : appliquées {}", st.location, st.applied.join(", "));
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                },
                DbCmd::Encrypt => store::db_encrypt(storage, dir)
                    .map(|p| {
                        println!("✓ {} chiffrée", p.display());
                        ExitCode::SUCCESS
                    })
                    .unwrap_or_else(fail),
                DbCmd::Replica(r) => replica_cmd(storage, dir, r).map(|_| ExitCode::SUCCESS).unwrap_or_else(fail),
                DbCmd::Status => match store::db_status(storage, dir) {
                    Ok(st) if st.backend == "sqlite" => {
                        println!("sqlite {} : schéma géré par le binaire (créé et migré à l'ouverture)", st.location);
                        ExitCode::SUCCESS
                    }
                    Ok(st) => {
                        println!("postgres {}", st.location);
                        println!("  appliquées  {}", if st.applied.is_empty() { "—".into() } else { st.applied.join(", ") });
                        if !st.missing.is_empty() {
                            println!("  manquantes  {}", st.missing.join(", "));
                        }
                        if !st.unknown.is_empty() {
                            println!("  inconnues   {}  (base plus récente que ce binaire)", st.unknown.join(", "));
                        }
                        if st.up_to_date() {
                            println!("✓ à jour");
                            ExitCode::SUCCESS
                        } else {
                            fail("schéma différent de celui qu'attend ce binaire : le serveur refusera de démarrer")
                        }
                    }
                    Err(e) => fail(e),
                },
            }
        }
        Cmd::Gen { .. } => {
            print!("{UNIT}");
            ExitCode::SUCCESS
        }
    }
}

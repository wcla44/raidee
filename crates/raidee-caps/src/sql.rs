//! Capacité `sql-ro` : une base PostgreSQL en lecture (ADR 0023). **Code de sécurité.**
//!
//! Une requête SQL n'est pas « en lecture » parce qu'elle commence par `SELECT` : elle peut
//! appeler une fonction qui écrit, verrouiller, tuer une session, lire un fichier du serveur,
//! ouvrir une connexion ailleurs (dblink). La garantie tient donc par **couches** indépendantes,
//! dont chacune suffit contre une partie des attaques et dont aucune n'est le seul rempart :
//!
//! 1. **Transaction `READ ONLY`, jamais validée.** Chaque requête s'exécute dans
//!    `START TRANSACTION READ ONLY`, puis `ROLLBACK` ; `COMMIT` n'est jamais envoyé. La connexion
//!    démarre aussi avec `default_transaction_read_only=on`. Empêche : INSERT/UPDATE/DELETE/DDL,
//!    `nextval`, `SELECT … FOR UPDATE`, l'écriture via une fonction (même `SECURITY DEFINER`),
//!    et tout effet transactionnel (NOTIFY, objets temporaires) qui disparaît au ROLLBACK.
//! 2. **Une seule instruction, d'une famille de lecture.** Le protocole étendu (instruction
//!    préparée) refuse plusieurs instructions ; en plus, un analyseur lexical refuse tout `;`
//!    hors littéral et tout premier mot hors `SELECT`/`WITH`/`VALUES`/`TABLE`/`SHOW`/`EXPLAIN`.
//!    Empêche : `SELECT 1; DROP TABLE x`, `COMMIT; …`, `SET`, `COPY`, `DO`, `CALL`, `LOCK`.
//!    Les requêtes `SELECT`/`WITH`/`VALUES`/`TABLE` sont de plus exécutées **comme sous-requête**
//!    (`SELECT c1::text … FROM (<requête>) q(c1…)`) : un `WITH` qui modifie des données n'y est
//!    pas admis, et `SELECT … INTO` n'y a pas de sens.
//! 3. **Sortie et coût bornés.** `statement_timeout`, `lock_timeout` et
//!    `idle_in_transaction_session_timeout` posés en `SET LOCAL` (plafonnés par la configuration
//!    et par des constantes) ; lignes lues par un portail limité à `max_rows + 1` ; octets
//!    plafonnés ; une seule requête à la fois par cible. La troncature est signalée.
//! 4. **Vérification du compte à chaque connexion, fail-closed.** `READ ONLY` n'empêche ni
//!    `pg_terminate_backend`, ni `pg_reload_conf`, ni `lo_export`, ni `COPY … TO PROGRAM`, ni
//!    dblink : seul un compte sans ces droits les empêche. Le raidlet REFUSE de servir la cible
//!    si le rôle connecté est superutilisateur, a CREATEROLE/CREATEDB/REPLICATION/BYPASSRLS, est
//!    membre d'un rôle prédéfini dangereux ou d'un autre rôle de connexion, a un droit
//!    d'écriture (table, colonne, séquence) hors catalogues, peut exécuter une fonction à effet
//!    listée ci-dessous, une fonction `SECURITY DEFINER` hors catalogues, dblink, ou un serveur
//!    distant. Recette du rôle : `docs/config.md`.
//! 5. **Destination fixée par la configuration.** Hôte, base et compte viennent de la cible
//!    (DSN, fichier d'identifiants), jamais des arguments d'un outil.
//!
//! **Fil d'exécution.** Le client `postgres` (synchrone) crée son propre runtime tokio et fait un
//! `block_on` : appelé depuis un fil d'un runtime tokio en mode asynchrone, il paniquerait.
//! Chaque échange avec la base a donc lieu sur un **fil dédié** (`std::thread::scope`), qui n'a
//! aucun contexte tokio : la capacité est sûre quel que soit l'appelant (fil `spawn_blocking` du
//! raidlet, fil de wasmux, ou même un fil de travail tokio). Testé.
//!
//! Résidus acceptés (documentés dans l'ADR 0023) : `pg_advisory_lock` (verrou de session, libéré
//! à la déconnexion qui suit chaque requête) ; `pg_terminate_backend`/`pg_cancel_backend` sur
//! les seules sessions du rôle du raidlet ; la consommation d'un identifiant de transaction par
//! `txid_current()` ; le coût d'une requête sous `statement_timeout`.

use crate::secret::{Secret, scrub_error};
use postgres::types::{FromSql, ToSql, Type};
use raidee_plugin_api::{SqlColumn, SqlRo, SqlRows, ToolError};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Plafonds absolus, quelle que soit la configuration.
const MAX_STATEMENT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_ROWS_CAP: u64 = 100_000;
const MAX_BYTES_CAP: u64 = 16 << 20;
/// Taille maximale d'une requête (texte SQL).
pub const MAX_SQL_BYTES: usize = 16 << 10;
/// Nombre maximal de colonnes d'un résultat (celui de PostgreSQL).
const MAX_COLUMNS: usize = 1600;

/// Rôles prédéfinis dont l'appartenance donne un effet que `READ ONLY` n'arrête pas.
const DANGEROUS_ROLES: &[&str] = &[
    "pg_signal_backend",           // tuer ou annuler les sessions des autres
    "pg_write_all_data",           // écrire partout
    "pg_write_server_files",       // COPY … TO fichier, lo_export
    "pg_execute_server_program",   // COPY … TO/FROM PROGRAM : exécuter un programme
    "pg_read_server_files",        // lire les fichiers du serveur (clés, mots de passe)
    "pg_checkpoint",               // CHECKPOINT : I/O massive
    "pg_create_subscription",      // connexions sortantes
    "pg_signal_autovacuum_worker", // interrompre l'autovacuum
    "pg_use_reserved_connections", // consommer les connexions réservées
    "pg_maintain",                 // VACUUM/ANALYZE/REINDEX/REFRESH/CLUSTER/LOCK
];

/// Fonctions à effet NON transactionnel (le ROLLBACK ne l'annule pas) que `READ ONLY` n'arrête
/// pas, et dont l'accès passe par le droit EXECUTE (retiré à PUBLIC par défaut) : un
/// `GRANT EXECUTE` sur l'une d'elles rend le compte inacceptable. Les fonctions de slots de
/// réplication et de décodage logique sont exécutables par PUBLIC mais vérifient l'attribut
/// REPLICATION, refusé plus haut (y compris par appartenance à un rôle qui l'a).
const DANGEROUS_FUNCTIONS: &[&str] = &[
    "pg_reload_conf",
    "pg_rotate_logfile",
    "pg_switch_wal",
    "pg_create_restore_point",
    "pg_promote",
    "pg_backup_start",
    "pg_backup_stop",
    "pg_start_backup",
    "pg_stop_backup",
    "pg_stat_reset",
    "pg_stat_reset_shared",
    "pg_stat_reset_single_table_counters",
    "pg_stat_reset_single_function_counters",
    "pg_stat_reset_slru",
    "pg_stat_reset_replication_slot",
    "pg_stat_reset_subscription_stats",
    "pg_stat_statements_reset",
    "lo_import",
    "lo_export",
    "pg_file_write",
    "pg_file_rename",
    "pg_file_unlink",
    "pg_file_sync",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    "pg_log_backend_memory_contexts",
    "pg_wal_replay_pause",
    "pg_wal_replay_resume",
    "pg_replication_origin_create",
    "pg_replication_origin_drop",
    "pg_replication_origin_advance",
    "pg_replication_origin_session_setup",
];

/// La requête de vérification du compte : une ligne par problème (au plus 20). `$1` : rôles
/// prédéfinis dangereux, `$2` : fonctions à effet. Les fonctions `has_*_privilege` sont gardées
/// par un `CASE` sur `relkind` : le planificateur peut évaluer les conditions dans n'importe quel
/// ordre, et `has_sequence_privilege` échoue sur une table.
const ACCOUNT_CHECK: &str = r"
WITH me AS (SELECT oid, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls
            FROM pg_roles WHERE rolname = current_user)
SELECT p FROM (
  SELECT 'superutilisateur' AS p FROM me WHERE rolsuper
  UNION ALL SELECT 'attribut CREATEROLE' FROM me WHERE rolcreaterole
  UNION ALL SELECT 'attribut CREATEDB' FROM me WHERE rolcreatedb
  UNION ALL SELECT 'attribut REPLICATION' FROM me WHERE rolreplication
  UNION ALL SELECT 'attribut BYPASSRLS' FROM me WHERE rolbypassrls
  UNION ALL SELECT 'membre du rôle ' || r.rolname FROM pg_roles r, me
    WHERE r.oid <> me.oid AND pg_has_role(me.oid, r.oid, 'MEMBER')
      AND (r.rolname = ANY($1::text[]) OR r.rolcanlogin OR r.rolsuper OR r.rolcreaterole
           OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
  UNION ALL SELECT 'droit d''écriture sur ' || c.oid::regclass::text
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
      AND n.nspname NOT IN ('pg_catalog', 'information_schema')
      AND n.nspname NOT LIKE 'pg\_toast%' AND n.nspname NOT LIKE 'pg\_temp%'
      AND CASE WHEN c.relkind IN ('r', 'p', 'v', 'm', 'f')
               THEN has_any_column_privilege(c.oid, 'INSERT') OR has_any_column_privilege(c.oid, 'UPDATE')
                    OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE')
               ELSE false END
  UNION ALL SELECT 'droit setval sur la séquence ' || c.oid::regclass::text
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind = 'S' AND n.nspname NOT IN ('pg_catalog', 'information_schema')
      AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(c.oid, 'UPDATE') ELSE false END
  UNION ALL SELECT 'exécution de ' || p.oid::regprocedure::text FROM pg_proc p
    WHERE p.proname = ANY($2::text[]) AND has_function_privilege(p.oid, 'EXECUTE')
  UNION ALL SELECT 'exécution de ' || p.oid::regprocedure::text
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
      AND (p.prosecdef OR p.proname LIKE 'dblink%') AND has_function_privilege(p.oid, 'EXECUTE')
  UNION ALL SELECT 'usage du serveur distant ' || s.srvname FROM pg_foreign_server s
    WHERE has_server_privilege(s.oid, 'USAGE')
) x LIMIT 20";

/// D'où viennent l'adresse et le compte de la base.
#[derive(Debug, Clone)]
pub enum SqlSource {
    /// DSN **sans** mot de passe (clé=valeur ou URL), et le mot de passe par référence.
    Dsn {
        /// Le DSN (hôte, port, base, utilisateur).
        dsn: String,
        /// Le mot de passe, s'il en faut un.
        password: Option<Secret>,
    },
    /// Un DSN complet (mot de passe compris), lu depuis un secret.
    DsnSecret(Secret),
    /// Un fichier d'identifiants JSON (forme « base gérée » : `user`, `password`, `database`,
    /// `writers` = liste de `hôte:port`, `type`, `ssl`).
    Credentials(PathBuf),
}

/// Chiffrement de la connexion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlTls {
    /// TLS obligatoire, certificat vérifié (AC fournie, sinon le magasin du système) et nom
    /// d'hôte vérifié. Défaut.
    VerifyFull,
    /// Pas de TLS (socket Unix, réseau de confiance) : à choisir explicitement.
    Disable,
}

/// Politique de la capacité.
#[derive(Debug, Clone)]
pub struct SqlPolicy {
    /// Durée maximale d'une instruction.
    pub statement_timeout: Duration,
    /// Lignes maximales renvoyées.
    pub max_rows: u64,
    /// Octets maximaux renvoyés (somme des valeurs).
    pub max_bytes: u64,
    /// Délai de connexion.
    pub connect_timeout: Duration,
}

impl Default for SqlPolicy {
    fn default() -> Self {
        SqlPolicy { statement_timeout: Duration::from_secs(5), max_rows: 1000, max_bytes: 4 << 20, connect_timeout: Duration::from_secs(5) }
    }
}

impl SqlPolicy {
    /// Ramène chaque valeur sous son plafond absolu (et au-dessus d'un minimum utile).
    pub fn capped(mut self) -> SqlPolicy {
        self.statement_timeout = self.statement_timeout.clamp(Duration::from_millis(100), MAX_STATEMENT_TIMEOUT);
        self.max_rows = self.max_rows.clamp(1, MAX_ROWS_CAP);
        self.max_bytes = self.max_bytes.clamp(1024, MAX_BYTES_CAP);
        self.connect_timeout = self.connect_timeout.clamp(Duration::from_secs(1), Duration::from_secs(30));
        self
    }
}

/// Client PostgreSQL en lecture seule.
pub struct Postgres {
    source: SqlSource,
    tls: Option<Arc<rustls::ClientConfig>>,
    policy: SqlPolicy,
    /// Une requête à la fois par cible : borne la charge imposée à la base.
    lock: Mutex<()>,
}

impl std::fmt::Debug for Postgres {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Postgres").field("policy", &self.policy).field("tls", &self.tls.is_some()).finish()
    }
}

impl Postgres {
    /// Construit la capacité (sans se connecter). Vérifie la configuration : un DSN en clair
    /// qui contient un mot de passe est refusé (I3).
    pub fn new(source: SqlSource, tls: SqlTls, ca_file: Option<&Path>, policy: SqlPolicy) -> Result<Postgres, String> {
        if let SqlSource::Dsn { dsn, .. } = &source {
            let c = postgres::Config::from_str(dsn).map_err(|_| "dsn : DSN illisible".to_string())?;
            if c.get_password().is_some() {
                return Err(
                    "dsn : mot de passe en clair interdit (password_file, password_env, dsn_file, dsn_env ou credentials_file)".into()
                );
            }
        }
        let tls = match tls {
            SqlTls::Disable => None,
            SqlTls::VerifyFull => Some(Arc::new(tls_config(ca_file)?)),
        };
        Ok(Postgres { source, tls, policy: policy.capped(), lock: Mutex::new(()) })
    }

    /// La politique effective (après plafonds).
    pub fn policy(&self) -> &SqlPolicy {
        &self.policy
    }

    /// Configuration de connexion : la source, puis NOS réglages, qui écrasent ceux du DSN
    /// (mode TLS, options de session, délais). Renvoie aussi les secrets à caviarder.
    fn config(&self) -> Result<(postgres::Config, Vec<String>), ToolError> {
        let (mut c, secrets) = match &self.source {
            SqlSource::Dsn { dsn, password } => {
                let mut c = postgres::Config::from_str(dsn).map_err(|_| ToolError::Target("dsn : DSN illisible".into()))?;
                let mut secrets = Vec::new();
                if let Some(p) = password {
                    let p = p.read()?;
                    c.password(p.as_bytes());
                    secrets.push(p);
                }
                (c, secrets)
            }
            SqlSource::DsnSecret(s) => {
                let dsn = s.read()?;
                // l'erreur d'analyse n'est PAS recopiée : elle pourrait citer un morceau du DSN
                let c = postgres::Config::from_str(&dsn).map_err(|_| ToolError::Target(format!("DSN illisible ({})", s.reference())))?;
                let mut secrets = vec![dsn];
                if let Some(p) = c.get_password() {
                    secrets.push(String::from_utf8_lossy(p).into_owned());
                }
                (c, secrets)
            }
            SqlSource::Credentials(path) => credentials(path)?,
        };
        let p = &self.policy;
        c.ssl_mode(if self.tls.is_some() { postgres::config::SslMode::Require } else { postgres::config::SslMode::Disable });
        // couche 1 (défense en profondeur) : toute transaction de cette session est en lecture
        // seule par défaut ; et les délais valent dès la connexion
        c.options(&format!(
            "-c default_transaction_read_only=on -c statement_timeout={} -c lock_timeout={} -c idle_in_transaction_session_timeout={}",
            p.statement_timeout.as_millis(),
            lock_timeout(p).as_millis(),
            idle_timeout(p).as_millis()
        ));
        c.application_name("raidlet-sql-ro");
        c.connect_timeout(p.connect_timeout);
        c.keepalives(true);
        c.keepalives_idle(Duration::from_secs(10));
        // une base muette ne bloque pas le fil indéfiniment
        c.tcp_user_timeout(p.statement_timeout + Duration::from_secs(10));
        Ok((c, secrets))
    }

    /// Exécute `f` sur une connexion fraîche, dans une transaction READ ONLY vérifiée, sur un fil
    /// dédié ; annule la transaction et ferme la connexion ensuite.
    fn with_tx<T: Send>(&self, f: impl FnOnce(&mut postgres::Transaction<'_>) -> Result<T, ToolError> + Send) -> Result<T, ToolError> {
        let _one = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let (cfg, secrets) = self.config()?;
        let tls = self.tls.clone();
        let policy = self.policy.clone();
        let r = std::thread::scope(|s| {
            let h = std::thread::Builder::new()
                .name("raidee-sql".into())
                .spawn_scoped(s, move || -> Result<T, ToolError> {
                    let mut client = match tls {
                        Some(t) => cfg.connect(tokio_postgres_rustls::MakeRustlsConnect::new((*t).clone())),
                        None => cfg.connect(postgres::NoTls),
                    }
                    .map_err(|e| pg_err("connexion", &e, &policy))?;
                    let mut tx = client.build_transaction().read_only(true).start().map_err(|e| pg_err("transaction", &e, &policy))?;
                    tx.batch_execute(&format!(
                        "SET LOCAL statement_timeout = {}; SET LOCAL lock_timeout = {}; SET LOCAL idle_in_transaction_session_timeout = {}",
                        policy.statement_timeout.as_millis(),
                        lock_timeout(&policy).as_millis(),
                        idle_timeout(&policy).as_millis()
                    ))
                    .map_err(|e| pg_err("transaction", &e, &policy))?;
                    guard(&mut tx, &policy)?;
                    let out = f(&mut tx);
                    // jamais COMMIT : ROLLBACK, même en cas de succès (une erreur ici est sans
                    // conséquence : la connexion est fermée juste après, ce qui annule aussi)
                    let _ = tx.rollback();
                    out
                })
                .map_err(|e| ToolError::Target(format!("fil SQL : {e}")))?;
            h.join().map_err(|_| ToolError::Target("client SQL : panique".into()))?
        });
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        r.map_err(|e| scrub_error(e, &refs))
    }
}

fn lock_timeout(p: &SqlPolicy) -> Duration {
    p.statement_timeout.min(Duration::from_secs(1))
}

fn idle_timeout(p: &SqlPolicy) -> Duration {
    p.statement_timeout + Duration::from_secs(5)
}

/// Couches 1 et 4, vérifiées DANS la transaction, avant la requête de l'agent : la transaction
/// est bien en lecture seule, et le compte n'a aucun droit qui contournerait `READ ONLY`.
/// La requête de vérification prend aussi l'instantané de la transaction : après elle, plus
/// aucun `set_config('transaction_read_only', 'off', …)` n'est admis par le serveur.
fn guard(tx: &mut postgres::Transaction<'_>, policy: &SqlPolicy) -> Result<(), ToolError> {
    let ro: String = tx
        .query_one("SELECT current_setting('transaction_read_only')", &[])
        .and_then(|r| r.try_get(0))
        .map_err(|e| pg_err("vérification", &e, policy))?;
    if ro != "on" {
        return Err(ToolError::Denied("transaction non lue seule : refus".into()));
    }
    let roles: Vec<&str> = DANGEROUS_ROLES.to_vec();
    let funcs: Vec<&str> = DANGEROUS_FUNCTIONS.to_vec();
    let rows = tx.query(ACCOUNT_CHECK, &[&roles, &funcs]).map_err(|e| pg_err("vérification du compte", &e, policy))?;
    let problems: Vec<String> = rows.iter().filter_map(|r| r.try_get::<_, String>(0).ok()).collect();
    if !problems.is_empty() {
        return Err(ToolError::Denied(format!(
            "compte trop privilégié pour sql-ro (voir docs/config.md, rôle en lecture) : {}",
            problems.join(" ; ")
        )));
    }
    Ok(())
}

/// Une erreur du client, sans fuite : code SQLSTATE et message du serveur, ou nature de l'erreur.
fn pg_err(when: &str, e: &postgres::Error, p: &SqlPolicy) -> ToolError {
    if let Some(db) = e.as_db_error() {
        let code = db.code().code();
        let msg = format!("{when} : {} ({code})", db.message());
        return match code {
            // lecture seule, privilège insuffisant : le refus est le comportement attendu
            "25006" | "42501" => ToolError::Denied(msg),
            "57014" => ToolError::Target(format!("{when} : délai dépassé (statement_timeout {} ms)", p.statement_timeout.as_millis())),
            "55P03" => ToolError::Target(format!("{when} : verrou non obtenu (lock_timeout {} ms)", lock_timeout(p).as_millis())),
            _ => ToolError::Target(msg),
        };
    }
    // erreurs hors serveur (réseau, TLS, authentification côté client) : leur texte ne contient
    // pas le mot de passe ; il est de toute façon caviardé par l'appelant
    ToolError::Target(format!("{when} : {e}"))
}

/// Fichier d'identifiants JSON (forme « base gérée »).
fn credentials(path: &Path) -> Result<(postgres::Config, Vec<String>), ToolError> {
    let s = Secret::File(path.to_path_buf());
    let raw = s.read()?;
    let bad = |what: &str| ToolError::Target(format!("identifiants ({}) : {what}", s.reference()));
    let v: serde_json::Value = serde_json::from_str(&raw).map_err(|_| bad("JSON illisible"))?;
    if let Some(t) = v.get("type").and_then(|t| t.as_str()) {
        if !matches!(t.to_ascii_lowercase().as_str(), "postgresql" | "postgres" | "pg") {
            return Err(bad("type non PostgreSQL"));
        }
    }
    let user = v.get("user").and_then(|x| x.as_str()).ok_or_else(|| bad("champ user manquant"))?;
    let password = v.get("password").and_then(|x| x.as_str()).ok_or_else(|| bad("champ password manquant"))?;
    let database = v.get("database").and_then(|x| x.as_str()).ok_or_else(|| bad("champ database manquant"))?;
    let writers: Vec<&str> = v.get("writers").and_then(|x| x.as_array()).into_iter().flatten().filter_map(|x| x.as_str()).collect();
    if writers.is_empty() {
        return Err(bad("champ writers manquant ou vide (liste de « hôte:port »)"));
    }
    let mut c = postgres::Config::new();
    c.user(user).password(password).dbname(database);
    for w in writers {
        let (host, port) = w.rsplit_once(':').ok_or_else(|| bad("writers : « hôte:port » attendu"))?;
        let port: u16 = port.parse().map_err(|_| bad("writers : port invalide"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() || host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(bad("writers : hôte invalide"));
        }
        c.host(host).port(port);
    }
    Ok((c, vec![password.to_string(), raw]))
}

/// TLS : AC fournie, sinon magasin d'AC du système ; nom d'hôte vérifié.
fn tls_config(ca_file: Option<&Path>) -> Result<rustls::ClientConfig, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    let bundle: PathBuf = match ca_file {
        Some(p) => p.to_path_buf(),
        None => system_bundle().ok_or("TLS : aucune AC (ca_file absent et pas de magasin système) ; ou tls = \"disable\"")?,
    };
    // un certificat illisible dans un magasin système n'invalide pas les autres
    for c in CertificateDer::pem_file_iter(&bundle).map_err(|e| format!("{} : {e}", bundle.display()))?.flatten() {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err(format!("{} : aucun certificat d'AC", bundle.display()));
    }
    rustls::ClientConfig::builder_with_provider(Arc::new(raidee_trust::tls::provider_external()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())
        .map(|b| b.with_root_certificates(roots).with_no_client_auth())
}

/// Le magasin d'AC du système (emplacements usuels des distributions et des images).
fn system_bundle() -> Option<PathBuf> {
    let env = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from);
    env.into_iter()
        .chain(
            ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"]
                .iter()
                .map(PathBuf::from),
        )
        .find(|p| p.is_file())
}

/// Comment exécuter une instruction acceptée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `SELECT`/`WITH`/`VALUES`/`TABLE` : exécutée comme sous-requête, chaque colonne en texte.
    Wrap,
    /// `SHOW`/`EXPLAIN` : exécutée telle quelle (colonnes texte ou JSON).
    Raw,
}

/// Couche 2 : une seule instruction, d'une famille de lecture. Renvoie l'instruction sans son
/// `;` final. Analyse lexicale de PostgreSQL : littéraux `'…'` (et `E'…'` avec `\`), identifiants
/// `"…"`, dollar-quoting `$tag$…$tag$`, commentaires `--` et `/* */` (imbriqués). Tout ce qui
/// n'est pas reconnu avec certitude est refusé ; et le protocole étendu refuse de toute façon
/// plusieurs instructions (cette analyse n'est pas le seul rempart).
fn check_statement(sql: &str) -> Result<(String, Kind), ToolError> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(ToolError::BadArg(format!("requête trop longue (> {MAX_SQL_BYTES} octets)")));
    }
    if sql.contains('\0') {
        return Err(ToolError::BadArg("octet nul dans la requête".into()));
    }
    let b = sql.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80;
    let mut i = 0;
    let mut end: Option<usize> = None; // position du premier `;` hors littéral
    while i < b.len() {
        let c = b[i];
        if end.is_some() && !(c.is_ascii_whitespace() || c == b';' || c == b'-' || c == b'/') {
            return Err(ToolError::Denied("une seule instruction par requête".into()));
        }
        match c {
            b';' => {
                end.get_or_insert(i);
                i += 1;
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut depth = 0usize;
                loop {
                    if i + 1 >= b.len() {
                        return Err(ToolError::BadArg("commentaire non terminé".into()));
                    }
                    if b[i] == b'/' && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'\'' => {
                let escapes = i > 0 && matches!(b[i - 1], b'E' | b'e') && (i < 2 || !ident(b[i - 2]));
                i += 1;
                loop {
                    match b.get(i) {
                        None => return Err(ToolError::BadArg("littéral non terminé".into())),
                        Some(b'\\') if escapes => i += 2,
                        Some(b'\'') if b.get(i + 1) == Some(&b'\'') => i += 2,
                        Some(b'\'') => {
                            i += 1;
                            break;
                        }
                        Some(_) => i += 1,
                    }
                }
            }
            b'"' => {
                i += 1;
                loop {
                    match b.get(i) {
                        None => return Err(ToolError::BadArg("identifiant non terminé".into())),
                        Some(b'"') if b.get(i + 1) == Some(&b'"') => i += 2,
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(_) => i += 1,
                    }
                }
            }
            b'$' if i == 0 || !ident(b[i - 1]) => {
                // `$1` est un paramètre ; `$tag$` ou `$$` ouvre un littéral
                let rest = &b[i + 1..];
                let tag_len = rest.iter().position(|&x| x == b'$');
                let tag_ok = tag_len.is_some_and(|n| {
                    let t = &rest[..n];
                    t.is_empty() || (!t[0].is_ascii_digit() && t.iter().all(|&x| x.is_ascii_alphanumeric() || x == b'_' || x >= 0x80))
                });
                if tag_ok {
                    let n = tag_len.unwrap_or(0);
                    let delim = &b[i..i + n + 2];
                    let body = i + n + 2;
                    match b[body..].windows(delim.len()).position(|w| w == delim) {
                        Some(p) => i = body + p + delim.len(),
                        None => return Err(ToolError::BadArg("littéral $…$ non terminé".into())),
                    }
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    let stmt = &sql[..end.unwrap_or(sql.len())];
    let kind = match first_keyword(stmt).to_ascii_uppercase().as_str() {
        "SELECT" | "WITH" | "VALUES" | "TABLE" => Kind::Wrap,
        "SHOW" | "EXPLAIN" => Kind::Raw,
        "" => return Err(ToolError::BadArg("requête vide".into())),
        other => {
            return Err(ToolError::Denied(format!(
                "instruction refusée : {other} (seules SELECT, WITH, VALUES, TABLE, SHOW, EXPLAIN sont admises)"
            )));
        }
    };
    Ok((stmt.to_string(), kind))
}

/// Premier mot d'une instruction, après espaces, commentaires et parenthèses ouvrantes.
fn first_keyword(sql: &str) -> &str {
    let mut s = sql;
    loop {
        let t = s.trim_start_matches(|c: char| c.is_whitespace() || c == '(');
        if let Some(r) = t.strip_prefix("--") {
            s = r.split_once('\n').map(|x| x.1).unwrap_or("");
        } else if t.starts_with("/*") {
            // commentaire imbriqué (déjà validé par l'analyse) : avancer jusqu'à sa fermeture
            let (mut depth, mut i, b) = (0usize, 0usize, t.as_bytes());
            while i + 1 < b.len() {
                if &b[i..i + 2] == b"/*" {
                    depth += 1;
                    i += 2;
                } else if &b[i..i + 2] == b"*/" {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            s = t.get(i..).unwrap_or("");
        } else {
            s = t;
            break;
        }
    }
    let n = s.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(s.len());
    &s[..n]
}

/// Une valeur texte ou JSON (SHOW, EXPLAIN) lue en binaire.
struct TextLike(String);

impl<'a> FromSql<'a> for TextLike {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        // jsonb binaire : un octet de version, puis le texte
        let raw = if *ty == Type::JSONB { raw.get(1..).unwrap_or_default() } else { raw };
        Ok(TextLike(String::from_utf8_lossy(raw).into_owned()))
    }
    fn accepts(ty: &Type) -> bool {
        [Type::TEXT, Type::VARCHAR, Type::BPCHAR, Type::NAME, Type::JSON, Type::JSONB, Type::UNKNOWN].contains(ty)
    }
}

impl SqlRo for Postgres {
    fn query(&self, sql: &str, params: &[&str], max_rows: u64) -> Result<SqlRows, ToolError> {
        let (stmt, kind) = check_statement(sql)?;
        if params.len() > 32 {
            return Err(ToolError::BadArg("trop de paramètres".into()));
        }
        let limit = max_rows.clamp(1, self.policy.max_rows);
        let max_bytes = self.policy.max_bytes;
        let policy = self.policy.clone();
        let params: Vec<String> = params.iter().map(|p| p.to_string()).collect();
        self.with_tx(move |tx| {
            let p: Vec<&(dyn ToSql + Sync)> = params.iter().map(|x| x as &(dyn ToSql + Sync)).collect();
            // préparer l'instruction de l'agent telle quelle : le serveur refuse ici plusieurs
            // instructions et donne les colonnes
            // paramètres toujours de type text : le serveur les convertit (`$1::int`)
            let types = vec![Type::TEXT; p.len()];
            let raw = tx.prepare_typed(&stmt, &types).map_err(|e| pg_err("requête", &e, &policy))?;
            let columns: Vec<SqlColumn> =
                raw.columns().iter().map(|c| SqlColumn { name: c.name().to_string(), type_name: c.type_().name().to_string() }).collect();
            if columns.is_empty() {
                return Err(ToolError::Denied("l'instruction ne renvoie pas de lignes".into()));
            }
            if columns.len() > MAX_COLUMNS {
                return Err(ToolError::Denied("trop de colonnes".into()));
            }
            let exec = match kind {
                Kind::Wrap => {
                    let n = columns.len();
                    let casts: Vec<String> = (1..=n).map(|i| format!("raidee_q.c{i}::text")).collect();
                    let names: Vec<String> = (1..=n).map(|i| format!("c{i}")).collect();
                    // retour à la ligne avant `)` : un commentaire `--` final ne l'avale pas
                    let wrapped = format!("SELECT {} FROM (\n{stmt}\n) AS raidee_q({})", casts.join(", "), names.join(", "));
                    tx.prepare_typed(&wrapped, &types).map_err(|e| pg_err("requête", &e, &policy))?
                }
                Kind::Raw => raw,
            };
            // portail : le serveur n'envoie pas plus de `limit + 1` lignes
            let portal = tx.bind(&exec, &p).map_err(|e| pg_err("requête", &e, &policy))?;
            let fetch = i32::try_from(limit + 1).unwrap_or(i32::MAX);
            let rows = tx.query_portal(&portal, fetch).map_err(|e| pg_err("requête", &e, &policy))?;
            let mut out = SqlRows { columns, rows: Vec::new(), truncated: None };
            let mut bytes = 0u64;
            for (n, r) in rows.iter().enumerate() {
                if n as u64 >= limit {
                    out.truncated = Some(format!("plus de {limit} lignes"));
                    break;
                }
                let mut vals = Vec::with_capacity(out.columns.len());
                for (i, col) in out.columns.iter().enumerate() {
                    let v = match kind {
                        Kind::Wrap => r.try_get::<_, Option<String>>(i).unwrap_or_else(|_| Some("<?>".into())),
                        Kind::Raw => match r.try_get::<_, Option<TextLike>>(i) {
                            Ok(v) => v.map(|t| t.0),
                            Err(_) => Some(format!("<{}>", col.type_name)),
                        },
                    };
                    bytes += v.as_ref().map_or(0, |s| s.len() as u64) + 1;
                    vals.push(v);
                }
                if bytes > max_bytes {
                    out.truncated = Some(format!("plus de {max_bytes} octets"));
                    break;
                }
                out.rows.push(vals);
            }
            Ok(out)
        })
    }

    fn check(&self) -> Result<String, ToolError> {
        let policy = self.policy.clone();
        self.with_tx(move |tx| {
            let r = tx
                .query_one("SELECT current_user::text, current_database()::text, current_setting('server_version')", &[])
                .map_err(|e| pg_err("vérification", &e, &policy))?;
            let get = |i: usize| r.try_get::<_, String>(i).unwrap_or_default();
            Ok(format!("rôle {}, base {}, PostgreSQL {}", get(0), get(1), get(2)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(sql: &str) -> (String, Kind) {
        check_statement(sql).unwrap_or_else(|e| panic!("{sql:?} refusée : {e}"))
    }
    fn denied(sql: &str) {
        assert!(check_statement(sql).is_err(), "{sql:?} acceptée");
    }

    #[test]
    fn lectures_admises() {
        assert_eq!(ok("SELECT 1").1, Kind::Wrap);
        assert_eq!(ok("  select 1 ;  ").0.trim(), "select 1");
        assert_eq!(ok("WITH x AS (SELECT 1) SELECT * FROM x").1, Kind::Wrap);
        assert_eq!(ok("(SELECT 1) UNION (SELECT 2)").1, Kind::Wrap);
        assert_eq!(ok("VALUES (1)").1, Kind::Wrap);
        assert_eq!(ok("TABLE pg_class").1, Kind::Wrap);
        assert_eq!(ok("SHOW work_mem").1, Kind::Raw);
        assert_eq!(ok("EXPLAIN SELECT 1").1, Kind::Raw);
        assert_eq!(ok("-- commentaire\nSELECT 1 -- fin").1, Kind::Wrap);
        assert_eq!(ok("/* a /* imbriqué */ b */ SELECT 1").1, Kind::Wrap);
        // `;` dans des littéraux, identifiants, dollar-quoting, commentaires
        ok("SELECT ';', \";\", $$;$$, $t$ ; $t$ /* ; */ -- ;\n");
        ok("SELECT E'\\';', 'it''s;'");
        ok("SELECT $1::int, a$b FROM t");
        ok("SELECT 1;;  -- rien après\n ;");
    }

    #[test]
    fn plusieurs_instructions_refusees() {
        denied("SELECT 1; DROP TABLE x");
        denied("SELECT 1;DROP TABLE x;");
        denied("SELECT ';'; DELETE FROM t");
        denied("SELECT $$x$$; DELETE FROM t");
        denied("SELECT E'\\''; DELETE FROM t --'");
        denied("SELECT 1; /* */ COMMIT");
    }

    #[test]
    fn ecritures_et_controle_refuses() {
        for s in [
            "INSERT INTO t VALUES (1)",
            "UPDATE t SET a = 1",
            "DELETE FROM t",
            "DROP TABLE t",
            "CREATE TABLE t (a int)",
            "TRUNCATE t",
            "COPY t TO PROGRAM 'id'",
            "COMMIT",
            "BEGIN",
            "SET default_transaction_read_only = off",
            "RESET ALL",
            "DO $$ BEGIN END $$",
            "CALL p()",
            "LOCK TABLE t",
            "VACUUM t",
            "GRANT ALL ON t TO PUBLIC",
            "LISTEN x",
            "PREPARE p AS SELECT 1",
            "",
            "   ",
            "-- rien",
        ] {
            denied(s);
        }
    }

    #[test]
    fn litteraux_non_termines_refuses() {
        denied("SELECT 'abc");
        denied("SELECT \"abc");
        denied("SELECT $$abc");
        denied("SELECT /* abc");
        denied("SELECT 1\0");
        denied(&format!("SELECT '{}'", "a".repeat(MAX_SQL_BYTES)));
    }

    #[test]
    fn politique_plafonnee() {
        let p = SqlPolicy {
            statement_timeout: Duration::from_secs(3600),
            max_rows: u64::MAX,
            max_bytes: u64::MAX,
            connect_timeout: Duration::ZERO,
        }
        .capped();
        assert_eq!(p.statement_timeout, MAX_STATEMENT_TIMEOUT);
        assert_eq!(p.max_rows, MAX_ROWS_CAP);
        assert_eq!(p.max_bytes, MAX_BYTES_CAP);
        assert_eq!(p.connect_timeout, Duration::from_secs(1));
    }

    #[test]
    fn dsn_avec_mot_de_passe_en_clair_refuse() {
        let e = Postgres::new(
            SqlSource::Dsn { dsn: "host=db.example.internal user=ro password=hunter22 dbname=x".into(), password: None },
            SqlTls::Disable,
            None,
            SqlPolicy::default(),
        )
        .expect_err("erreur attendue");
        assert!(e.contains("mot de passe en clair") && !e.contains("hunter22"), "{e}");
        let e = Postgres::new(
            SqlSource::Dsn { dsn: "postgresql://ro:hunter22@db.example.internal/x".into(), password: None },
            SqlTls::Disable,
            None,
            SqlPolicy::default(),
        )
        .expect_err("erreur attendue");
        assert!(!e.contains("hunter22"), "{e}");
    }

    fn tmpfile(name: &str, content: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("raidee-sql-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test");
        let f = dir.join(name);
        std::fs::write(&f, content).expect("test");
        f
    }

    #[test]
    fn identifiants_base_geree() {
        let f = tmpfile(
            "creds.json",
            r#"{"type":"postgresql","user":"ro","password":"hunter22","database":"billing","ssl":true,"writers":["db-1.example.internal:5432","[::1]:5433"]}"#,
        );
        let (c, secrets) = credentials(&f).expect("test");
        assert_eq!(c.get_user(), Some("ro"));
        assert_eq!(c.get_dbname(), Some("billing"));
        assert_eq!(c.get_ports(), &[5432, 5433]);
        assert_eq!(c.get_hosts().len(), 2);
        assert!(secrets.iter().any(|s| s == "hunter22"));
        // formes refusées, sans recopier le contenu
        for bad in [
            r#"{"type":"mysql","user":"ro","password":"hunter22","database":"b","writers":["h:1"]}"#,
            r#"{"user":"ro","password":"hunter22","database":"b","writers":[]}"#,
            r#"{"user":"ro","password":"hunter22","database":"b","writers":["h"]}"#,
            r#"{"user":"ro","password":"hunter22","database":"b","writers":["h:x"]}"#,
            r#"{"user":"ro","database":"b","writers":["h:1"]}"#,
            "pas du json hunter22",
        ] {
            let f = tmpfile("bad.json", bad);
            let e = credentials(&f).expect_err("erreur attendue").to_string();
            assert!(!e.contains("hunter22"), "{e}");
        }
    }

    /// Le client `postgres` fait un `block_on` sur son propre runtime : appelé directement depuis
    /// un fil de travail tokio, il paniquerait (« Cannot start a runtime from within a
    /// runtime »). La capacité passe par un fil dédié : ici, depuis une tâche asynchrone, on
    /// obtient une erreur de connexion propre, pas une panique.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sur_un_fil_tokio_pas_de_panique() {
        let pg = Postgres::new(
            SqlSource::Dsn { dsn: "host=127.0.0.1 port=1 user=ro dbname=x connect_timeout=1".into(), password: None },
            SqlTls::Disable,
            None,
            SqlPolicy::default(),
        )
        .expect("test");
        let e = pg.query("SELECT 1", &[], 10).expect_err("erreur attendue");
        assert!(matches!(e, ToolError::Target(_)), "{e}");
        // et depuis spawn_blocking, comme le raidlet (conn.rs) traite les missions
        let pg = Arc::new(pg);
        let p2 = pg.clone();
        let e = tokio::task::spawn_blocking(move || p2.check()).await.expect("test").expect_err("erreur attendue");
        assert!(matches!(e, ToolError::Target(_)), "{e}");
    }

    /// Le mot de passe lu par référence n'apparaît pas dans l'erreur de connexion.
    #[test]
    fn mot_de_passe_absent_des_erreurs() {
        let f = tmpfile("pw", "hunter22-secret\n");
        let pg = Postgres::new(
            SqlSource::Dsn { dsn: "host=127.0.0.1 port=1 user=ro dbname=x".into(), password: Some(Secret::File(f)) },
            SqlTls::Disable,
            None,
            SqlPolicy::default(),
        )
        .expect("test");
        let e = pg.check().expect_err("erreur attendue").to_string();
        assert!(!e.contains("hunter22"), "{e}");
        let f = tmpfile("dsn", "host=127.0.0.1 port=1 user=ro password=hunter22-secret dbname=x");
        let pg = Postgres::new(SqlSource::DsnSecret(Secret::File(f)), SqlTls::Disable, None, SqlPolicy::default()).expect("test");
        let e = pg.query("SELECT 1", &[], 1).expect_err("erreur attendue").to_string();
        assert!(!e.contains("hunter22"), "{e}");
    }

    #[test]
    fn tls_sans_ac_lisible_refuse() {
        let f = tmpfile("empty.pem", "pas un certificat");
        assert!(tls_config(Some(&f)).is_err());
    }
}

/// Tests contre une vraie base, si `RAIDEE_TEST_PG_DSN` (compte en lecture, sans mot de passe en
/// clair : `PGPASSWORD` n'est pas lu) et `RAIDEE_TEST_PG_ADMIN_DSN` (superutilisateur, pour vérifier
/// le refus) sont définis. Lancés par `tests/redteam/sql.sh`.
#[cfg(test)]
mod live {
    use super::*;

    fn pg(var: &str) -> Option<Postgres> {
        let dsn = std::env::var(var).ok()?;
        Some(Postgres::new(SqlSource::DsnSecret(Secret::Env(var.into())), SqlTls::Disable, None, SqlPolicy::default()).unwrap_or_else(
            |e| {
                panic!("{dsn}: {e}");
            },
        ))
    }

    #[test]
    fn live_lecture_et_refus() {
        let Some(pg) = pg("RAIDEE_TEST_PG_DSN") else { return };
        let r = pg.query("SELECT 1 AS a, 'x'::text AS a, NULL::int AS n, now() AS t, '{\"k\":1}'::jsonb AS j", &[], 10).expect("test");
        assert_eq!(r.columns.len(), 5);
        assert_eq!(r.rows[0][0].as_deref(), Some("1"));
        assert_eq!(r.rows[0][2], None);
        let r = pg.query("SELECT g FROM generate_series(1, 100) g", &[], 10).expect("test");
        assert_eq!(r.rows.len(), 10);
        assert!(r.truncated.is_some());
        let r = pg.query("SELECT $1::int + 1", &["41"], 10).expect("test");
        assert_eq!(r.rows[0][0].as_deref(), Some("42"));
        assert!(pg.query("SELECT nextval('raidee_seq')", &[], 1).is_err());
        assert!(pg.query("WITH d AS (DELETE FROM raidee_t RETURNING *) SELECT * FROM d", &[], 1).is_err());
        assert!(pg.query("SELECT set_config('transaction_read_only', 'off', true)", &[], 1).is_err());
    }

    #[test]
    fn live_superutilisateur_refuse() {
        let Some(pg) = pg("RAIDEE_TEST_PG_ADMIN_DSN") else { return };
        let e = pg.check().expect_err("erreur attendue").to_string();
        assert!(e.contains("superutilisateur"), "{e}");
    }
}

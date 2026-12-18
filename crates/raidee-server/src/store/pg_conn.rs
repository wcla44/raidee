//! Connexion à PostgreSQL : d'où viennent les identifiants, et TLS.
//!
//! **Code de sécurité.** Ce module empêche :
//! - qu'un secret de base de données s'écrive dans `server.toml` (refusé par
//!   [`StorageSection::validate`]) ou sorte dans un message d'erreur (le DSN, le mot de passe et le
//!   JSON d'identifiants ne sont jamais affichés) ;
//! - une connexion en clair ou vers un serveur non authentifié par défaut : TLS est exigé (pas de
//!   repli « prefer »), la chaîne de certificats ET le nom d'hôte sont vérifiés (rustls, racines du
//!   système ou AC donnée). Le clair n'existe que sur demande explicite (`tls = "disable"`) ou vers
//!   une socket Unix (locale par nature).

use super::R;
use crate::state::{StorageSection, TlsMode};
use postgres::config::{Host, SslMode, TargetSessionAttrs};
use serde::Deserialize;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// De quoi ouvrir (et rouvrir) une connexion.
#[derive(Clone)]
pub(crate) struct Connector {
    pub(crate) config: postgres::Config,
    tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    /// Pour les messages : hôtes et base, jamais d'identifiant.
    pub(crate) describe: String,
}

/// Le format des identifiants d'une base gérée.
///
/// `{"type": "postgresql", "user": "…", "password": "…", "database": "…", "ssl": true,
///   "writers": ["host:port", …]}` ; les champs supplémentaires (par exemple `readers`) sont
/// ignorés : le serveur écrit, il ne parle qu'aux `writers`.
#[derive(Deserialize)]
struct Credentials {
    #[serde(rename = "type")]
    kind: String,
    user: String,
    password: String,
    database: String,
    #[serde(default)]
    ssl: Option<SslFlag>,
    writers: Vec<String>,
}

/// `ssl` : booléen, ou texte (`"true"`, `"require"`, `"verify-full"`, `"false"`, `"disable"`).
#[derive(Deserialize)]
#[serde(untagged)]
enum SslFlag {
    Bool(bool),
    Text(String),
}

impl SslFlag {
    fn enabled(&self) -> R<bool> {
        match self {
            SslFlag::Bool(b) => Ok(*b),
            SslFlag::Text(t) => match t.to_ascii_lowercase().as_str() {
                "true" | "require" | "verify-ca" | "verify-full" | "on" | "1" => Ok(true),
                "false" | "disable" | "off" | "0" => Ok(false),
                _ => Err(format!("identifiants PostgreSQL : valeur de « ssl » inconnue : {t}")),
            },
        }
    }
}

/// `host:port` ou `[v6]:port`.
fn split_host_port(w: &str) -> R<(String, u16)> {
    let (h, p) = w.rsplit_once(':').ok_or_else(|| format!("identifiants PostgreSQL : writer sans port : {w}"))?;
    let h = h.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(h);
    let port = p.parse::<u16>().map_err(|_| format!("identifiants PostgreSQL : port invalide : {w}"))?;
    if h.is_empty() {
        return Err(format!("identifiants PostgreSQL : hôte vide : {w}"));
    }
    Ok((h.to_string(), port))
}

/// Le JSON d'une base gérée → configuration, et ce qu'il dit de TLS.
fn from_credentials(json: &str) -> R<(postgres::Config, Option<bool>)> {
    // l'erreur de serde ne recopie pas de valeur, mais on ne l'affiche pas pour autant : le
    // fichier contient un mot de passe
    let c: Credentials = serde_json::from_str(json)
        .map_err(|_| "identifiants PostgreSQL illisibles (JSON attendu : type, user, password, database, ssl, writers)".to_string())?;
    if !matches!(c.kind.as_str(), "postgresql" | "postgres") {
        return Err(format!("identifiants : type « {} » au lieu de postgresql", c.kind));
    }
    if c.writers.is_empty() {
        return Err("identifiants PostgreSQL : aucun writer".into());
    }
    let mut cfg = postgres::Config::new();
    cfg.user(&c.user).password(&c.password).dbname(&c.database);
    for w in &c.writers {
        let (h, p) = split_host_port(w)?;
        cfg.host(&h).port(p);
    }
    if c.writers.len() > 1 {
        // plusieurs writers : seul le primaire accepte les écritures
        cfg.target_session_attrs(TargetSessionAttrs::ReadWrite);
    }
    Ok((cfg, c.ssl.as_ref().map(SslFlag::enabled).transpose()?))
}

fn read_secret_file(path: &std::path::Path, what: &str) -> R<String> {
    std::fs::read_to_string(path).map_err(|e| format!("{what} {} : {e}", path.display()))
}

/// Racines de confiance : l'AC donnée, sinon celles du système.
fn roots(ca_file: Option<&std::path::Path>) -> R<rustls::RootCertStore> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut store = rustls::RootCertStore::empty();
    match ca_file {
        Some(p) => {
            for c in CertificateDer::pem_file_iter(p).map_err(|e| format!("ca_file {} : {e}", p.display()))? {
                let c = c.map_err(|e| format!("ca_file {} : {e}", p.display()))?;
                store.add(c).map_err(|e| format!("ca_file {} : {e}", p.display()))?;
            }
        }
        None => {
            let found = rustls_native_certs::load_native_certs();
            for c in found.certs {
                // un certificat du système illisible n'empêche pas les autres de servir
                let _ = store.add(c);
            }
        }
    }
    if store.is_empty() {
        return Err("TLS PostgreSQL : aucune autorité de certification de confiance (ca_file, ou racines du système)".into());
    }
    Ok(store)
}

impl Connector {
    /// Depuis la section `[storage]` (déjà validée : backend postgres, une seule source).
    pub(crate) fn from_section(s: &StorageSection) -> R<Connector> {
        s.validate()?;
        let (mut config, ssl_hint) = if let Some(p) = &s.dsn_file {
            (parse_dsn(read_secret_file(p, "dsn_file")?.trim())?, None)
        } else if let Some(var) = &s.dsn_env {
            let v = std::env::var(var).map_err(|_| format!("dsn_env : variable {var} absente ou illisible"))?;
            (parse_dsn(v.trim())?, None)
        } else if let Some(p) = &s.credentials_file {
            from_credentials(&read_secret_file(p, "credentials_file")?)?
        } else {
            return Err("[storage] : aucune source d'identifiants".into());
        };
        // TLS : l'option explicite l'emporte ; sinon le secret de la base gérée (`ssl`) ; sinon TLS vérifié
        let tls = match (s.tls, ssl_hint) {
            (Some(t), _) => t,
            (None, Some(false)) => {
                return Err(
                    "identifiants PostgreSQL : ssl = false ; pour accepter une connexion en clair, écrire tls = \"disable\" dans [storage]"
                        .into(),
                );
            }
            (None, _) => TlsMode::VerifyFull,
        };
        config.connect_timeout(Duration::from_secs(s.connect_timeout_s.unwrap_or(10).clamp(1, 300)));
        if config.get_application_name().is_none() {
            config.application_name("raidee-server");
        }
        Connector::build(config, tls, s.ca_file.as_deref())
    }

    /// Assemble la configuration et le TLS. `sslmode` éventuel du DSN : remplacé.
    pub(crate) fn build(mut config: postgres::Config, tls: TlsMode, ca_file: Option<&std::path::Path>) -> R<Connector> {
        let hosts = config.get_hosts();
        if hosts.is_empty() {
            return Err("PostgreSQL : aucun hôte dans le DSN".into());
        }
        let unix = hosts.iter().filter(|h| matches!(h, Host::Unix(_))).count();
        if unix != 0 && unix != hosts.len() {
            return Err("PostgreSQL : hôtes TCP et sockets Unix mélangés".into());
        }
        let describe = format!(
            "{}/{}",
            hosts
                .iter()
                .zip(config.get_ports().iter().chain(std::iter::repeat(&5432)))
                .map(|(h, p)| match h {
                    Host::Tcp(h) => format!("{h}:{p}"),
                    Host::Unix(p) => p.display().to_string(),
                })
                .collect::<Vec<_>>()
                .join(","),
            config.get_dbname().unwrap_or("?")
        );
        let tls = if unix != 0 || tls == TlsMode::Disable {
            // socket Unix : pas de réseau, TLS sans objet (et sans nom d'hôte à vérifier)
            config.ssl_mode(SslMode::Disable);
            None
        } else {
            // pas de « prefer » : un serveur sans TLS est refusé, jamais un repli en clair
            config.ssl_mode(SslMode::Require);
            let mut cc = rustls::ClientConfig::builder_with_provider(Arc::new(raidee_trust::tls::provider_external()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS : {e}"))?
                .with_root_certificates(roots(ca_file)?)
                .with_no_client_auth();
            cc.alpn_protocols.clear();
            Some(tokio_postgres_rustls::MakeRustlsConnect::new(cc))
        };
        Ok(Connector { config, tls, describe })
    }

    /// Ouvre une connexion (bloquant : à n'appeler que hors d'un runtime tokio).
    pub(crate) fn connect(&self) -> R<postgres::Client> {
        let r = match &self.tls {
            Some(t) => self.config.connect(t.clone()),
            None => self.config.connect(postgres::NoTls),
        };
        let mut c = r.map_err(|e| format!("connexion PostgreSQL {} : {}", self.describe, super::pg::with_causes(&e)))?;
        // horloge et bornes de la session : une requête bloquée ne fige pas le serveur
        c.batch_execute("SET TIME ZONE 'UTC'; SET statement_timeout = '30s'; SET lock_timeout = '10s'")
            .map_err(|e| format!("PostgreSQL {} : {}", self.describe, super::pg::pe(e)))?;
        Ok(c)
    }
}

/// DSN → configuration ; le DSN n'est jamais recopié dans l'erreur (il contient un mot de passe).
fn parse_dsn(dsn: &str) -> R<postgres::Config> {
    postgres::Config::from_str(dsn).map_err(|_| "DSN PostgreSQL illisible (contenu non affiché)".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(toml_src: &str) -> R<StorageSection> {
        toml::from_str::<StorageSection>(toml_src).map_err(|e| e.to_string())
    }

    #[test]
    fn attack_clear_text_dsn_in_server_toml_is_refused() {
        for bad in [
            "backend = \"postgres\"\ndsn = \"postgresql://u:secret@db/raidee\"\n",
            "backend = \"postgres\"\nurl = \"postgresql://u:secret@db/raidee\"\n",
            "backend = \"postgres\"\ndsn_env = \"X\"\npassword = \"secret\"\n",
        ] {
            let s = section(bad).expect("toml");
            let err = s.validate().expect_err("refusé");
            assert!(err.contains("en clair") && !err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn storage_section_is_strict() {
        assert!(section("backend = \"postgress\"\n").is_err(), "moteur inconnu");
        assert!(section("backend = \"postgres\"\ndsn_fiel = \"/x\"\n").is_err(), "faute de frappe : refusée, pas ignorée");
        let s = section("dsn_file = \"/x\"\n").expect("toml");
        assert!(s.validate().is_err(), "options postgres sans backend = postgres : refus (pas de repli silencieux sur SQLite)");
        let s = section("backend = \"postgres\"\n").expect("toml");
        assert!(s.validate().is_err(), "aucune source");
        let s = section("backend = \"postgres\"\ndsn_file = \"/x\"\ndsn_env = \"Y\"\n").expect("toml");
        assert!(s.validate().is_err(), "deux sources");
        let s = section("backend = \"postgres\"\ndsn_env = \"Y\"\ntls = \"verify-full\"\nca_file = \"/ca.pem\"\n").expect("toml");
        assert_eq!(s.validate(), Ok(crate::state::BackendKind::Postgres));
        let s = section("").expect("toml");
        assert_eq!(s.validate(), Ok(crate::state::BackendKind::Sqlite));
    }

    #[test]
    fn managed_db_credentials_are_parsed_without_leaking() {
        let (cfg, ssl) = from_credentials(
            r#"{"type":"postgresql","user":"raidee","password":"p@ss:w/rd","database":"raidee","ssl":true,
                "writers":["db-1.example.internal:5432","[2001:db8::1]:6432"],"readers":["x:1"]}"#,
        )
        .expect("ok");
        assert_eq!(ssl, Some(true));
        assert_eq!(cfg.get_user(), Some("raidee"));
        assert_eq!(cfg.get_password(), Some(&b"p@ss:w/rd"[..]), "mot de passe pris tel quel, sans échappement d'URL");
        assert_eq!(cfg.get_hosts().len(), 2);
        assert_eq!(cfg.get_ports(), &[5432, 6432]);
        assert_eq!(cfg.get_target_session_attrs(), TargetSessionAttrs::ReadWrite);
        let err =
            from_credentials(r#"{"type":"mysql","user":"u","password":"SECRET","database":"d","writers":["h:1"]}"#).expect_err("refusé");
        assert!(!err.contains("SECRET"));
        let err = from_credentials(r#"{"user":"u","password":"SECRET"}"#).expect_err("refusé");
        assert!(!err.contains("SECRET"), "{err}");
        assert!(
            from_credentials(r#"{"type":"postgresql","user":"u","password":"p","database":"d","writers":["h"]}"#).is_err(),
            "port manquant"
        );
        assert!(from_credentials(r#"{"type":"postgresql","user":"u","password":"p","database":"d","writers":[]}"#).is_err());
        let (_, ssl) =
            from_credentials(r#"{"type":"postgresql","user":"u","password":"p","database":"d","ssl":"false","writers":["h:1"]}"#)
                .expect("ok");
        assert_eq!(ssl, Some(false));
    }

    #[test]
    fn attack_ssl_false_needs_an_explicit_opt_out() {
        let dir = std::env::temp_dir().join(format!("raidee-pgconn-{}", raidee_trust::random_b64(6).replace(['/', '+'], "_")));
        std::fs::create_dir_all(&dir).expect("dir");
        let creds = dir.join("db.json");
        std::fs::write(&creds, r#"{"type":"postgresql","user":"u","password":"p","database":"d","ssl":false,"writers":["db:5432"]}"#)
            .expect("write");
        let mut s = StorageSection { backend: crate::state::BackendKind::Postgres, credentials_file: Some(creds), ..Default::default() };
        let err = Connector::from_section(&s).err().expect("refus");
        assert!(err.contains("tls = \"disable\""), "{err}");
        s.tls = Some(TlsMode::Disable);
        let c = Connector::from_section(&s).expect("clair accepté sur demande explicite");
        assert!(c.tls.is_none());
        assert_eq!(c.describe, "db:5432/d", "hôtes et base, aucun identifiant");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_is_required_and_dsn_sslmode_cannot_weaken_it() {
        let cfg = parse_dsn("host=db.example.internal user=u password=SECRET dbname=raidee sslmode=disable").expect("dsn");
        let dir = std::env::temp_dir().join(format!("raidee-pgca-{}", raidee_trust::random_b64(6).replace(['/', '+'], "_")));
        std::fs::create_dir_all(&dir).expect("dir");
        let ca = dir.join("ca.pem");
        let ck = rcgen::generate_simple_self_signed(vec!["db.example.internal".into()]).expect("cert");
        std::fs::write(&ca, ck.cert.pem()).expect("write");
        let c = Connector::build(cfg, TlsMode::VerifyFull, Some(&ca)).expect("build");
        assert_eq!(c.config.get_ssl_mode(), SslMode::Require, "sslmode=disable du DSN remplacé par require");
        assert!(c.tls.is_some());
        assert!(!c.describe.contains("SECRET"));
        // une AC vide ou illisible : refus, pas de TLS sans racine
        std::fs::write(&ca, "pas un PEM").expect("write");
        let cfg = parse_dsn("host=db user=u dbname=raidee").expect("dsn");
        assert!(Connector::build(cfg, TlsMode::VerifyFull, Some(&ca)).is_err());
        assert!(parse_dsn("host=db port=notaport password=SECRET").expect_err("illisible").find("SECRET").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

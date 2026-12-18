//! État partagé du serveur : configuration, clés, stockage, raidlets connectés.

use crate::store::Store;
use raidee_proto::{Hello, MissionResult, ToRaidlet};
use raidee_trust::Keypair;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};

/// `server.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Section `[server]`.
    pub server: ServerSection,
    /// Section `[storage]` (absente : SQLite dans `data_dir`, ADR 0022).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<StorageSection>,
}

/// Moteur de stockage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// `<data_dir>/raidee.db` (défaut).
    #[default]
    Sqlite,
    /// Une base PostgreSQL dont le schéma est appliqué à part (migrations de `deploy/postgres`).
    Postgres,
}

/// TLS vers PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// TLS obligatoire ; chaîne vérifiée (racines du système ou `ca_file`) ET nom d'hôte vérifié.
    VerifyFull,
    /// Connexion en clair : seulement sur demande explicite (banc, socket Unix, réseau de confiance).
    Disable,
}

/// Section `[storage]`.
///
/// Sécurité : le DSN et le mot de passe ne s'écrivent JAMAIS dans `server.toml` (fichier lisible
/// par les opérateurs, copié dans les sauvegardes, les tickets) : ils arrivent par un fichier
/// (`dsn_file`, `credentials_file`, typiquement un secret Kubernetes monté) ou une variable
/// d'environnement (`dsn_env`). Un champ `dsn`, `url` ou `password` est refusé explicitement, et
/// tout champ inconnu aussi (une faute de frappe ne doit pas faire retomber sur SQLite).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSection {
    /// `sqlite` (défaut) ou `postgres`.
    #[serde(default)]
    pub backend: BackendKind,
    /// Fichier contenant le DSN (`postgresql://…` ou `host=… user=…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsn_file: Option<PathBuf>,
    /// Variable d'environnement contenant le DSN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsn_env: Option<String>,
    /// Fichier JSON d'identifiants au format « base gérée » (`type`, `user`, `password`,
    /// `database`, `ssl`, `writers`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_file: Option<PathBuf>,
    /// TLS : `verify-full` (défaut) ou `disable`. Remplace le `sslmode` du DSN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsMode>,
    /// AC (PEM) à utiliser au lieu des racines du système.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Délai de connexion (défaut 10 s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_s: Option<u64>,
    /// Chiffrement de la base SQLite au repos (ADR 0026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionSection>,
    /// Réplication continue de la base SQLite vers un stockage objet S3 (ADR 0026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica: Option<ReplicaSection>,
    /// Interdits (secret en clair) : présents seulement pour refuser avec un message clair.
    #[serde(default, skip_serializing)]
    pub(crate) dsn: Option<toml::Value>,
    #[serde(default, skip_serializing)]
    pub(crate) url: Option<toml::Value>,
    #[serde(default, skip_serializing)]
    pub(crate) password: Option<toml::Value>,
}

impl StorageSection {
    /// Vérifie la cohérence de la section ; renvoie le moteur.
    pub fn validate(&self) -> Result<BackendKind, String> {
        if self.dsn.is_some() || self.url.is_some() || self.password.is_some() {
            return Err(
                "[storage] : pas de DSN ni de mot de passe en clair dans server.toml ; utilisez dsn_file, dsn_env ou credentials_file"
                    .into(),
            );
        }
        let sources = [self.dsn_file.is_some(), self.dsn_env.is_some(), self.credentials_file.is_some()].iter().filter(|x| **x).count();
        match self.backend {
            BackendKind::Sqlite => {
                if sources > 0 || self.tls.is_some() || self.ca_file.is_some() || self.connect_timeout_s.is_some() {
                    return Err(
                        "[storage] : options PostgreSQL données avec backend = \"sqlite\" (oubli de backend = \"postgres\" ?)".into()
                    );
                }
            }
            BackendKind::Postgres => {
                if self.encryption.is_some() || self.replica.is_some() {
                    return Err("[storage.encryption] et [storage.replica] ne valent que pour backend = \"sqlite\"".into());
                }
                if sources != 1 {
                    return Err(
                        "[storage] : backend = \"postgres\" demande exactement une source parmi dsn_file, dsn_env, credentials_file".into(),
                    );
                }
                if self.tls == Some(TlsMode::Disable) && self.ca_file.is_some() {
                    return Err("[storage] : ca_file sans objet avec tls = \"disable\"".into());
                }
            }
        }
        if let Some(enc) = &self.encryption {
            enc.validate()?;
        }
        if let Some(r) = &self.replica {
            r.validate()?;
            // une copie hors de la machine, en clair : refusé (audit, propositions, sorties)
            if self.encryption.is_none() {
                return Err("[storage.replica] exige [storage.encryption] : aucune copie de la base en clair hors du serveur".into());
            }
        }
        Ok(self.backend)
    }
}

/// Algorithme de chiffrement des pages (sqlite3mc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cipher {
    /// AEGIS-256 (AEAD) : le plus rapide (AES matériel), recommandé.
    Aegis,
    /// ChaCha20-Poly1305 (AEAD).
    Chacha20,
    /// AES-256-CBC + HMAC-SHA512 (compatible SQLCipher) : quand AES est imposé.
    Sqlcipher,
}

impl Cipher {
    /// Nom attendu par `PRAGMA cipher` de sqlite3mc.
    pub fn pragma_name(self) -> &'static str {
        match self {
            Cipher::Aegis => "aegis",
            Cipher::Chacha20 => "chacha20",
            Cipher::Sqlcipher => "sqlcipher",
        }
    }
}

/// Section `[storage.encryption]`. La clé maîtresse (256 bits, 64 chiffres hexadécimaux) arrive
/// par un fichier ou une variable d'environnement, jamais dans `server.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionSection {
    /// Défaut : `aegis`.
    #[serde(default = "default_cipher")]
    pub cipher: Cipher,
    /// Nom de la clé maîtresse, enregistré avec la base (jamais la clé) : une base chiffrée avec
    /// une autre clé est refusée avec un message clair au lieu d'un « file is not a database ».
    pub key_id: String,
    /// Fichier contenant la clé maîtresse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Variable d'environnement contenant la clé maîtresse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_env: Option<String>,
    /// Interdit (secret en clair) : présent seulement pour refuser avec un message clair.
    #[serde(default, skip_serializing)]
    pub(crate) key: Option<toml::Value>,
}

fn default_cipher() -> Cipher {
    Cipher::Aegis
}

impl EncryptionSection {
    fn validate(&self) -> Result<(), String> {
        if self.key.is_some() {
            return Err("[storage.encryption] : pas de clé en clair dans server.toml ; utilisez key_file ou key_env".into());
        }
        if self.key_file.is_some() == self.key_env.is_some() {
            return Err("[storage.encryption] : exactement une source parmi key_file et key_env".into());
        }
        if !crate::store::valid_name(&self.key_id) {
            return Err("[storage.encryption] : key_id invalide (1 à 64 caractères parmi a-z A-Z 0-9 - _ .)".into());
        }
        Ok(())
    }
}

/// Section `[storage.replica]` : la base est expédiée en continu vers un seau S3 (base de
/// génération puis segments du journal WAL validés), et restaurée au démarrage si le disque
/// local est vide (pod sans volume persistant).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaSection {
    /// Point d'accès S3 (`https://…`).
    pub endpoint: String,
    /// Région (signature SigV4).
    pub region: String,
    /// Seau.
    pub bucket: String,
    /// Préfixe des objets dans le seau (un serveur par préfixe).
    pub prefix: String,
    /// Adressage par chemin (`https://hôte/seau/…`, défaut) ou par hôte virtuel.
    #[serde(default = "yes")]
    pub path_style: bool,
    /// Fichier contenant l'identifiant de clé d'accès.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_file: Option<PathBuf>,
    /// Variable d'environnement contenant l'identifiant de clé d'accès.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_env: Option<String>,
    /// Fichier contenant la clé secrète.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key_file: Option<PathBuf>,
    /// Variable d'environnement contenant la clé secrète.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key_env: Option<String>,
    /// AC (PEM) au lieu des racines du système.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Point d'accès en `http://` : seulement sur demande explicite (banc local).
    #[serde(default)]
    pub insecure_http: bool,
    /// Période d'expédition du journal (défaut 1000 ms) : la perte maximale sur un arrêt brutal.
    #[serde(default = "default_interval")]
    pub interval_ms: u64,
    /// Nouvelle génération quand le journal expédié dépasse cette taille (défaut 64 Mio) : borne
    /// la durée d'une restauration.
    #[serde(default = "default_gen_size")]
    pub generation_size_mib: u64,
    /// Générations passées conservées en plus de la courante (défaut 3).
    #[serde(default = "default_retained")]
    pub generations_retained: usize,
    /// Délai maximal pour expédier la fin du journal à l'arrêt (défaut 30 s).
    #[serde(default = "default_flush")]
    pub shutdown_flush_timeout_s: u64,
    /// Interdits (secret en clair).
    #[serde(default, skip_serializing)]
    pub(crate) access_key: Option<toml::Value>,
    #[serde(default, skip_serializing)]
    pub(crate) secret_key: Option<toml::Value>,
}

fn yes() -> bool {
    true
}
fn default_interval() -> u64 {
    1000
}
fn default_gen_size() -> u64 {
    64
}
fn default_retained() -> usize {
    3
}
fn default_flush() -> u64 {
    30
}

impl ReplicaSection {
    fn validate(&self) -> Result<(), String> {
        if self.access_key.is_some() || self.secret_key.is_some() {
            return Err("[storage.replica] : pas de clé en clair dans server.toml ; utilisez *_file ou *_env".into());
        }
        if self.access_key_file.is_some() == self.access_key_env.is_some() {
            return Err("[storage.replica] : exactement une source parmi access_key_file et access_key_env".into());
        }
        if self.secret_key_file.is_some() == self.secret_key_env.is_some() {
            return Err("[storage.replica] : exactement une source parmi secret_key_file et secret_key_env".into());
        }
        match self.endpoint.split_once("://").map(|(s, _)| s) {
            Some("https") => {}
            Some("http") if self.insecure_http => {}
            Some("http") => return Err("[storage.replica] : endpoint en http:// refusé (insecure_http = true pour un banc local)".into()),
            _ => return Err("[storage.replica] : endpoint doit commencer par https://".into()),
        }
        if self.bucket.is_empty() || self.region.is_empty() {
            return Err("[storage.replica] : bucket et region obligatoires".into());
        }
        // préfixe : des segments simples, sans `..` ni `/` initial ou final
        let ok = !self.prefix.is_empty()
            && self
                .prefix
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != ".." && p.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)));
        if !ok {
            return Err("[storage.replica] : prefix invalide (segments a-z A-Z 0-9 - _ . séparés par /)".into());
        }
        if !(100..=60_000).contains(&self.interval_ms) {
            return Err("[storage.replica] : interval_ms entre 100 et 60000".into());
        }
        if !(1..=4096).contains(&self.generation_size_mib) {
            return Err("[storage.replica] : generation_size_mib entre 1 et 4096".into());
        }
        if self.generations_retained > 1000 {
            return Err("[storage.replica] : generations_retained au plus 1000".into());
        }
        Ok(())
    }
}

/// Section `[server]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSection {
    /// URL publique (celle que joignent raidlets et clients).
    pub url: String,
    /// Adresse d'écoute (TLS, certificat épinglé : raidlets et clients).
    pub listen: String,
    /// Écoute HTTP **en clair**, pour un proxy qui termine TLS devant le serveur (ingress
    /// Kubernetes) : API, MCP et web UI, jamais `/raidlet` (l'authentification d'un raidlet est
    /// liée à l'empreinte TLS, ADR 0025). À n'exposer qu'à ce proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_http: Option<String>,
    /// URL que joignent les raidlets (écoute TLS), mise dans les jetons d'enrôlement ; défaut :
    /// `url`. Sert quand `url` est celle d'un proxy (ingress) et les raidlets à l'intérieur.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raidlet_url: Option<String>,
    /// TRANSITION seulement : accepter sur l'écoute TLS un échange de clés classique (raidlets et
    /// clients d'avant l'ADR 0028, qui ne parlent pas l'hybride post-quantique). Défaut : refusé.
    /// À retirer dès que la flotte est à jour.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_classical_tls: bool,
    /// Données : base, clés, certificat.
    pub data_dir: PathBuf,
    /// Dossier de `tls.crt`, `tls.key` et `signing.key` (défaut : `data_dir`). Sert quand les
    /// données sont éphémères (pod sans volume) et les clés montées depuis un secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_dir: Option<PathBuf>,
    /// Durée de vie maximale d'une mission.
    #[serde(default = "default_ttl")]
    pub max_mission_ttl_s: u64,
    /// Clé PUBLIQUE de release (ADR 0016) : seules les releases qu'elle signe sont publiées.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_key: Option<String>,
}

impl ServerSection {
    /// Chemin d'un fichier secret (`tls.crt`, `tls.key`, `signing.key`).
    pub fn secret(&self, name: &str) -> PathBuf {
        self.secrets_dir.as_ref().unwrap_or(&self.data_dir).join(name)
    }
}

fn default_ttl() -> u64 {
    600
}

/// Réponse attendue d'un raidlet pour une mission.
pub type Reply = Result<MissionResult, (String, String)>;

/// Un raidlet connecté.
pub struct Conn {
    /// Vers le raidlet.
    pub tx: mpsc::UnboundedSender<ToRaidlet>,
    /// Ce qu'il a annoncé.
    pub hello: Hello,
    /// Missions en attente de réponse.
    pub pending: HashMap<String, oneshot::Sender<Reply>>,
    /// Identifiant de session (pour ne pas confondre une reconnexion avec l'ancienne).
    pub session: u64,
    /// Nonce du défi d'authentification de cette connexion : il lie les missions à la session
    /// (protocole ≥ 2, ADR 0027).
    pub challenge: String,
}

/// L'état du serveur.
pub struct App {
    /// Configuration.
    pub cfg: ServerConfig,
    /// Clé de signature des missions.
    pub key: Keypair,
    /// Empreinte du certificat TLS.
    pub fingerprint: String,
    /// Stockage.
    pub store: Store,
    /// Raidlets connectés, par nom.
    pub conns: Mutex<HashMap<String, Conn>>,
    /// Bus d'événements en direct (connexions, missions) pour la web UI (`/api/v1/events`).
    pub events: tokio::sync::broadcast::Sender<serde_json::Value>,
}

/// Partagé.
pub type Shared = Arc<App>;

impl App {
    /// Verrou sur les connexions.
    pub fn conns(&self) -> std::sync::MutexGuard<'_, HashMap<String, Conn>> {
        self.conns.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Publie un événement (sans effet s'il n'y a personne à l'écoute). Jamais de sortie de
    /// mission dans un événement : seulement des métadonnées (qui, quoi, où, code, durée).
    pub fn emit(&self, kind: &str, mut data: serde_json::Value) {
        data["type"] = kind.into();
        data["ts"] = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0).into();
        let _ = self.events.send(data);
    }

    /// Quel raidlet sert cette cible ?
    pub fn route(&self, target: &str) -> Option<String> {
        self.conns().iter().find(|(_, c)| c.hello.targets.iter().any(|t| t.id.0 == target)).map(|(n, _)| n.clone())
    }
}

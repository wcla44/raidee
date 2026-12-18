//! Stockage du serveur : utilisateurs, jetons, raidlets, groupes, politiques, inbox, sorties des
//! missions, audit chaîné.
//!
//! Deux moteurs derrière la même API ([`Store`]) : SQLite (défaut : une machine, les tests, le
//! banc) et PostgreSQL (plateformes sans volume persistant, ADR 0022). Les règles qui ne dépendent
//! pas du moteur (validation des noms, génération des jetons, corps haché de l'audit, décision
//! d'enrôlement, résolution de la politique) sont écrites UNE fois ici ; chaque moteur ne fait que
//! les lectures et écritures, dans ses transactions.
//!
//! Aucun identifiant vers la prod ici (I11) : seulement des hash de jetons et des clés publiques.

pub(crate) mod crypt;
pub(crate) mod pg;
mod pg_conn;
mod pg_schema;
pub(crate) mod replica;
#[cfg(test)]
mod replica_tests;
pub(crate) mod s3;
mod sqlite;
#[cfg(test)]
mod tests;
pub(crate) mod wal;

use crate::inventory::{Change, Inventory};
use crate::state::StorageSection;
use raidee_trust::{chain_hash, random_b64, sha256_hex};
use serde::Serialize;
use std::path::Path;

pub use pg_schema::{migrate as db_migrate, status as db_status};

/// `raidee server db encrypt` : chiffre en place la base SQLite en clair (serveur arrêté).
pub fn db_encrypt(storage: Option<&StorageSection>, data_dir: &Path) -> R<std::path::PathBuf> {
    let s = storage.ok_or("pas de section [storage.encryption]")?;
    s.validate()?;
    let enc = s.encryption.as_ref().ok_or("pas de section [storage.encryption]")?;
    let key = crypt::DbKey::load(enc)?;
    let path = data_dir.join("raidee.db");
    if !path.exists() {
        return Err(format!("{} absente (une base neuve est chiffrée dès sa création)", path.display()));
    }
    if let Some(d) = crypt::read_descriptor(&path)? {
        return Err(format!("{} est déjà chiffrée ({}, clé « {} »)", path.display(), d.cipher.pragma_name(), d.key_id));
    }
    let db = rusqlite::Connection::open(&path).map_err(|e| e.to_string())?;
    // la base doit être lisible en clair (sinon : chiffrée sans descripteur, ou pas une base)
    db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map_err(|_| format!("{} illisible en clair : déjà chiffrée sans descripteur, ou corrompue", path.display()))?;
    key.encrypt_in_place(&db)?;
    drop(db);
    crypt::write_descriptor(&path, &key.descriptor())?;
    // contrôle : rouvrir avec la clé
    crypt::open(&path, Some(&key))?;
    Ok(path)
}

/// Rôles, du moins au plus privilégié.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Voir les cibles.
    Viewer,
    /// Lancer des missions (anneau sandbox).
    Operator,
    /// Valider les missions de l'anneau native.
    Approver,
    /// Tout, dont l'enrôlement et les utilisateurs.
    Admin,
}

impl Role {
    /// Depuis le texte.
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "viewer" => Some(Role::Viewer),
            "operator" => Some(Role::Operator),
            "approver" => Some(Role::Approver),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    /// En texte.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Approver => "approver",
            Role::Admin => "admin",
        }
    }
}

/// Qui peut appliquer une action en écriture (anneau native) proposée sur un raidlet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyMode {
    /// Aucune action en écriture, même approuvée.
    Off,
    /// Un humain (rôle approver ou admin, autre que le proposant) doit approuver. Défaut.
    Human,
    /// DANGER : la proposition est appliquée dès sa création, sans humain (tracée et auditée).
    Danger,
}

impl ApplyMode {
    /// Depuis le texte.
    pub fn parse(s: &str) -> Option<ApplyMode> {
        match s {
            "off" => Some(ApplyMode::Off),
            "human" => Some(ApplyMode::Human),
            "danger" => Some(ApplyMode::Danger),
            _ => None,
        }
    }
    /// En texte.
    pub fn as_str(self) -> &'static str {
        match self {
            ApplyMode::Off => "off",
            ApplyMode::Human => "human",
            ApplyMode::Danger => "danger",
        }
    }
}

/// État d'un raidlet enrôlé.
#[derive(Debug, Clone, Serialize)]
pub struct RaidletRow {
    /// Nom.
    pub name: String,
    /// Clé publique.
    pub pubkey: String,
    /// `pending`, `approved`, `revoked`.
    pub status: String,
    /// Dernière connexion (secondes Unix).
    pub last_seen: Option<i64>,
    /// Groupe (environnement).
    pub group: String,
}

/// Entrée d'audit.
#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    /// Numéro.
    pub seq: i64,
    /// Horodatage.
    pub ts: i64,
    /// Qui.
    pub principal: String,
    /// Quoi.
    pub event: String,
    /// Détails.
    pub detail: serde_json::Value,
    /// Hash chaîné.
    pub hash: String,
}

/// Une proposition d'action en écriture (anneau native), en attente de validation humaine.
///
/// Cycle de vie : `pending` → `approved` → `running` → `done` | `failed`, ou `pending` → `rejected`
/// | `expired`. Le script est FIGÉ à la création (son hash est ce qu'on approuve).
#[derive(Debug, Clone, Serialize)]
pub struct Proposal {
    /// Identifiant.
    pub id: String,
    /// Cible.
    pub target: String,
    /// Raidlet qui porte la cible au moment de la proposition.
    pub raidlet: String,
    /// Script exact à exécuter.
    pub script: String,
    /// SHA-256 du script.
    pub script_sha256: String,
    /// Pourquoi (diagnostic qui motive l'action).
    pub reason: String,
    /// Risque estimé par le proposant.
    pub risk: String,
    /// Comment revenir en arrière.
    pub rollback: String,
    /// Délai d'exécution.
    pub timeout_s: u32,
    /// Qui propose.
    pub proposed_by: String,
    /// Création (secondes Unix).
    pub created: i64,
    /// Expiration de la proposition si personne ne décide.
    pub expires: i64,
    /// État.
    pub status: String,
    /// Qui a décidé.
    pub decided_by: Option<String>,
    /// Quand.
    pub decided_at: Option<i64>,
    /// Note de décision (motif de refus…).
    pub note: Option<String>,
    /// Résultat de l'exécution (JSON), une fois `done` ou `failed`.
    pub result: Option<serde_json::Value>,
}

/// Les états définitifs d'une proposition.
pub const PROPOSAL_FINAL: [&str; 4] = ["done", "failed", "rejected", "expired"];

/// Un groupe (environnement) : sa politique explicite et ses membres.
#[derive(Debug, Clone, Serialize)]
pub struct GroupRow {
    /// Nom.
    pub name: String,
    /// Description libre.
    pub description: String,
    /// Politique explicite du groupe (`None` : défaut `human`).
    pub apply: Option<String>,
    /// Membres.
    pub members: Vec<GroupMember>,
    /// Créé par.
    pub created_by: String,
    /// Création (secondes Unix).
    pub created: i64,
}

/// Membre d'un groupe.
#[derive(Debug, Clone, Serialize)]
pub struct GroupMember {
    /// Nom du raidlet.
    pub name: String,
    /// Déjà enrôlé (sinon : placé d'avance par l'inventaire, en attente de son enrôlement).
    pub enrolled: bool,
}

/// Issue d'une suppression de groupe.
#[derive(Debug, PartialEq, Eq)]
pub enum GroupDelete {
    /// Supprimé (avec sa politique).
    Deleted,
    /// Inconnu.
    NotFound,
    /// A encore des membres : les déplacer d'abord.
    NotEmpty(i64),
    /// `default` ne se supprime pas.
    Protected,
}

/// Sortie d'une mission, telle que renvoyée par le raidlet (caviardée à la source).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MissionOutput {
    /// Id de la mission.
    pub mission: String,
    /// Qui l'a lancée.
    pub principal: String,
    /// Cible.
    pub target: String,
    /// Raidlet qui l'a exécutée.
    pub raidlet: String,
    /// Code de sortie.
    pub exit: i32,
    /// Sortie standard.
    pub stdout: String,
    /// Sortie d'erreur.
    pub stderr: String,
    /// Une sortie a été tronquée par le raidlet.
    pub truncated: bool,
    /// Valeurs caviardées.
    pub redactions: u32,
    /// Durée.
    pub duration_ms: u64,
    /// Hash de l'entrée d'audit du raidlet.
    pub raidlet_audit: String,
    /// Enregistrement (epoch, secondes).
    pub created: i64,
}

/// Nombre maximal de jetons actifs par utilisateur.
pub const MAX_TOKENS_PER_USER: i64 = 16;

/// Nom d'utilisateur, de groupe : 1 à 64 caractères `[A-Za-z0-9._-]`.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

pub(crate) fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub(crate) type R<T> = Result<T, String>;

// ── règles communes aux deux moteurs ──

/// Un jeton fraîchement tiré : seul son hash part en base ; la valeur n'est rendue qu'une fois.
pub(crate) struct NewToken {
    /// Identifiant public (`tk-` + 12 chiffres hexadécimaux).
    pub id: String,
    /// La valeur, à remettre à l'utilisateur.
    pub token: String,
    /// SHA-256 hexadécimal de la valeur.
    pub hash: String,
}

impl NewToken {
    fn generate() -> NewToken {
        let token = format!("raidee_{}", random_b64(32));
        let id = format!("tk-{}", &sha256_hex(random_b64(16).as_bytes())[..12]);
        NewToken { id, hash: sha256_hex(token.as_bytes()), token }
    }
}

/// Corps haché d'une entrée d'audit et son hash chaîné. Le même calcul sert à l'écriture et à la
/// vérification, sur les deux moteurs : `ts` est un entier de secondes Unix, `detail` est sérialisé
/// par serde_json (clés triées), ce qui rend le corps indépendant de la façon dont le moteur stocke
/// le JSON.
pub(crate) fn chain_entry(prev: &str, ts: i64, principal: &str, event: &str, detail: &serde_json::Value) -> String {
    let body = serde_json::json!({"ts": ts, "principal": principal, "event": event, "detail": detail}).to_string();
    chain_hash(prev, &body)
}

/// Vérification incrémentale de la chaîne d'audit, ligne par ligne dans l'ordre des numéros.
#[derive(Default)]
pub(crate) struct ChainVerifier {
    last: Option<String>,
    n: usize,
}

/// Une ligne d'audit telle que lue en base, pour la vérification.
pub(crate) struct ChainRow<'a> {
    pub seq: i64,
    pub ts: i64,
    pub principal: &'a str,
    pub event: &'a str,
    pub detail: &'a serde_json::Value,
    pub prev: &'a str,
    pub hash: &'a str,
}

impl ChainVerifier {
    /// Une entrée de plus ; erreur à la première rupture (prédécesseur ou hash faux).
    pub(crate) fn push(&mut self, r: ChainRow<'_>) -> R<()> {
        let expected_prev = self.last.as_deref().unwrap_or("genesis");
        if r.prev != expected_prev || chain_entry(r.prev, r.ts, r.principal, r.event, r.detail) != r.hash {
            return Err(format!("chaîne d'audit rompue à l'entrée {}", r.seq));
        }
        self.last = Some(r.hash.to_string());
        self.n += 1;
        Ok(())
    }
    pub(crate) fn count(&self) -> usize {
        self.n
    }
}

/// Un jeton d'enrôlement tel que lu en base.
pub(crate) struct JoinRow {
    pub secret_hash: String,
    pub expires: i64,
    pub auto_approve: bool,
    pub used: bool,
    pub group: Option<String>,
}

/// Issue d'un enrôlement accepté.
pub(crate) struct EnrollPlan {
    /// `approved` ou `pending`.
    pub status: &'static str,
    /// Groupe d'arrivée.
    pub group: String,
    /// Écrire le placement (le groupe vient du jeton et rien n'était déclaré).
    pub place: bool,
}

/// Décision d'enrôlement (code de sécurité, partagé par les deux moteurs). Empêche :
/// - la réutilisation d'un jeton, un jeton expiré, un mauvais secret ;
/// - qu'un jeton émis pour un groupe (peut-être `danger`) détourne un raidlet que l'inventaire
///   place ailleurs : jeton et placement divergents = refus, sans rien consommer (fail-closed : on
///   ne devine pas quelle politique d'écriture s'applique).
///
/// Groupe : celui du jeton, sinon le placement déclaré (`placed`, `None` = `default`), sinon
/// `default`. L'existence du groupe est vérifiée ensuite par le moteur, dans la même transaction.
pub(crate) fn enroll_decide(t: &JoinRow, secret_hash: &str, placed: Option<&str>, now: i64) -> R<EnrollPlan> {
    if t.used {
        return Err("jeton déjà utilisé".into());
    }
    if t.expires <= now {
        return Err("jeton expiré".into());
    }
    if t.secret_hash != secret_hash {
        return Err("secret invalide".into());
    }
    let group = match (&t.group, placed) {
        (Some(tg), Some(p)) if tg != p => {
            return Err(format!("conflit de groupe : le jeton désigne « {tg} », l'inventaire place ce raidlet dans « {p} »"));
        }
        (Some(tg), _) => tg.clone(),
        (None, Some(p)) => p.to_string(),
        (None, None) => "default".to_string(),
    };
    let place = t.group.is_some() && placed.is_none() && group != "default";
    Ok(EnrollPlan { status: if t.auto_approve { "approved" } else { "pending" }, group, place })
}

/// Portée d'une politique : `group:<g>` ou `raidlet:<r>`.
pub(crate) enum Scope<'a> {
    Group(&'a str),
    Raidlet(&'a str),
}

impl<'a> Scope<'a> {
    pub(crate) fn parse(s: &'a str) -> R<Scope<'a>> {
        match s.split_once(':') {
            Some(("group", g)) => Ok(Scope::Group(g)),
            Some(("raidlet", r)) => Ok(Scope::Raidlet(r)),
            _ => Err(format!("portée de politique invalide : {s} (group:<g> ou raidlet:<r>)")),
        }
    }
}

/// Ce qu'il faut savoir pour résoudre la politique d'un raidlet.
pub(crate) struct PolicyInputs {
    /// Son groupe (`default` s'il n'est placé nulle part).
    pub group: String,
    /// Surcharge du raidlet.
    pub raidlet: Option<String>,
    /// Politique de son groupe.
    pub group_policy: Option<String>,
}

/// Le moteur : lectures et écritures seulement, les règles sont dans [`Store`] et les fonctions
/// ci-dessus. Chaque méthode qui écrit plusieurs lignes le fait dans UNE transaction.
pub(crate) trait Backend: Send + Sync {
    /// `sqlite` ou `postgres`.
    fn kind(&self) -> &'static str;
    /// Utilisateur et son premier jeton (étiquette `initial`).
    fn user_insert(&self, name: &str, role: Role, token: &NewToken) -> R<()>;
    /// Jeton de plus ; refuse un utilisateur inconnu et au-delà de [`MAX_TOKENS_PER_USER`].
    fn token_insert(&self, user: &str, label: &str, token: &NewToken) -> R<()>;
    /// Remplace le jeton `old_id` de `user` (même étiquette).
    fn token_replace(&self, user: &str, old_id: &str, token: &NewToken) -> R<()>;
    fn token_revoke(&self, user: &str, id: &str) -> R<bool>;
    fn token_revoke_others(&self, user: &str, keep: &str) -> R<usize>;
    fn tokens(&self, user: &str) -> R<Vec<(String, String, i64)>>;
    /// (nom, rôle, id du jeton).
    fn user_by_token_hash(&self, hash: &str) -> R<Option<(String, String, String)>>;
    fn users(&self) -> R<Vec<(String, String)>>;
    #[allow(clippy::too_many_arguments)]
    fn join_put(&self, name: &str, secret_hash: &str, expires: i64, auto_approve: bool, group: Option<&str>, by: &str) -> R<()>;
    fn enroll(&self, name: &str, secret_hash: &str, pubkey: &str) -> R<(&'static str, String)>;
    fn raidlet(&self, name: &str) -> R<Option<RaidletRow>>;
    fn raidlet_status(&self, name: &str, status: &str) -> R<bool>;
    /// Remplace la clé publique `old` d'un raidlet par `new` (mise à niveau hybride, ADR 0029) ;
    /// faux si la clé enregistrée n'est plus `old`.
    fn raidlet_key_upgrade(&self, name: &str, old: &str, new: &str) -> R<bool>;
    fn raidlet_seen(&self, name: &str) -> R<()>;
    fn raidlets(&self) -> R<Vec<RaidletRow>>;
    fn audit(&self, principal: &str, event: &str, detail: &serde_json::Value) -> R<String>;
    fn audit_list(&self, limit: i64) -> R<Vec<AuditRow>>;
    fn audit_feed(&self, kinds: &[&str], limit: i64) -> R<Vec<AuditRow>>;
    fn audit_verify(&self) -> R<usize>;
    fn mission_output_put(&self, o: &MissionOutput) -> R<()>;
    fn mission_output(&self, mission: &str) -> R<Option<MissionOutput>>;
    fn proposal_add(&self, p: &Proposal) -> R<()>;
    fn proposal(&self, id: &str) -> R<Option<Proposal>>;
    fn proposals(&self, status: Option<&str>, limit: i64) -> R<Vec<Proposal>>;
    fn proposal_transition(&self, id: &str, from: &str, to: &str, by: Option<&str>, note: Option<&str>) -> R<bool>;
    fn proposal_finish(&self, id: &str, status: &str, result: &serde_json::Value) -> R<()>;
    fn proposals_expire(&self) -> R<usize>;
    /// Place un raidlet ; faux (rien n'est écrit) si le groupe n'existe pas.
    fn raidlet_group_set(&self, name: &str, group: &str, by: &str) -> R<bool>;
    fn raidlet_group(&self, name: &str) -> R<String>;
    fn group_exists(&self, name: &str) -> R<bool>;
    fn group_create(&self, name: &str, description: &str, by: &str) -> R<bool>;
    fn group_describe(&self, name: &str, description: &str) -> R<bool>;
    /// Supprime un groupe vide et sa politique (`default` est protégé par l'appelant).
    fn group_delete(&self, name: &str) -> R<GroupDelete>;
    fn groups(&self) -> R<Vec<GroupRow>>;
    fn policy_set(&self, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()>;
    fn policies(&self) -> R<Vec<(String, String, String, i64)>>;
    fn policy_inputs(&self, raidlet: &str) -> R<PolicyInputs>;
    fn inventory_export(&self) -> R<Inventory>;
    fn inventory_apply(&self, inv: &Inventory, prune: bool, dry_run: bool, by: &str) -> R<Vec<Change>>;
    /// SQL brut, pour les cas d'attaque des tests (« même en SQL direct, refusé »).
    #[cfg(test)]
    fn raw_execute(&self, sql: &str) -> R<u64>;
}

/// Le stockage.
pub struct Store {
    b: Box<dyn Backend>,
    /// Réplication S3 de la base SQLite (ADR 0026), si configurée.
    replica: Option<replica::Replicator>,
}

/// Ce que fait la réplication quand un autre serveur a pris la main sur le préfixe.
pub type OnFenced = Box<dyn Fn(&str) + Send>;

impl Store {
    /// Ouvre (et crée ou migre si besoin) une base SQLite en clair, sans réplication.
    pub fn open(path: &Path) -> R<Store> {
        Ok(Store { b: Box::new(sqlite::SqliteBackend::open(path)?), replica: None })
    }

    /// Ouvre le stockage décrit par la section `[storage]` (absente : SQLite dans `data_dir`).
    /// PostgreSQL : la base doit être joignable et son schéma exactement celui de ce binaire.
    /// SQLite répliqué : la base est restaurée depuis S3 si besoin, puis expédiée en continu ;
    /// si un autre serveur prend la main sur le préfixe, le processus s'arrête (fail-closed).
    pub fn open_configured(storage: Option<&StorageSection>, data_dir: &Path) -> R<Store> {
        Self::open_with(
            storage,
            data_dir,
            true,
            Box::new(|e: &str| {
                eprintln!("✗ {e} : arrêt du serveur");
                std::process::exit(75);
            }),
        )
    }

    /// Comme [`Store::open_configured`] ; `replicate` faux : base locale seulement (commandes
    /// hors ligne : migrate, encrypt).
    pub fn open_with(storage: Option<&StorageSection>, data_dir: &Path, replicate: bool, on_fenced: OnFenced) -> R<Store> {
        match storage.map(|s| s.validate()).transpose()? {
            None => Store::open(&data_dir.join("raidee.db")),
            Some(crate::state::BackendKind::Sqlite) => {
                let s = storage.ok_or("[storage] absent")?;
                Self::open_sqlite(s, &data_dir.join("raidee.db"), replicate, on_fenced)
            }
            Some(crate::state::BackendKind::Postgres) => {
                let s = storage.ok_or("[storage] absent")?;
                Ok(Store { b: Box::new(pg::PgBackend::open(pg_conn::Connector::from_section(s)?)?), replica: None })
            }
        }
    }

    fn open_sqlite(s: &StorageSection, path: &Path, replicate: bool, on_fenced: OnFenced) -> R<Store> {
        let key = s.encryption.as_ref().map(crypt::DbKey::load).transpose()?;
        let rep = match (&s.replica, replicate) {
            (Some(r), true) => {
                let key = key.as_ref().ok_or("[storage.replica] exige [storage.encryption]")?;
                let s3 = s3::S3::new(r)?;
                let (start, seq) = replica::prepare(&s3, path, key)?;
                Some((r, s3, start, seq))
            }
            _ => None,
        };
        let conn = crypt::open(path, key.as_ref())?;
        if rep.is_some() {
            // le serveur possède les points de contrôle : la base ne bouge pas pendant une génération
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;").map_err(|e| e.to_string())?;
        }
        let b = sqlite::SqliteBackend::from_connection(conn)?;
        let replica = match (rep, key.as_ref()) {
            (Some((r, s3, start, seq)), Some(key)) => {
                Some(replica::Replicator::start(s3, b.shared(), path, key, r, &start, seq, on_fenced)?)
            }
            _ => None,
        };
        Ok(Store { b: Box::new(b), replica })
    }

    /// État de la réplication S3 (`None` : pas de réplication).
    pub fn replica_status(&self) -> Option<replica::Status> {
        self.replica.as_ref().map(|r| r.status())
    }

    /// Arrêt propre : expédie la fin du journal (réplication). Sans réplication : rien.
    pub fn shutdown(&self) -> R<()> {
        match &self.replica {
            Some(r) => r.shutdown(),
            None => Ok(()),
        }
    }

    /// Le moteur : `sqlite` ou `postgres`.
    pub fn kind(&self) -> &'static str {
        self.b.kind()
    }

    /// Crée un utilisateur et son premier jeton (étiquette `initial`) ; renvoie le jeton, affiché
    /// une seule fois : seul son hash est gardé.
    pub fn user_add(&self, name: &str, role: Role) -> R<String> {
        // noms simples : `:` est réservé aux décideurs non humains (`policy:danger`), qu'un
        // utilisateur ne doit pas pouvoir usurper dans l'audit ou une approbation
        if !valid_name(name) {
            return Err("nom d'utilisateur invalide (1 à 64 caractères parmi a-z A-Z 0-9 - _ .)".into());
        }
        let t = NewToken::generate();
        self.b.user_insert(name, role, &t)?;
        Ok(t.token)
    }

    /// Nouveau jeton pour un utilisateur existant, en plus des autres ; renvoie (id, jeton).
    /// Refusé au-delà de [`MAX_TOKENS_PER_USER`] : un jeton volé ne doit pas pouvoir en semer
    /// sans limite pour survivre à sa révocation.
    pub fn token_create(&self, user: &str, label: &str) -> R<(String, String)> {
        if !valid_name(label) {
            return Err("étiquette invalide (1 à 64 caractères parmi a-z A-Z 0-9 - _ .)".into());
        }
        let t = NewToken::generate();
        self.b.token_insert(user, label, &t)?;
        Ok((t.id, t.token))
    }

    /// Remplace un jeton de `user` par un nouveau, même étiquette, en une transaction : l'ancien
    /// cesse de valoir au moment où le nouveau existe. Renvoie (nouvel id, jeton).
    pub fn token_rotate(&self, user: &str, id: &str) -> R<(String, String)> {
        let t = NewToken::generate();
        self.b.token_replace(user, id, &t)?;
        Ok((t.id, t.token))
    }

    /// Révoque un jeton de `user` ; `false` s'il n'existe pas (ou appartient à un autre).
    pub fn token_revoke(&self, user: &str, id: &str) -> R<bool> {
        self.b.token_revoke(user, id)
    }

    /// Révoque tous les jetons de `user` sauf `keep` ; renvoie le nombre révoqué.
    pub fn token_revoke_others(&self, user: &str, keep: &str) -> R<usize> {
        self.b.token_revoke_others(user, keep)
    }

    /// Jetons de `user` (jamais leur valeur ni leur hash) : (id, étiquette, création).
    pub fn tokens(&self, user: &str) -> R<Vec<(String, String, i64)>> {
        self.b.tokens(user)
    }

    /// Utilisateur d'un jeton : (nom, rôle, id du jeton). Un rôle illisible en base : inconnu.
    pub fn user_by_token(&self, token: &str) -> R<Option<(String, Role, String)>> {
        let row = self.b.user_by_token_hash(&sha256_hex(token.as_bytes()))?;
        Ok(row.and_then(|(n, r, id)| Role::parse(&r).map(|r| (n, r, id))))
    }

    /// Liste des utilisateurs.
    pub fn users(&self) -> R<Vec<(String, String)>> {
        self.b.users()
    }

    /// Crée (ou remplace) un jeton d'enrôlement ; renvoie le secret.
    /// `group` : groupe où le raidlet atterrira (doit exister) ; `None` : son placement déclaré,
    /// sinon `default`.
    pub fn join_create(&self, name: &str, ttl_s: i64, auto_approve: bool, group: Option<&str>, by: &str) -> R<(String, i64)> {
        let secret = random_b64(32);
        let exp = now() + ttl_s;
        self.b.join_put(name, &sha256_hex(secret.as_bytes()), exp, auto_approve, group, by)?;
        Ok((secret, exp))
    }

    /// Enrôle un raidlet avec un jeton, en UNE transaction : jeton (usage unique, expiration,
    /// secret), groupe d'arrivée, enregistrement (voir [`enroll_decide`]). Renvoie (statut, groupe).
    pub fn enroll(&self, name: &str, secret: &str, pubkey: &str) -> R<(&'static str, String)> {
        self.b.enroll(name, &sha256_hex(secret.as_bytes()), pubkey)
    }

    /// Un raidlet enrôlé.
    pub fn raidlet(&self, name: &str) -> R<Option<RaidletRow>> {
        self.b.raidlet(name)
    }

    /// Change le statut ; renvoie faux si inconnu.
    pub fn raidlet_status(&self, name: &str, status: &str) -> R<bool> {
        self.b.raidlet_status(name, status)
    }

    /// Mise à niveau hybride de la clé d'un raidlet (ADR 0029) : seulement si la clé enregistrée
    /// est encore `old` (l'appelant a vérifié l'identité Ed25519 commune et la preuve).
    pub fn raidlet_key_upgrade(&self, name: &str, old: &str, new: &str) -> R<bool> {
        self.b.raidlet_key_upgrade(name, old, new)
    }

    /// Note une connexion.
    pub fn raidlet_seen(&self, name: &str) -> R<()> {
        self.b.raidlet_seen(name)
    }

    /// Tous les raidlets.
    pub fn raidlets(&self) -> R<Vec<RaidletRow>> {
        self.b.raidlets()
    }

    /// Ajoute une entrée d'audit chaînée ; renvoie son hash.
    pub fn audit(&self, principal: &str, event: &str, detail: serde_json::Value) -> R<String> {
        self.b.audit(principal, event, &detail)
    }

    /// Dernières entrées d'audit.
    pub fn audit_list(&self, limit: i64) -> R<Vec<AuditRow>> {
        self.b.audit_list(limit)
    }

    /// Dernières entrées d'audit dont l'événement figure dans `kinds`, de la plus ancienne à la
    /// plus récente. La liste est fermée par l'appelant : un type absent n'est jamais renvoyé.
    pub fn audit_feed(&self, kinds: &[&str], limit: i64) -> R<Vec<AuditRow>> {
        self.b.audit_feed(kinds, limit)
    }

    /// Enregistre la sortie d'une mission (une seule fois : ni remplacement ni retouche).
    pub fn mission_output_put(&self, o: &MissionOutput) -> R<()> {
        self.b.mission_output_put(o)
    }

    /// Sortie enregistrée d'une mission.
    pub fn mission_output(&self, mission: &str) -> R<Option<MissionOutput>> {
        self.b.mission_output(mission)
    }

    /// Vérifie toute la chaîne ; renvoie le nombre d'entrées, ou la première rupture.
    pub fn audit_verify(&self) -> R<usize> {
        self.b.audit_verify()
    }

    /// Enregistre une proposition (état `pending`).
    pub fn proposal_add(&self, p: &Proposal) -> R<()> {
        // le hash approuvé est celui du script : un appelant incohérent est refusé, pas corrigé
        if p.script_sha256 != sha256_hex(p.script.as_bytes()) {
            return Err("proposition : script_sha256 ne correspond pas au script".into());
        }
        self.b.proposal_add(p)
    }

    /// Une proposition (expire au passage celles dont le délai est dépassé).
    pub fn proposal(&self, id: &str) -> R<Option<Proposal>> {
        self.b.proposals_expire()?;
        self.b.proposal(id)
    }

    /// Les propositions, les plus récentes d'abord, filtrées par état si demandé.
    pub fn proposals(&self, status: Option<&str>, limit: i64) -> R<Vec<Proposal>> {
        self.b.proposals_expire()?;
        self.b.proposals(status, limit)
    }

    /// Transition d'état ATOMIQUE : ne réussit que si l'état courant est `from` (et, pour quitter
    /// `pending`, si la proposition n'a pas expiré). Deux approbations concurrentes : une seule gagne.
    pub fn proposal_transition(&self, id: &str, from: &str, to: &str, by: Option<&str>, note: Option<&str>) -> R<bool> {
        self.b.proposal_transition(id, from, to, by, note)
    }

    /// Enregistre le résultat et l'état final (`done` / `failed`) d'une proposition en cours.
    pub fn proposal_finish(&self, id: &str, status: &str, result: &serde_json::Value) -> R<()> {
        self.b.proposal_finish(id, status, result)
    }

    /// Place un raidlet (enrôlé ou pas encore) dans un groupe existant. `default` efface le
    /// placement. Renvoie faux si le groupe n'existe pas (rien n'est écrit).
    pub fn raidlet_group_set(&self, name: &str, group: &str, by: &str) -> R<bool> {
        self.b.raidlet_group_set(name, group, by)
    }

    /// Groupe d'un raidlet (`default` s'il n'est placé nulle part).
    pub fn raidlet_group(&self, name: &str) -> R<String> {
        self.b.raidlet_group(name)
    }

    /// Le groupe existe-t-il ?
    pub fn group_exists(&self, name: &str) -> R<bool> {
        self.b.group_exists(name)
    }

    /// Crée un groupe ; faux s'il existe déjà.
    pub fn group_create(&self, name: &str, description: &str, by: &str) -> R<bool> {
        self.b.group_create(name, description, by)
    }

    /// Change la description d'un groupe ; faux s'il n'existe pas.
    pub fn group_describe(&self, name: &str, description: &str) -> R<bool> {
        self.b.group_describe(name, description)
    }

    /// Supprime un groupe vide, et sa politique. `default` ne se supprime pas.
    pub fn group_delete(&self, name: &str) -> R<GroupDelete> {
        if name == "default" {
            return Ok(GroupDelete::Protected);
        }
        self.b.group_delete(name)
    }

    /// Les groupes, leur politique explicite et leurs membres (placés, enrôlés ou non ; les
    /// raidlets enrôlés sans placement sont dans `default`).
    pub fn groups(&self) -> R<Vec<GroupRow>> {
        self.b.groups()
    }

    /// Fixe la politique d'application d'une portée (`group:<g>` ou `raidlet:<r>`) ; `None` l'efface.
    pub fn policy_set(&self, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()> {
        self.b.policy_set(scope, apply, by)
    }

    /// Toutes les politiques explicites : (portée, mode, auteur, date).
    pub fn policies(&self) -> R<Vec<(String, String, String, i64)>> {
        self.b.policies()
    }

    /// Politique effective d'un raidlet et d'où elle vient : raidlet > groupe > défaut (`human`).
    /// Une valeur illisible en base vaut `off` (fail-closed).
    pub fn apply_mode(&self, raidlet: &str) -> R<(ApplyMode, String)> {
        let p = self.b.policy_inputs(raidlet)?;
        for (v, scope) in [(p.raidlet, format!("raidlet:{raidlet}")), (p.group_policy, format!("group:{}", p.group))] {
            if let Some(v) = v {
                return Ok((ApplyMode::parse(&v).unwrap_or(ApplyMode::Off), scope));
            }
        }
        Ok((ApplyMode::Human, "défaut".into()))
    }

    /// L'état actuel sous forme d'inventaire (ADR 0021).
    pub fn inventory_export(&self) -> R<Inventory> {
        self.b.inventory_export()
    }

    /// Applique un inventaire, tout ou rien, audit compris dans la même transaction ; `dry_run` :
    /// simule seulement (rien n'est écrit). Renvoie les changements.
    pub fn inventory_apply(&self, inv: &Inventory, prune: bool, dry_run: bool, by: &str) -> R<Vec<Change>> {
        self.b.inventory_apply(inv, prune, dry_run, by)
    }

    #[cfg(test)]
    pub(crate) fn raw_execute(&self, sql: &str) -> R<u64> {
        self.b.raw_execute(sql)
    }
}

#[cfg(test)]
mod rule_tests {
    use super::*;

    fn join(group: Option<&str>) -> JoinRow {
        JoinRow { secret_hash: "h".into(), expires: now() + 60, auto_approve: false, used: false, group: group.map(str::to_string) }
    }

    #[test]
    fn enroll_decision_is_fail_closed() {
        assert!(enroll_decide(&join(None), "faux", None, now()).is_err(), "mauvais secret");
        assert!(enroll_decide(&JoinRow { used: true, ..join(None) }, "h", None, now()).is_err(), "déjà utilisé");
        assert!(enroll_decide(&JoinRow { expires: now() - 1, ..join(None) }, "h", None, now()).is_err(), "expiré");
        assert!(enroll_decide(&join(Some("dev")), "h", Some("prod"), now()).is_err(), "jeton et inventaire divergents");
        let p = enroll_decide(&join(Some("dev")), "h", None, now()).expect("ok");
        assert_eq!((p.status, p.group.as_str(), p.place), ("pending", "dev", true));
        let p = enroll_decide(&join(None), "h", Some("prod"), now()).expect("ok");
        assert_eq!((p.group.as_str(), p.place), ("prod", false));
        let p = enroll_decide(&join(None), "h", None, now()).expect("ok");
        assert_eq!((p.group.as_str(), p.place), ("default", false));
    }

    #[test]
    fn chain_verifier_detects_breaks() {
        let d = serde_json::json!({"k": 1});
        let h1 = chain_entry("genesis", 1, "a", "x", &d);
        let h2 = chain_entry(&h1, 2, "b", "y", &d);
        let mut v = ChainVerifier::default();
        v.push(ChainRow { seq: 1, ts: 1, principal: "a", event: "x", detail: &d, prev: "genesis", hash: &h1 }).expect("1");
        v.push(ChainRow { seq: 2, ts: 2, principal: "b", event: "y", detail: &d, prev: &h1, hash: &h2 }).expect("2");
        assert_eq!(v.count(), 2);
        let mut v = ChainVerifier::default();
        assert!(
            v.push(ChainRow {
                seq: 1,
                ts: 1,
                principal: "a",
                event: "x",
                detail: &serde_json::json!({"k": 2}),
                prev: "genesis",
                hash: &h1
            })
            .is_err(),
            "détail retouché"
        );
        let mut v = ChainVerifier::default();
        assert!(
            v.push(ChainRow { seq: 2, ts: 2, principal: "b", event: "y", detail: &d, prev: &h1, hash: &h2 }).is_err(),
            "première entrée retirée"
        );
    }
}

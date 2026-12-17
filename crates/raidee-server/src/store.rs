//! Stockage du serveur (SQLite) : utilisateurs, jetons d'enrôlement, raidlets, audit chaîné.
//!
//! Aucun identifiant vers la prod ici (I11) : seulement des hash de jetons et des clés publiques.

use raidee_trust::{chain_hash, random_b64, sha256_hex};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;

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

const PCOLS: &str = "id, target, raidlet, script, script_sha256, reason, risk, rollback, timeout_s, proposed_by, created, expires, status, decided_by, decided_at, note, result";

/// Nom d'utilisateur, de groupe : 1 à 64 caractères `[A-Za-z0-9._-]`.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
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

/// Insère un nouveau jeton ; renvoie (id, jeton). Seul le hash du jeton est stocké.
fn insert_token(db: &Connection, user: &str, label: &str) -> R<(String, String)> {
    let token = format!("raidee_{}", random_b64(32));
    let id = format!("tk-{}", hex_id());
    db.execute(
        "INSERT INTO user_tokens (id, user, label, token_hash, created) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, user, label, sha256_hex(token.as_bytes()), now()],
    )
    .map_err(e)?;
    Ok((id, token))
}

/// Identifiant public court d'un jeton (12 chiffres hexadécimaux).
fn hex_id() -> String {
    sha256_hex(random_b64(16).as_bytes())[..12].to_string()
}

fn row_proposal(r: &rusqlite::Row<'_>) -> rusqlite::Result<Proposal> {
    Ok(Proposal {
        id: r.get(0)?,
        target: r.get(1)?,
        raidlet: r.get(2)?,
        script: r.get(3)?,
        script_sha256: r.get(4)?,
        reason: r.get(5)?,
        risk: r.get(6)?,
        rollback: r.get(7)?,
        timeout_s: r.get(8)?,
        proposed_by: r.get(9)?,
        created: r.get(10)?,
        expires: r.get(11)?,
        status: r.get(12)?,
        decided_by: r.get(13)?,
        decided_at: r.get(14)?,
        note: r.get(15)?,
        result: r.get::<_, Option<String>>(16)?.and_then(|s| serde_json::from_str(&s).ok()),
    })
}

/// Le stockage.
pub struct Store {
    db: Mutex<Connection>,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

type R<T> = Result<T, String>;
fn e(x: rusqlite::Error) -> String {
    format!("base : {x}")
}

impl Store {
    /// Ouvre (et crée si besoin) la base.
    pub fn open(path: &Path) -> R<Store> {
        let db = Connection::open(path).map_err(e)?;
        // migration : la table s'appelait `raidilets` avant le renommage (ADR 0009)
        let count =
            |n: &str| db.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1", [n], |r| r.get::<_, i64>(0));
        if count("raidilets").map_err(e)? == 1 {
            if count("raidlets").map_err(e)? == 1 {
                let n: i64 = db.query_row("SELECT count(*) FROM raidlets", [], |r| r.get(0)).map_err(e)?;
                if n == 0 {
                    db.execute_batch("DROP TABLE raidlets;").map_err(e)?;
                }
            }
            db.execute_batch("ALTER TABLE raidilets RENAME TO raidlets;").map_err(e)?;
        }
        // clés étrangères coupées le temps des migrations : la reconstruction de `users` (plus bas)
        // supprime l'ancienne table, ce qui effacerait en cascade les jetons qu'on vient d'y migrer
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=OFF;
             CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, role TEXT NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS user_tokens (id TEXT PRIMARY KEY, user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
               label TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS join_tokens (name TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires INTEGER NOT NULL, auto_approve INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS raidlets (name TEXT PRIMARY KEY, pubkey TEXT NOT NULL, status TEXT NOT NULL, enrolled INTEGER NOT NULL, last_seen INTEGER);
             CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, principal TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS proposals (id TEXT PRIMARY KEY, target TEXT NOT NULL, raidlet TEXT NOT NULL, script TEXT NOT NULL,
               script_sha256 TEXT NOT NULL, reason TEXT NOT NULL, risk TEXT NOT NULL, rollback TEXT NOT NULL, timeout_s INTEGER NOT NULL,
               proposed_by TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL,
               decided_by TEXT, decided_at INTEGER, note TEXT, result TEXT);
             CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit en ajout seul'); END;
             CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit en ajout seul'); END;",
        )
        .map_err(e)?;
        // groupes (environnements) : colonne ajoutée après coup sur les bases existantes
        let has_grp: i64 =
            db.query_row("SELECT count(*) FROM pragma_table_info('raidlets') WHERE name = 'grp'", [], |r| r.get(0)).map_err(e)?;
        if has_grp == 0 {
            db.execute_batch("ALTER TABLE raidlets ADD COLUMN grp TEXT NOT NULL DEFAULT 'default';").map_err(e)?;
        }
        db.execute_batch("CREATE TABLE IF NOT EXISTS policies (scope TEXT PRIMARY KEY, apply TEXT NOT NULL, updated_by TEXT NOT NULL, updated INTEGER NOT NULL);")
            .map_err(e)?;
        // plusieurs jetons par utilisateur (ADR 0018) : l'unique `users.token_hash` des bases
        // existantes devient le jeton « initial », puis la colonne disparaît. Tout ou rien.
        let has_token_col: i64 =
            db.query_row("SELECT count(*) FROM pragma_table_info('users') WHERE name = 'token_hash'", [], |r| r.get(0)).map_err(e)?;
        if has_token_col == 1 {
            db.execute_batch(
                "BEGIN;
                 INSERT INTO user_tokens (id, user, label, token_hash, created)
                   SELECT 'tk-' || lower(hex(randomblob(6))), name, 'initial', token_hash, created FROM users;
                 CREATE TABLE users_new (name TEXT PRIMARY KEY, role TEXT NOT NULL, created INTEGER NOT NULL);
                 INSERT INTO users_new (name, role, created) SELECT name, role, created FROM users;
                 DROP TABLE users;
                 ALTER TABLE users_new RENAME TO users;
                 COMMIT;",
            )
            .map_err(e)?;
        }
        // sorties des missions (ADR 0019) : le texte que le raidlet a renvoyé, déjà caviardé à la
        // source ; l'audit garde son sha256, ce qui rend toute retouche ultérieure détectable
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS mission_outputs (mission TEXT PRIMARY KEY, principal TEXT NOT NULL, target TEXT NOT NULL,
               raidlet TEXT NOT NULL, exit INTEGER NOT NULL, stdout TEXT NOT NULL, stderr TEXT NOT NULL, truncated INTEGER NOT NULL,
               redactions INTEGER NOT NULL, duration_ms INTEGER NOT NULL, raidlet_audit TEXT NOT NULL, created INTEGER NOT NULL);
             CREATE TRIGGER IF NOT EXISTS mission_outputs_no_update BEFORE UPDATE ON mission_outputs BEGIN SELECT RAISE(ABORT, 'sorties en ajout seul'); END;
             CREATE TRIGGER IF NOT EXISTS mission_outputs_no_delete BEFORE DELETE ON mission_outputs BEGIN SELECT RAISE(ABORT, 'sorties en ajout seul'); END;",
        )
        .map_err(e)?;
        db.execute_batch("PRAGMA foreign_keys=ON;").map_err(e)?;
        Ok(Store { db: Mutex::new(db) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Crée un utilisateur et son premier jeton (étiquette `initial`) ; renvoie le jeton, affiché
    /// une seule fois : seul son hash est gardé.
    pub fn user_add(&self, name: &str, role: Role) -> R<String> {
        // noms simples : `:` est réservé aux décideurs non humains (`policy:danger`), qu'un
        // utilisateur ne doit pas pouvoir usurper dans l'audit ou une approbation
        if !valid_name(name) {
            return Err("nom d'utilisateur invalide (1 à 64 caractères parmi a-z A-Z 0-9 - _ .)".into());
        }
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        tx.execute("INSERT INTO users (name, role, created) VALUES (?1, ?2, ?3)", params![name, role.as_str(), now()]).map_err(e)?;
        let (_, token) = insert_token(&tx, name, "initial")?;
        tx.commit().map_err(e)?;
        Ok(token)
    }

    /// Nouveau jeton pour un utilisateur existant, en plus des autres ; renvoie (id, jeton).
    /// Refusé au-delà de [`MAX_TOKENS_PER_USER`] : un jeton volé ne doit pas pouvoir en semer
    /// sans limite pour survivre à sa révocation.
    pub fn token_create(&self, user: &str, label: &str) -> R<(String, String)> {
        if !valid_name(label) {
            return Err("étiquette invalide (1 à 64 caractères parmi a-z A-Z 0-9 - _ .)".into());
        }
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        let exists: i64 = tx.query_row("SELECT count(*) FROM users WHERE name = ?1", [user], |r| r.get(0)).map_err(e)?;
        if exists == 0 {
            return Err(format!("utilisateur inconnu : {user}"));
        }
        let n: i64 = tx.query_row("SELECT count(*) FROM user_tokens WHERE user = ?1", [user], |r| r.get(0)).map_err(e)?;
        if n >= MAX_TOKENS_PER_USER {
            return Err(format!("{user} a déjà {n} jetons (maximum {MAX_TOKENS_PER_USER}) : révoquez-en un"));
        }
        let created = insert_token(&tx, user, label)?;
        tx.commit().map_err(e)?;
        Ok(created)
    }

    /// Remplace un jeton de `user` par un nouveau, même étiquette, en une transaction : l'ancien
    /// cesse de valoir au moment où le nouveau existe. Renvoie (nouvel id, jeton).
    pub fn token_rotate(&self, user: &str, id: &str) -> R<(String, String)> {
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        // filtré par utilisateur : l'id d'un jeton d'autrui ne donne aucune prise
        let label: Option<String> = tx
            .query_row("SELECT label FROM user_tokens WHERE id = ?1 AND user = ?2", params![id, user], |r| r.get(0))
            .optional()
            .map_err(e)?;
        let label = label.ok_or_else(|| format!("jeton inconnu : {id}"))?;
        tx.execute("DELETE FROM user_tokens WHERE id = ?1 AND user = ?2", params![id, user]).map_err(e)?;
        let created = insert_token(&tx, user, &label)?;
        tx.commit().map_err(e)?;
        Ok(created)
    }

    /// Révoque un jeton de `user` ; `false` s'il n'existe pas (ou appartient à un autre).
    pub fn token_revoke(&self, user: &str, id: &str) -> R<bool> {
        let n = self.db().execute("DELETE FROM user_tokens WHERE id = ?1 AND user = ?2", params![id, user]).map_err(e)?;
        Ok(n == 1)
    }

    /// Révoque tous les jetons de `user` sauf `keep` ; renvoie le nombre révoqué.
    pub fn token_revoke_others(&self, user: &str, keep: &str) -> R<usize> {
        self.db().execute("DELETE FROM user_tokens WHERE user = ?1 AND id != ?2", params![user, keep]).map_err(e)
    }

    /// Jetons de `user` (jamais leur valeur ni leur hash) : (id, étiquette, création).
    pub fn tokens(&self, user: &str) -> R<Vec<(String, String, i64)>> {
        let db = self.db();
        let mut st = db.prepare("SELECT id, label, created FROM user_tokens WHERE user = ?1 ORDER BY created, id").map_err(e)?;
        let rows = st.query_map([user], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    /// Utilisateur d'un jeton : (nom, rôle, id du jeton).
    pub fn user_by_token(&self, token: &str) -> R<Option<(String, Role, String)>> {
        let row: Option<(String, String, String)> = self
            .db()
            .query_row(
                "SELECT u.name, u.role, t.id FROM user_tokens t JOIN users u ON u.name = t.user WHERE t.token_hash = ?1",
                params![sha256_hex(token.as_bytes())],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(e)?;
        Ok(row.and_then(|(n, r, id)| Role::parse(&r).map(|r| (n, r, id))))
    }

    /// Liste des utilisateurs.
    pub fn users(&self) -> R<Vec<(String, String)>> {
        let db = self.db();
        let mut st = db.prepare("SELECT name, role FROM users ORDER BY name").map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    /// Crée (ou remplace) un jeton d'enrôlement ; renvoie le secret.
    pub fn join_create(&self, name: &str, ttl_s: i64, auto_approve: bool, by: &str) -> R<(String, i64)> {
        let secret = random_b64(32);
        let exp = now() + ttl_s;
        self.db()
            .execute(
                "INSERT OR REPLACE INTO join_tokens (name, secret_hash, expires, auto_approve, used, created_by) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                params![name, sha256_hex(secret.as_bytes()), exp, auto_approve as i64, by],
            )
            .map_err(e)?;
        Ok((secret, exp))
    }

    /// Consomme un jeton (usage unique) ; renvoie `auto_approve`.
    pub fn join_consume(&self, name: &str, secret: &str) -> R<bool> {
        let db = self.db();
        let row: Option<(String, i64, i64, i64)> = db
            .query_row("SELECT secret_hash, expires, auto_approve, used FROM join_tokens WHERE name=?1", params![name], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()
            .map_err(e)?;
        let (hash, exp, auto, used) = row.ok_or("aucun jeton pour ce nom")?;
        if used != 0 {
            return Err("jeton déjà utilisé".into());
        }
        if exp <= now() {
            return Err("jeton expiré".into());
        }
        if hash != sha256_hex(secret.as_bytes()) {
            return Err("secret invalide".into());
        }
        db.execute("UPDATE join_tokens SET used=1 WHERE name=?1", params![name]).map_err(e)?;
        Ok(auto != 0)
    }

    /// Un raidlet enrôlé.
    pub fn raidlet(&self, name: &str) -> R<Option<RaidletRow>> {
        self.db()
            .query_row("SELECT name, pubkey, status, last_seen, grp FROM raidlets WHERE name=?1", params![name], |r| {
                Ok(RaidletRow { name: r.get(0)?, pubkey: r.get(1)?, status: r.get(2)?, last_seen: r.get(3)?, group: r.get(4)? })
            })
            .optional()
            .map_err(e)
    }

    /// Enregistre ou remplace un raidlet.
    pub fn raidlet_put(&self, name: &str, pubkey: &str, status: &str) -> R<()> {
        self.db()
            .execute(
                "INSERT OR REPLACE INTO raidlets (name, pubkey, status, enrolled, last_seen) VALUES (?1, ?2, ?3, ?4, NULL)",
                params![name, pubkey, status, now()],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Change le statut ; renvoie faux si inconnu.
    pub fn raidlet_status(&self, name: &str, status: &str) -> R<bool> {
        Ok(self.db().execute("UPDATE raidlets SET status=?2 WHERE name=?1", params![name, status]).map_err(e)? > 0)
    }

    /// Note une connexion.
    pub fn raidlet_seen(&self, name: &str) -> R<()> {
        self.db().execute("UPDATE raidlets SET last_seen=?2 WHERE name=?1", params![name, now()]).map_err(e)?;
        Ok(())
    }

    /// Tous les raidlets.
    pub fn raidlets(&self) -> R<Vec<RaidletRow>> {
        let db = self.db();
        let mut st = db.prepare("SELECT name, pubkey, status, last_seen, grp FROM raidlets ORDER BY name").map_err(e)?;
        let rows = st
            .query_map([], |r| {
                Ok(RaidletRow { name: r.get(0)?, pubkey: r.get(1)?, status: r.get(2)?, last_seen: r.get(3)?, group: r.get(4)? })
            })
            .map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    /// Ajoute une entrée d'audit chaînée ; renvoie son hash.
    pub fn audit(&self, principal: &str, event: &str, detail: serde_json::Value) -> R<String> {
        let db = self.db();
        let prev: String = db
            .query_row("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1", [], |r| r.get(0))
            .optional()
            .map_err(e)?
            .unwrap_or_else(|| "genesis".into());
        let ts = now();
        let body = serde_json::json!({"ts": ts, "principal": principal, "event": event, "detail": detail}).to_string();
        let hash = chain_hash(&prev, &body);
        db.execute(
            "INSERT INTO audit (ts, principal, event, detail, prev, hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts, principal, event, detail.to_string(), prev, hash],
        )
        .map_err(e)?;
        Ok(hash)
    }

    /// Dernières entrées d'audit.
    pub fn audit_list(&self, limit: i64) -> R<Vec<AuditRow>> {
        let db = self.db();
        let mut st = db.prepare("SELECT seq, ts, principal, event, detail, hash FROM audit ORDER BY seq DESC LIMIT ?1").map_err(e)?;
        let rows = st
            .query_map(params![limit], |r| {
                let d: String = r.get(4)?;
                Ok(AuditRow {
                    seq: r.get(0)?,
                    ts: r.get(1)?,
                    principal: r.get(2)?,
                    event: r.get(3)?,
                    detail: serde_json::from_str(&d).unwrap_or_default(),
                    hash: r.get(5)?,
                })
            })
            .map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    /// Dernières entrées d'audit dont l'événement figure dans `kinds`, de la plus ancienne à la
    /// plus récente. La liste est fermée par l'appelant : un type absent n'est jamais renvoyé.
    pub fn audit_feed(&self, kinds: &[&str], limit: i64) -> R<Vec<AuditRow>> {
        let db = self.db();
        let marks = vec!["?"; kinds.len()].join(",");
        let sql = format!(
            "SELECT seq, ts, principal, event, detail, hash FROM
               (SELECT * FROM audit WHERE event IN ({marks}) ORDER BY seq DESC LIMIT ?)
             ORDER BY seq"
        );
        let mut st = db.prepare(&sql).map_err(e)?;
        let mut args: Vec<&dyn rusqlite::ToSql> = kinds.iter().map(|k| k as &dyn rusqlite::ToSql).collect();
        args.push(&limit);
        let rows = st
            .query_map(args.as_slice(), |r| {
                let d: String = r.get(4)?;
                Ok(AuditRow {
                    seq: r.get(0)?,
                    ts: r.get(1)?,
                    principal: r.get(2)?,
                    event: r.get(3)?,
                    detail: serde_json::from_str(&d).unwrap_or_default(),
                    hash: r.get(5)?,
                })
            })
            .map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    /// Enregistre la sortie d'une mission (une seule fois : ni remplacement ni retouche).
    pub fn mission_output_put(&self, o: &MissionOutput) -> R<()> {
        self.db()
            .execute(
                "INSERT INTO mission_outputs (mission, principal, target, raidlet, exit, stdout, stderr, truncated, redactions, duration_ms, raidlet_audit, created)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    o.mission,
                    o.principal,
                    o.target,
                    o.raidlet,
                    o.exit,
                    o.stdout,
                    o.stderr,
                    o.truncated as i64,
                    o.redactions,
                    o.duration_ms as i64,
                    o.raidlet_audit,
                    now()
                ],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Sortie enregistrée d'une mission.
    pub fn mission_output(&self, mission: &str) -> R<Option<MissionOutput>> {
        self.db()
            .query_row(
                "SELECT mission, principal, target, raidlet, exit, stdout, stderr, truncated, redactions, duration_ms, raidlet_audit, created
                 FROM mission_outputs WHERE mission = ?1",
                [mission],
                |r| {
                    Ok(MissionOutput {
                        mission: r.get(0)?,
                        principal: r.get(1)?,
                        target: r.get(2)?,
                        raidlet: r.get(3)?,
                        exit: r.get(4)?,
                        stdout: r.get(5)?,
                        stderr: r.get(6)?,
                        truncated: r.get::<_, i64>(7)? != 0,
                        redactions: r.get(8)?,
                        duration_ms: r.get::<_, i64>(9)? as u64,
                        raidlet_audit: r.get(10)?,
                        created: r.get(11)?,
                    })
                },
            )
            .optional()
            .map_err(e)
    }

    /// Vérifie toute la chaîne ; renvoie le nombre d'entrées, ou la première rupture.
    pub fn audit_verify(&self) -> R<usize> {
        let db = self.db();
        let mut st = db.prepare("SELECT seq, ts, principal, event, detail, prev, hash FROM audit ORDER BY seq").map_err(e)?;
        let mut rows = st.query([]).map_err(e)?;
        let (mut last, mut n) = ("genesis".to_string(), 0usize);
        while let Some(r) = rows.next().map_err(e)? {
            let (seq, ts, principal, event, detail, prev, hash): (i64, i64, String, String, String, String, String) = (
                r.get(0).map_err(e)?,
                r.get(1).map_err(e)?,
                r.get(2).map_err(e)?,
                r.get(3).map_err(e)?,
                r.get(4).map_err(e)?,
                r.get(5).map_err(e)?,
                r.get(6).map_err(e)?,
            );
            let d: serde_json::Value = serde_json::from_str(&detail).unwrap_or_default();
            let body = serde_json::json!({"ts": ts, "principal": principal, "event": event, "detail": d}).to_string();
            if prev != last || chain_hash(&prev, &body) != hash {
                return Err(format!("chaîne d'audit rompue à l'entrée {seq}"));
            }
            last = hash;
            n += 1;
        }
        Ok(n)
    }

    /// Enregistre une proposition (état `pending`).
    pub fn proposal_add(&self, p: &Proposal) -> R<()> {
        self.db()
            .execute(
                "INSERT INTO proposals (id, target, raidlet, script, script_sha256, reason, risk, rollback, timeout_s, proposed_by, created, expires, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'pending')",
                params![p.id, p.target, p.raidlet, p.script, p.script_sha256, p.reason, p.risk, p.rollback, p.timeout_s, p.proposed_by, p.created, p.expires],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Une proposition (expire au passage celles dont le délai est dépassé).
    pub fn proposal(&self, id: &str) -> R<Option<Proposal>> {
        self.proposals_expire()?;
        let db = self.db();
        db.query_row(&format!("SELECT {PCOLS} FROM proposals WHERE id = ?1"), [id], row_proposal).optional().map_err(e)
    }

    /// Les propositions, les plus récentes d'abord, filtrées par état si demandé.
    pub fn proposals(&self, status: Option<&str>, limit: i64) -> R<Vec<Proposal>> {
        self.proposals_expire()?;
        let db = self.db();
        let mut st = db
            .prepare(&format!("SELECT {PCOLS} FROM proposals WHERE (?1 IS NULL OR status = ?1) ORDER BY created DESC LIMIT ?2"))
            .map_err(e)?;
        let rows = st.query_map(params![status, limit], row_proposal).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    /// Transition d'état ATOMIQUE : ne réussit que si l'état courant est `from` (et, pour quitter
    /// `pending`, si la proposition n'a pas expiré). Deux approbations concurrentes : une seule gagne.
    pub fn proposal_transition(&self, id: &str, from: &str, to: &str, by: Option<&str>, note: Option<&str>) -> R<bool> {
        let n = self
            .db()
            .execute(
                "UPDATE proposals SET status = ?3, decided_by = COALESCE(?4, decided_by), decided_at = COALESCE(?5, decided_at), note = COALESCE(?6, note)
                 WHERE id = ?1 AND status = ?2 AND (?2 != 'pending' OR expires > ?7)",
                params![id, from, to, by, by.map(|_| now()), note, now()],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    /// Enregistre le résultat et l'état final (`done` / `failed`) d'une proposition en cours.
    pub fn proposal_finish(&self, id: &str, status: &str, result: &serde_json::Value) -> R<()> {
        self.db()
            .execute(
                "UPDATE proposals SET status = ?2, result = ?3 WHERE id = ?1 AND status = 'running'",
                params![id, status, result.to_string()],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Passe en `expired` les propositions en attente dont le délai est dépassé.
    pub fn proposals_expire(&self) -> R<usize> {
        self.db().execute("UPDATE proposals SET status = 'expired' WHERE status = 'pending' AND expires <= ?1", [now()]).map_err(e)
    }

    /// Range un raidlet dans un groupe (environnement).
    pub fn raidlet_group_set(&self, name: &str, group: &str) -> R<bool> {
        Ok(self.db().execute("UPDATE raidlets SET grp = ?2 WHERE name = ?1", params![name, group]).map_err(e)? == 1)
    }

    /// Groupe d'un raidlet (`default` s'il est inconnu).
    pub fn raidlet_group(&self, name: &str) -> R<String> {
        Ok(self
            .db()
            .query_row("SELECT grp FROM raidlets WHERE name = ?1", [name], |r| r.get::<_, String>(0))
            .optional()
            .map_err(e)?
            .unwrap_or_else(|| "default".into()))
    }

    /// Fixe la politique d'application d'une portée (`group:<g>` ou `raidlet:<r>`) ; `None` l'efface.
    pub fn policy_set(&self, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()> {
        let db = self.db();
        match apply {
            Some(m) => db
                .execute(
                    "INSERT INTO policies (scope, apply, updated_by, updated) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(scope) DO UPDATE SET apply = ?2, updated_by = ?3, updated = ?4",
                    params![scope, m.as_str(), by, now()],
                )
                .map_err(e)?,
            None => db.execute("DELETE FROM policies WHERE scope = ?1", [scope]).map_err(e)?,
        };
        Ok(())
    }

    /// Toutes les politiques explicites : (portée, mode, auteur, date).
    pub fn policies(&self) -> R<Vec<(String, String, String, i64)>> {
        let db = self.db();
        let mut st = db.prepare("SELECT scope, apply, updated_by, updated FROM policies ORDER BY scope").map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    /// Politique effective d'un raidlet et d'où elle vient : raidlet > groupe > défaut (`human`).
    /// Une valeur illisible en base vaut `off` (fail-closed).
    pub fn apply_mode(&self, raidlet: &str) -> R<(ApplyMode, String)> {
        let group = self.raidlet_group(raidlet)?;
        let db = self.db();
        for scope in [format!("raidlet:{raidlet}"), format!("group:{group}")] {
            let v: Option<String> =
                db.query_row("SELECT apply FROM policies WHERE scope = ?1", [&scope], |r| r.get(0)).optional().map_err(e)?;
            if let Some(v) = v {
                return Ok((ApplyMode::parse(&v).unwrap_or(ApplyMode::Off), scope));
            }
        }
        Ok((ApplyMode::Human, "défaut".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(Path::new(":memory:")).expect("open")
    }

    #[test]
    fn tokens_are_hashed_and_resolvable() {
        let s = store();
        let t = s.user_add("alice", Role::Admin).expect("add");
        let (name, role, _) = s.user_by_token(&t).expect("q").expect("connu");
        assert_eq!((name.as_str(), role), ("alice", Role::Admin));
        assert_eq!(s.user_by_token("raidee_faux").expect("q"), None);
        // le jeton n'est stocké que haché
        let stored: i64 = s.db().query_row("SELECT count(*) FROM user_tokens WHERE token_hash = ?1", [&t], |r| r.get(0)).expect("q");
        assert_eq!(stored, 0);
    }

    // ── plusieurs jetons par utilisateur (ADR 0018) : ce qui doit marcher, ce qui est refusé ──

    #[test]
    fn several_tokens_each_valid_and_revocable_alone() {
        let s = store();
        let t1 = s.user_add("alice", Role::Operator).expect("add");
        let (id2, t2) = s.token_create("alice", "laptop").expect("create");
        assert!(s.user_by_token(&t1).expect("q").is_some());
        assert!(s.user_by_token(&t2).expect("q").is_some());
        assert_eq!(s.tokens("alice").expect("ls").len(), 2);
        assert!(s.token_revoke("alice", &id2).expect("revoke"));
        assert_eq!(s.user_by_token(&t2).expect("q"), None, "jeton révoqué : refusé aussitôt");
        assert!(s.user_by_token(&t1).expect("q").is_some(), "les autres jetons restent valides");
        assert!(!s.token_revoke("alice", &id2).expect("revoke"), "révoquer deux fois : sans effet");
    }

    #[test]
    fn rotation_replaces_the_token_atomically() {
        let s = store();
        let t1 = s.user_add("alice", Role::Operator).expect("add");
        let (_, _, id1) = s.user_by_token(&t1).expect("q").expect("connu");
        let (id2, t2) = s.token_rotate("alice", &id1).expect("rotate");
        assert_ne!(id1, id2);
        assert_eq!(s.user_by_token(&t1).expect("q"), None, "l'ancien jeton ne vaut plus rien");
        assert!(s.user_by_token(&t2).expect("q").is_some());
        let list = s.tokens("alice").expect("ls");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].1, "initial", "même étiquette");
        assert!(s.token_rotate("alice", &id1).is_err(), "rejouer la rotation d'un jeton déjà remplacé : refusé");
    }

    #[test]
    fn tokens_of_another_user_are_out_of_reach() {
        let s = store();
        let ta = s.user_add("alice", Role::Admin).expect("add");
        let tb = s.user_add("bob", Role::Viewer).expect("add");
        let (_, _, ida) = s.user_by_token(&ta).expect("q").expect("connu");
        // bob connaît l'id d'un jeton d'alice : ni rotation ni révocation, et rien ne change
        assert!(s.token_rotate("bob", &ida).is_err());
        assert!(!s.token_revoke("bob", &ida).expect("revoke"));
        assert!(s.user_by_token(&ta).expect("q").is_some());
        assert!(s.tokens("bob").expect("ls").iter().all(|(id, _, _)| id != &ida), "la liste ne montre que ses propres jetons");
        assert!(s.user_by_token(&tb).expect("q").is_some());
    }

    #[test]
    fn token_count_and_labels_are_bounded() {
        let s = store();
        s.user_add("alice", Role::Viewer).expect("add");
        for i in 1..MAX_TOKENS_PER_USER {
            s.token_create("alice", &format!("t{i}")).expect("create");
        }
        assert!(s.token_create("alice", "de-trop").is_err(), "au-delà du maximum : refusé");
        assert_eq!(s.tokens("alice").expect("ls").len() as i64, MAX_TOKENS_PER_USER);
        s.user_add("bob", Role::Viewer).expect("add");
        // étiquettes affichées dans l'audit et les tableaux : pas de saut de ligne ni de contrôle
        for bad in ["", "a\nb", "a b", "x\u{1b}[31m", &"y".repeat(65)] {
            assert!(s.token_create("bob", bad).is_err(), "étiquette {bad:?} refusée");
        }
        assert!(s.token_create("nobody", "x").is_err(), "utilisateur inconnu : refusé");
    }

    // ── traçabilité (ADR 0019) ──

    fn output(id: &str) -> MissionOutput {
        MissionOutput {
            mission: id.into(),
            principal: "alice".into(),
            target: "srv1".into(),
            raidlet: "r1".into(),
            exit: 0,
            stdout: "ok\n".into(),
            stderr: String::new(),
            truncated: false,
            redactions: 1,
            duration_ms: 12,
            raidlet_audit: "h".into(),
            created: 0,
        }
    }

    #[test]
    fn mission_outputs_are_kept_once_and_never_altered() {
        let s = store();
        s.mission_output_put(&output("m-1")).expect("put");
        let got = s.mission_output("m-1").expect("get").expect("présente");
        assert_eq!((got.stdout.as_str(), got.principal.as_str(), got.redactions), ("ok\n", "alice", 1));
        assert!(s.mission_output_put(&output("m-1")).is_err(), "une deuxième sortie pour la même mission : refusée");
        assert!(s.db().execute("UPDATE mission_outputs SET stdout = 'falsifié'", []).is_err(), "retouche : refusée");
        assert!(s.db().execute("DELETE FROM mission_outputs", []).is_err(), "effacement : refusé");
        assert_eq!(s.mission_output("m-1").expect("get").expect("présente").stdout, "ok\n");
        assert_eq!(s.mission_output("m-inconnue").expect("get"), None);
    }

    #[test]
    fn feed_history_only_returns_listed_kinds_in_order() {
        let s = store();
        s.audit("alice", "mission.sent", serde_json::json!({"mission": "m-1"})).expect("a");
        s.audit("admin", "user.added", serde_json::json!({"name": "bob"})).expect("a");
        s.audit("alice", "token.created", serde_json::json!({"id": "tk-1"})).expect("a");
        s.audit("alice", "mission.result", serde_json::json!({"mission": "m-1"})).expect("a");
        s.audit("bob", "access.denied", serde_json::json!({"action": "users"})).expect("a");
        let kinds = ["mission.sent", "mission.result"];
        let rows = s.audit_feed(&kinds, 10).expect("feed");
        let events: Vec<&str> = rows.iter().map(|r| r.event.as_str()).collect();
        assert_eq!(events, ["mission.sent", "mission.result"], "les autres types ne sortent jamais");
        let last = s.audit_feed(&kinds, 1).expect("feed");
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].event, "mission.result", "limite : les plus récents");
        assert!(s.audit_feed(&["mission.sent') OR 1=1 --"], 10).expect("feed").is_empty(), "type piégé : aucune ligne");
    }

    #[test]
    fn single_token_databases_are_migrated() {
        let dir = std::env::temp_dir().join(format!("raidee-store-mig-{}", random_b64(6)));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("raidee.db");
        let token = "raidee_ancien-jeton";
        {
            let db = Connection::open(&path).expect("open");
            db.execute_batch("CREATE TABLE users (name TEXT PRIMARY KEY, role TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL);")
                .expect("old schema");
            db.execute("INSERT INTO users VALUES ('alice', 'admin', ?1, 1)", [sha256_hex(token.as_bytes())]).expect("insert");
        }
        let s = Store::open(&path).expect("migrate");
        let (name, role, _) = s.user_by_token(token).expect("q").expect("ancien jeton toujours valide");
        assert_eq!((name.as_str(), role), ("alice", Role::Admin));
        assert_eq!(s.tokens("alice").expect("ls")[0].1, "initial");
        let col: i64 =
            s.db().query_row("SELECT count(*) FROM pragma_table_info('users') WHERE name = 'token_hash'", [], |r| r.get(0)).expect("q");
        assert_eq!(col, 0, "colonne retirée");
        drop(s);
        let s = Store::open(&path).expect("réouverture : migration idempotente");
        assert_eq!(s.tokens("alice").expect("ls").len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn join_token_is_single_use() {
        let s = store();
        let (secret, _) = s.join_create("srv1", 3600, true, "admin").expect("create");
        assert!(s.join_consume("srv1", "mauvais").is_err());
        assert!(s.join_consume("srv1", &secret).expect("consume"));
        assert!(s.join_consume("srv1", &secret).is_err(), "réutilisation");
    }

    #[test]
    fn audit_chain_verifies_and_is_append_only() {
        let s = store();
        s.audit("a", "x", serde_json::json!({"k": 1})).expect("a");
        s.audit("b", "y", serde_json::json!({})).expect("b");
        assert_eq!(s.audit_verify().expect("verify"), 2);
        assert!(s.db().execute("DELETE FROM audit", []).is_err());
        assert!(s.db().execute("UPDATE audit SET event='z'", []).is_err());
    }

    fn prop(id: &str, expires_in: i64) -> Proposal {
        Proposal {
            id: id.into(),
            target: "n1".into(),
            raidlet: "r1".into(),
            script: "true".into(),
            script_sha256: sha256_hex(b"true"),
            reason: "test".into(),
            risk: String::new(),
            rollback: String::new(),
            timeout_s: 10,
            proposed_by: "claude".into(),
            created: now(),
            expires: now() + expires_in,
            status: "pending".into(),
            decided_by: None,
            decided_at: None,
            note: None,
            result: None,
        }
    }

    #[test]
    fn proposal_transitions_are_atomic() {
        let s = store();
        s.proposal_add(&prop("p-1", 3600)).expect("add");
        // une seule approbation gagne ; on ne repasse pas par « pending »
        assert!(s.proposal_transition("p-1", "pending", "approved", Some("alice"), None).expect("t"));
        assert!(!s.proposal_transition("p-1", "pending", "approved", Some("alice"), None).expect("t"));
        assert!(!s.proposal_transition("p-1", "pending", "rejected", Some("alice"), None).expect("t"));
        // une seule exécution
        assert!(s.proposal_transition("p-1", "approved", "running", None, None).expect("t"));
        assert!(!s.proposal_transition("p-1", "approved", "running", None, None).expect("t"));
        s.proposal_finish("p-1", "done", &serde_json::json!({"exit": 0})).expect("finish");
        let p = s.proposal("p-1").expect("get").expect("some");
        assert_eq!((p.status.as_str(), p.decided_by.as_deref()), ("done", Some("alice")));
    }

    #[test]
    fn expired_proposals_cannot_be_approved() {
        let s = store();
        s.proposal_add(&prop("p-2", -1)).expect("add");
        assert!(!s.proposal_transition("p-2", "pending", "approved", Some("alice"), None).expect("t"));
        assert_eq!(s.proposal("p-2").expect("get").expect("some").status, "expired");
    }

    #[test]
    fn apply_policy_resolution() {
        let s = store();
        s.raidlet_put("r1", "pk", "approved").expect("put");
        // défaut : humain
        assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Human);
        s.raidlet_group_set("r1", "dev").expect("grp");
        s.policy_set("group:dev", Some(ApplyMode::Danger), "admin").expect("set");
        assert_eq!(s.apply_mode("r1").expect("m"), (ApplyMode::Danger, "group:dev".into()));
        // le raidlet l'emporte sur son groupe
        s.policy_set("raidlet:r1", Some(ApplyMode::Off), "admin").expect("set");
        assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Off);
        s.policy_set("raidlet:r1", None, "admin").expect("clear");
        assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Danger);
        // une valeur illisible en base vaut « off » (fail-closed)
        s.db().execute("UPDATE policies SET apply = 'yolo' WHERE scope = 'group:dev'", []).expect("corrupt");
        assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Off);
    }

    #[test]
    fn user_names_cannot_impersonate_a_policy() {
        let s = store();
        assert!(s.user_add("policy:danger", Role::Approver).is_err());
        assert!(s.user_add("", Role::Viewer).is_err());
        assert!(s.user_add("alice", Role::Admin).is_ok());
    }
}

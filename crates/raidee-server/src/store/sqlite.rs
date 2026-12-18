//! Moteur SQLite : `<data_dir>/raidee.db`. Défaut (une machine, les tests, le banc).
//!
//! Le schéma est créé et migré à l'ouverture (bases des versions précédentes comprises). Une seule
//! connexion, derrière un verrou : les écritures sont sérialisées.

use super::{
    ApplyMode, AuditRow, Backend, ChainRow, ChainVerifier, GroupDelete, GroupMember, GroupRow, JoinRow, MissionOutput, NewToken,
    PolicyInputs, Proposal, R, RaidletRow, Role, chain_entry, enroll_decide, now,
};
use crate::inventory::{Change, InvTx, Inventory};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::{Arc, Mutex};

fn e(x: rusqlite::Error) -> String {
    format!("base : {x}")
}

/// Un raidlet et son groupe (placement, `default` à défaut).
const RAIDLET_SELECT: &str = "SELECT r.name, r.pubkey, r.status, r.last_seen, COALESCE(p.grp, 'default') FROM raidlets r LEFT JOIN placements p ON p.raidlet = r.name";

const PCOLS: &str = "id, target, raidlet, script, script_sha256, reason, risk, rollback, timeout_s, proposed_by, created, expires, status, decided_by, decided_at, note, result";

fn group_exists(db: &Connection, name: &str) -> R<bool> {
    Ok(db.query_row("SELECT count(*) FROM groups WHERE name = ?1", [name], |r| r.get::<_, i64>(0)).map_err(e)? == 1)
}

/// Écrit un placement ; `default` est l'absence de placement.
fn set_placement(db: &Connection, raidlet: &str, group: &str, by: &str) -> R<()> {
    if group == "default" {
        db.execute("DELETE FROM placements WHERE raidlet = ?1", [raidlet]).map_err(e)?;
    } else {
        db.execute(
            "INSERT INTO placements (raidlet, grp, updated_by, updated) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(raidlet) DO UPDATE SET grp = ?2, updated_by = ?3, updated = ?4",
            params![raidlet, group, by, now()],
        )
        .map_err(e)?;
    }
    Ok(())
}

/// Écrit (ou efface, `None`) la politique d'une portée.
fn set_policy(db: &Connection, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()> {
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

fn policy_of(db: &Connection, scope: &str) -> R<Option<String>> {
    db.query_row("SELECT apply FROM policies WHERE scope = ?1", [scope], |r| r.get(0)).optional().map_err(e)
}

fn placement_of(db: &Connection, raidlet: &str) -> R<Option<String>> {
    db.query_row("SELECT grp FROM placements WHERE raidlet = ?1", [raidlet], |r| r.get(0)).optional().map_err(e)
}

/// Ajoute une entrée à la chaîne d'audit, sur la connexion (ou la transaction) donnée : une
/// écriture et son audit sont ainsi validées ensemble, ou pas du tout.
fn audit_on(db: &Connection, principal: &str, event: &str, detail: &serde_json::Value) -> R<String> {
    let prev: String = db
        .query_row("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1", [], |r| r.get(0))
        .optional()
        .map_err(e)?
        .unwrap_or_else(|| "genesis".into());
    let ts = now();
    let hash = chain_entry(&prev, ts, principal, event, detail);
    db.execute(
        "INSERT INTO audit (ts, principal, event, detail, prev, hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ts, principal, event, detail.to_string(), prev, hash],
    )
    .map_err(e)?;
    Ok(hash)
}

/// Insère un jeton (son hash seulement).
fn insert_token(db: &Connection, user: &str, label: &str, t: &NewToken) -> R<()> {
    db.execute(
        "INSERT INTO user_tokens (id, user, label, token_hash, created) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![t.id, user, label, t.hash, now()],
    )
    .map_err(e)?;
    Ok(())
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

fn row_audit(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRow> {
    let d: String = r.get(4)?;
    Ok(AuditRow {
        seq: r.get(0)?,
        ts: r.get(1)?,
        principal: r.get(2)?,
        event: r.get(3)?,
        detail: serde_json::from_str(&d).unwrap_or_default(),
        hash: r.get(5)?,
    })
}

fn row_raidlet(r: &rusqlite::Row<'_>) -> rusqlite::Result<RaidletRow> {
    Ok(RaidletRow { name: r.get(0)?, pubkey: r.get(1)?, status: r.get(2)?, last_seen: r.get(3)?, group: r.get(4)? })
}

/// Une transaction vue par l'inventaire (ADR 0021).
struct SqliteTx<'a>(&'a Connection);

impl InvTx for SqliteTx<'_> {
    fn group_description(&mut self, name: &str) -> R<Option<String>> {
        self.0.query_row("SELECT description FROM groups WHERE name = ?1", [name], |r| r.get(0)).optional().map_err(e)
    }
    fn group_insert(&mut self, name: &str, description: &str, by: &str) -> R<()> {
        self.0
            .execute(
                "INSERT INTO groups (name, description, created_by, created) VALUES (?1, ?2, ?3, ?4)",
                params![name, description, by, now()],
            )
            .map_err(e)?;
        Ok(())
    }
    fn group_set_description(&mut self, name: &str, description: &str) -> R<()> {
        self.0.execute("UPDATE groups SET description = ?2 WHERE name = ?1", params![name, description]).map_err(e)?;
        Ok(())
    }
    fn group_exists(&mut self, name: &str) -> R<bool> {
        group_exists(self.0, name)
    }
    fn group_delete(&mut self, name: &str) -> R<()> {
        self.0.execute("DELETE FROM groups WHERE name = ?1", [name]).map_err(e)?;
        Ok(())
    }
    fn groups(&mut self) -> R<Vec<(String, String, Option<String>)>> {
        let mut st = self
            .0
            .prepare(
                "SELECT g.name, g.description, p.apply FROM groups g LEFT JOIN policies p ON p.scope = 'group:' || g.name ORDER BY g.name",
            )
            .map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }
    fn policy(&mut self, scope: &str) -> R<Option<String>> {
        policy_of(self.0, scope)
    }
    fn set_policy(&mut self, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()> {
        set_policy(self.0, scope, apply, by)
    }
    fn placement(&mut self, raidlet: &str) -> R<Option<String>> {
        placement_of(self.0, raidlet)
    }
    fn set_placement(&mut self, raidlet: &str, group: &str, by: &str) -> R<()> {
        set_placement(self.0, raidlet, group, by)
    }
    fn declared_raidlets(&mut self) -> R<Vec<String>> {
        let mut st = self
            .0
            .prepare("SELECT raidlet FROM placements UNION SELECT substr(scope, 9) FROM policies WHERE scope LIKE 'raidlet:%' ORDER BY 1")
            .map_err(e)?;
        let rows = st.query_map([], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }
    fn listed_raidlets(&mut self) -> R<Vec<(String, String, Option<String>)>> {
        let mut st = self
            .0
            .prepare(
                "SELECT n.name, COALESCE(pl.grp, 'default'), po.apply FROM
                   (SELECT name FROM raidlets UNION SELECT raidlet FROM placements
                    UNION SELECT substr(scope, 9) FROM policies WHERE scope LIKE 'raidlet:%') n
                 LEFT JOIN placements pl ON pl.raidlet = n.name
                 LEFT JOIN policies po ON po.scope = 'raidlet:' || n.name
                 ORDER BY n.name",
            )
            .map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }
    fn audit(&mut self, principal: &str, event: &str, detail: &serde_json::Value) -> R<String> {
        audit_on(self.0, principal, event, detail)
    }
}

/// Le moteur SQLite.
pub(crate) struct SqliteBackend {
    /// Partagée avec le thread de réplication (ADR 0026), qui lit le journal sous ce verrou.
    db: Arc<Mutex<Connection>>,
}

impl SqliteBackend {
    /// Ouvre (et crée ou migre si besoin) une base en clair.
    pub(crate) fn open(path: &Path) -> R<SqliteBackend> {
        Self::from_connection(super::crypt::open(path, None)?)
    }

    /// La connexion partagée (réplication).
    pub(crate) fn shared(&self) -> Arc<Mutex<Connection>> {
        self.db.clone()
    }

    /// Crée ou migre le schéma sur une connexion déjà ouverte (et clée si la base est chiffrée).
    pub(crate) fn from_connection(db: Connection) -> R<SqliteBackend> {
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
        db.execute_batch("CREATE TABLE IF NOT EXISTS policies (scope TEXT PRIMARY KEY, apply TEXT NOT NULL, updated_by TEXT NOT NULL, updated INTEGER NOT NULL);")
            .map_err(e)?;
        // groupes de premier rang (ADR 0021) : un groupe existe avant ses membres, et le placement
        // d'un raidlet existe avant son enrôlement (inventaire déclaratif). La clé étrangère
        // empêche de supprimer un groupe qui a encore des membres. `default` existe toujours.
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS groups (name TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS placements (raidlet TEXT PRIMARY KEY, grp TEXT NOT NULL REFERENCES groups(name) ON DELETE RESTRICT,
               updated_by TEXT NOT NULL, updated INTEGER NOT NULL);
             INSERT OR IGNORE INTO groups (name, description, created_by, created) VALUES ('default', 'Default pool', 'system', strftime('%s','now'));",
        )
        .map_err(e)?;
        // anciennes bases : le groupe était une colonne de `raidlets` (remise à `default` à chaque
        // ré-enrôlement). Il devient un placement ; groupes implicites (colonne, politiques)
        // créés. Tout ou rien.
        let has_grp: i64 =
            db.query_row("SELECT count(*) FROM pragma_table_info('raidlets') WHERE name = 'grp'", [], |r| r.get(0)).map_err(e)?;
        if has_grp == 1 {
            db.execute_batch(
                "BEGIN;
                 INSERT OR IGNORE INTO groups (name, description, created_by, created)
                   SELECT DISTINCT grp, '', 'migration', strftime('%s','now') FROM raidlets;
                 INSERT OR IGNORE INTO groups (name, description, created_by, created)
                   SELECT substr(scope, 7), '', 'migration', updated FROM policies WHERE scope LIKE 'group:%';
                 INSERT OR IGNORE INTO placements (raidlet, grp, updated_by, updated)
                   SELECT name, grp, 'migration', strftime('%s','now') FROM raidlets WHERE grp <> 'default';
                 ALTER TABLE raidlets DROP COLUMN grp;
                 COMMIT;",
            )
            .map_err(e)?;
        }
        // jeton d'enrôlement lié à un groupe : le raidlet atterrit là où l'admin l'a décidé
        let has_join_grp: i64 =
            db.query_row("SELECT count(*) FROM pragma_table_info('join_tokens') WHERE name = 'grp'", [], |r| r.get(0)).map_err(e)?;
        if has_join_grp == 0 {
            db.execute_batch("ALTER TABLE join_tokens ADD COLUMN grp TEXT;").map_err(e)?;
        }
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
        Ok(SqliteBackend { db: Arc::new(Mutex::new(db)) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Backend for SqliteBackend {
    fn kind(&self) -> &'static str {
        "sqlite"
    }

    fn user_insert(&self, name: &str, role: Role, token: &NewToken) -> R<()> {
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        tx.execute("INSERT INTO users (name, role, created) VALUES (?1, ?2, ?3)", params![name, role.as_str(), now()]).map_err(e)?;
        insert_token(&tx, name, "initial", token)?;
        tx.commit().map_err(e)
    }

    fn token_insert(&self, user: &str, label: &str, token: &NewToken) -> R<()> {
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        let exists: i64 = tx.query_row("SELECT count(*) FROM users WHERE name = ?1", [user], |r| r.get(0)).map_err(e)?;
        if exists == 0 {
            return Err(format!("utilisateur inconnu : {user}"));
        }
        let n: i64 = tx.query_row("SELECT count(*) FROM user_tokens WHERE user = ?1", [user], |r| r.get(0)).map_err(e)?;
        if n >= super::MAX_TOKENS_PER_USER {
            return Err(format!("{user} a déjà {n} jetons (maximum {}) : révoquez-en un", super::MAX_TOKENS_PER_USER));
        }
        insert_token(&tx, user, label, token)?;
        tx.commit().map_err(e)
    }

    fn token_replace(&self, user: &str, old_id: &str, token: &NewToken) -> R<()> {
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        // filtré par utilisateur : l'id d'un jeton d'autrui ne donne aucune prise
        let label: Option<String> = tx
            .query_row("SELECT label FROM user_tokens WHERE id = ?1 AND user = ?2", params![old_id, user], |r| r.get(0))
            .optional()
            .map_err(e)?;
        let label = label.ok_or_else(|| format!("jeton inconnu : {old_id}"))?;
        tx.execute("DELETE FROM user_tokens WHERE id = ?1 AND user = ?2", params![old_id, user]).map_err(e)?;
        insert_token(&tx, user, &label, token)?;
        tx.commit().map_err(e)
    }

    fn token_revoke(&self, user: &str, id: &str) -> R<bool> {
        let n = self.db().execute("DELETE FROM user_tokens WHERE id = ?1 AND user = ?2", params![id, user]).map_err(e)?;
        Ok(n == 1)
    }

    fn token_revoke_others(&self, user: &str, keep: &str) -> R<usize> {
        self.db().execute("DELETE FROM user_tokens WHERE user = ?1 AND id != ?2", params![user, keep]).map_err(e)
    }

    fn tokens(&self, user: &str) -> R<Vec<(String, String, i64)>> {
        let db = self.db();
        let mut st = db.prepare("SELECT id, label, created FROM user_tokens WHERE user = ?1 ORDER BY created, id").map_err(e)?;
        let rows = st.query_map([user], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    fn user_by_token_hash(&self, hash: &str) -> R<Option<(String, String, String)>> {
        self.db()
            .query_row(
                "SELECT u.name, u.role, t.id FROM user_tokens t JOIN users u ON u.name = t.user WHERE t.token_hash = ?1",
                params![hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(e)
    }

    fn users(&self) -> R<Vec<(String, String)>> {
        let db = self.db();
        let mut st = db.prepare("SELECT name, role FROM users ORDER BY name").map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    fn join_put(&self, name: &str, secret_hash: &str, expires: i64, auto_approve: bool, group: Option<&str>, by: &str) -> R<()> {
        self.db()
            .execute(
                "INSERT OR REPLACE INTO join_tokens (name, secret_hash, expires, auto_approve, used, created_by, grp) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
                params![name, secret_hash, expires, auto_approve as i64, by, group],
            )
            .map_err(e)?;
        Ok(())
    }

    fn enroll(&self, name: &str, secret_hash: &str, pubkey: &str) -> R<(&'static str, String)> {
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        let row: Option<(String, i64, i64, i64, String, Option<String>)> = tx
            .query_row(
                "SELECT secret_hash, expires, auto_approve, used, created_by, grp FROM join_tokens WHERE name=?1",
                params![name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(e)?;
        let (hash, exp, auto, used, token_by, token_grp) = row.ok_or("aucun jeton pour ce nom")?;
        let t = JoinRow { secret_hash: hash, expires: exp, auto_approve: auto != 0, used: used != 0, group: token_grp };
        let placed = placement_of(&tx, name)?;
        let plan = enroll_decide(&t, secret_hash, placed.as_deref(), now())?;
        if !group_exists(&tx, &plan.group)? {
            return Err(format!("groupe « {} » inconnu (supprimé depuis l'émission du jeton ?)", plan.group));
        }
        tx.execute("UPDATE join_tokens SET used=1 WHERE name=?1", params![name]).map_err(e)?;
        tx.execute(
            "INSERT OR REPLACE INTO raidlets (name, pubkey, status, enrolled, last_seen) VALUES (?1, ?2, ?3, ?4, NULL)",
            params![name, pubkey, plan.status, now()],
        )
        .map_err(e)?;
        if plan.place {
            tx.execute(
                "INSERT INTO placements (raidlet, grp, updated_by, updated) VALUES (?1, ?2, ?3, ?4)",
                params![name, plan.group, format!("join:{token_by}"), now()],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Ok((plan.status, plan.group))
    }

    fn raidlet(&self, name: &str) -> R<Option<RaidletRow>> {
        self.db().query_row(&format!("{RAIDLET_SELECT} WHERE r.name=?1"), params![name], row_raidlet).optional().map_err(e)
    }

    fn raidlet_status(&self, name: &str, status: &str) -> R<bool> {
        Ok(self.db().execute("UPDATE raidlets SET status=?2 WHERE name=?1", params![name, status]).map_err(e)? > 0)
    }

    fn raidlet_key_upgrade(&self, name: &str, old: &str, new: &str) -> R<bool> {
        Ok(self.db().execute("UPDATE raidlets SET pubkey=?3 WHERE name=?1 AND pubkey=?2", params![name, old, new]).map_err(e)? > 0)
    }

    fn raidlet_seen(&self, name: &str) -> R<()> {
        self.db().execute("UPDATE raidlets SET last_seen=?2 WHERE name=?1", params![name, now()]).map_err(e)?;
        Ok(())
    }

    fn raidlets(&self) -> R<Vec<RaidletRow>> {
        let db = self.db();
        let mut st = db.prepare(&format!("{RAIDLET_SELECT} ORDER BY r.name")).map_err(e)?;
        let rows = st.query_map([], row_raidlet).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    fn audit(&self, principal: &str, event: &str, detail: &serde_json::Value) -> R<String> {
        audit_on(&self.db(), principal, event, detail)
    }

    fn audit_list(&self, limit: i64) -> R<Vec<AuditRow>> {
        let db = self.db();
        let mut st = db.prepare("SELECT seq, ts, principal, event, detail, hash FROM audit ORDER BY seq DESC LIMIT ?1").map_err(e)?;
        let rows = st.query_map(params![limit], row_audit).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    fn audit_feed(&self, kinds: &[&str], limit: i64) -> R<Vec<AuditRow>> {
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
        let rows = st.query_map(args.as_slice(), row_audit).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    fn audit_verify(&self) -> R<usize> {
        let db = self.db();
        let mut st = db.prepare("SELECT seq, ts, principal, event, detail, prev, hash FROM audit ORDER BY seq").map_err(e)?;
        let mut rows = st.query([]).map_err(e)?;
        let mut v = ChainVerifier::default();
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
            v.push(ChainRow { seq, ts, principal: &principal, event: &event, detail: &d, prev: &prev, hash: &hash })?;
        }
        Ok(v.count())
    }

    fn mission_output_put(&self, o: &MissionOutput) -> R<()> {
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

    fn mission_output(&self, mission: &str) -> R<Option<MissionOutput>> {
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

    fn proposal_add(&self, p: &Proposal) -> R<()> {
        self.db()
            .execute(
                "INSERT INTO proposals (id, target, raidlet, script, script_sha256, reason, risk, rollback, timeout_s, proposed_by, created, expires, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'pending')",
                params![p.id, p.target, p.raidlet, p.script, p.script_sha256, p.reason, p.risk, p.rollback, p.timeout_s, p.proposed_by, p.created, p.expires],
            )
            .map_err(e)?;
        Ok(())
    }

    fn proposal(&self, id: &str) -> R<Option<Proposal>> {
        self.db().query_row(&format!("SELECT {PCOLS} FROM proposals WHERE id = ?1"), [id], row_proposal).optional().map_err(e)
    }

    fn proposals(&self, status: Option<&str>, limit: i64) -> R<Vec<Proposal>> {
        let db = self.db();
        let mut st = db
            .prepare(&format!("SELECT {PCOLS} FROM proposals WHERE (?1 IS NULL OR status = ?1) ORDER BY created DESC LIMIT ?2"))
            .map_err(e)?;
        let rows = st.query_map(params![status, limit], row_proposal).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn proposal_transition(&self, id: &str, from: &str, to: &str, by: Option<&str>, note: Option<&str>) -> R<bool> {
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

    fn proposal_finish(&self, id: &str, status: &str, result: &serde_json::Value) -> R<()> {
        self.db()
            .execute(
                "UPDATE proposals SET status = ?2, result = ?3 WHERE id = ?1 AND status = 'running'",
                params![id, status, result.to_string()],
            )
            .map_err(e)?;
        Ok(())
    }

    fn proposals_expire(&self) -> R<usize> {
        self.db().execute("UPDATE proposals SET status = 'expired' WHERE status = 'pending' AND expires <= ?1", [now()]).map_err(e)
    }

    fn raidlet_group_set(&self, name: &str, group: &str, by: &str) -> R<bool> {
        let db = self.db();
        if !group_exists(&db, group)? {
            return Ok(false);
        }
        set_placement(&db, name, group, by)?;
        Ok(true)
    }

    fn raidlet_group(&self, name: &str) -> R<String> {
        Ok(placement_of(&self.db(), name)?.unwrap_or_else(|| "default".into()))
    }

    fn group_exists(&self, name: &str) -> R<bool> {
        group_exists(&self.db(), name)
    }

    fn group_create(&self, name: &str, description: &str, by: &str) -> R<bool> {
        Ok(self
            .db()
            .execute(
                "INSERT OR IGNORE INTO groups (name, description, created_by, created) VALUES (?1, ?2, ?3, ?4)",
                params![name, description, by, now()],
            )
            .map_err(e)?
            == 1)
    }

    fn group_describe(&self, name: &str, description: &str) -> R<bool> {
        Ok(self.db().execute("UPDATE groups SET description = ?2 WHERE name = ?1", params![name, description]).map_err(e)? == 1)
    }

    fn group_delete(&self, name: &str) -> R<GroupDelete> {
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        let members: i64 = tx.query_row("SELECT count(*) FROM placements WHERE grp = ?1", [name], |r| r.get(0)).map_err(e)?;
        if members > 0 {
            return Ok(GroupDelete::NotEmpty(members));
        }
        if tx.execute("DELETE FROM groups WHERE name = ?1", [name]).map_err(e)? == 0 {
            return Ok(GroupDelete::NotFound);
        }
        tx.execute("DELETE FROM policies WHERE scope = ?1", [format!("group:{name}")]).map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(GroupDelete::Deleted)
    }

    fn groups(&self) -> R<Vec<GroupRow>> {
        let db = self.db();
        let mut st = db
            .prepare(
                "SELECT g.name, g.description, g.created_by, g.created, p.apply FROM groups g
             LEFT JOIN policies p ON p.scope = 'group:' || g.name ORDER BY g.name",
            )
            .map_err(e)?;
        let mut groups: Vec<GroupRow> = st
            .query_map([], |r| {
                Ok(GroupRow {
                    name: r.get(0)?,
                    description: r.get(1)?,
                    created_by: r.get(2)?,
                    created: r.get(3)?,
                    apply: r.get(4)?,
                    members: Vec::new(),
                })
            })
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?;
        let mut st = db
            .prepare(
                "SELECT p.raidlet, p.grp, r.name IS NOT NULL FROM placements p LEFT JOIN raidlets r ON r.name = p.raidlet
                 UNION ALL
                 SELECT r.name, 'default', 1 FROM raidlets r WHERE r.name NOT IN (SELECT raidlet FROM placements)
                 ORDER BY 1",
            )
            .map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?))).map_err(e)?;
        for row in rows {
            let (raidlet, grp, enrolled) = row.map_err(e)?;
            if let Some(g) = groups.iter_mut().find(|g| g.name == grp) {
                g.members.push(GroupMember { name: raidlet, enrolled });
            }
        }
        Ok(groups)
    }

    fn policy_set(&self, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()> {
        super::Scope::parse(scope)?;
        set_policy(&self.db(), scope, apply, by)
    }

    fn policies(&self) -> R<Vec<(String, String, String, i64)>> {
        let db = self.db();
        let mut st = db.prepare("SELECT scope, apply, updated_by, updated FROM policies ORDER BY scope").map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn policy_inputs(&self, raidlet: &str) -> R<PolicyInputs> {
        let db = self.db();
        let group = placement_of(&db, raidlet)?.unwrap_or_else(|| "default".into());
        Ok(PolicyInputs {
            raidlet: policy_of(&db, &format!("raidlet:{raidlet}"))?,
            group_policy: policy_of(&db, &format!("group:{group}"))?,
            group,
        })
    }

    fn inventory_export(&self) -> R<Inventory> {
        crate::inventory::export(&mut SqliteTx(&self.db()))
    }

    fn inventory_apply(&self, inv: &Inventory, prune: bool, dry_run: bool, by: &str) -> R<Vec<Change>> {
        let mut db = self.db();
        let tx = db.transaction().map_err(e)?;
        let out = crate::inventory::apply(&mut SqliteTx(&tx), inv, prune, dry_run, by)?;
        // simulation : la transaction est annulée en sortant, rien n'est écrit
        if !dry_run {
            tx.commit().map_err(e)?;
        }
        Ok(out)
    }

    #[cfg(test)]
    fn raw_execute(&self, sql: &str) -> R<u64> {
        self.db().execute(sql, []).map(|n| n as u64).map_err(e)
    }
}

#[cfg(test)]
mod tests {
    // les autres tests du stockage tournent sur les deux moteurs : voir `tests.rs`
    use super::super::{Role, Store};
    use super::*;
    use raidee_trust::{random_b64, sha256_hex};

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
        let col: i64 = Connection::open(&path)
            .expect("open")
            .query_row("SELECT count(*) FROM pragma_table_info('users') WHERE name = 'token_hash'", [], |r| r.get(0))
            .expect("q");
        assert_eq!(col, 0, "colonne retirée");
        drop(s);
        let s = Store::open(&path).expect("réouverture : migration idempotente");
        assert_eq!(s.tokens("alice").expect("ls").len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_column_databases_are_migrated() {
        let dir = std::env::temp_dir().join(format!("raidee-store-grp-{}", random_b64(6)));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("raidee.db");
        {
            let db = Connection::open(&path).expect("open");
            db.execute_batch(
                "CREATE TABLE raidlets (name TEXT PRIMARY KEY, pubkey TEXT NOT NULL, status TEXT NOT NULL, enrolled INTEGER NOT NULL, last_seen INTEGER, grp TEXT NOT NULL DEFAULT 'default');
                 INSERT INTO raidlets VALUES ('r1', 'pk', 'approved', 1, NULL, 'prod'), ('r2', 'pk', 'approved', 1, NULL, 'default');
                 CREATE TABLE policies (scope TEXT PRIMARY KEY, apply TEXT NOT NULL, updated_by TEXT NOT NULL, updated INTEGER NOT NULL);
                 INSERT INTO policies VALUES ('group:staging', 'off', 'admin', 1), ('group:prod', 'human', 'admin', 1);
                 CREATE TABLE join_tokens (name TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires INTEGER NOT NULL, auto_approve INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL);",
            )
            .expect("old schema");
        }
        let s = Store::open(&path).expect("migrate");
        assert_eq!(s.raidlet("r1").expect("q").expect("row").group, "prod");
        assert_eq!(s.raidlet("r2").expect("q").expect("row").group, "default");
        for g in ["default", "prod", "staging"] {
            assert!(s.group_exists(g).expect("q"), "{g}");
        }
        drop(s);
        let s = Store::open(&path).expect("réouverture : migration idempotente");
        assert_eq!(s.raidlet_group("r1").expect("g"), "prod");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Moteur PostgreSQL (ADR 0022).
//!
//! Fil dédié : le client `postgres` (synchrone) fait tourner son propre runtime et PANIQUE s'il
//! est appelé depuis un fil du runtime tokio du serveur. Il vit donc dans UN fil système qui
//! possède la connexion ; les méthodes de [`Backend`] lui envoient une tâche et attendent la
//! réponse, exactement comme elles attendaient le verrou de la connexion SQLite. Les écritures
//! sont ainsi sérialisées dans le processus ; entre processus, les transactions et les contraintes
//! (jeton consommé par `UPDATE … WHERE NOT used`, chaîne d'audit sous verrou consultatif et
//! `prev_hash` unique) gardent les invariants.
//!
//! Connexion perdue : la tâche en cours échoue (jamais rejouée : une écriture dont on ignore si
//! elle a été validée ne se retente pas), la suivante rouvre une connexion.
//!
//! Requêtes paramétrées seulement : aucune valeur n'est jamais concaténée dans du SQL.

use super::pg_conn::Connector;
use super::{
    ApplyMode, AuditRow, Backend, ChainRow, ChainVerifier, GroupDelete, GroupMember, GroupRow, JoinRow, MissionOutput, NewToken,
    PolicyInputs, Proposal, R, RaidletRow, Role, Scope, chain_entry, enroll_decide, now,
};
use crate::inventory::{Change, InvTx, Inventory};
use postgres::fallible_iterator::FallibleIterator;
use postgres::types::FromSql;
use postgres::{Client, GenericClient, Row, Transaction};
use std::sync::mpsc;

/// Verrou consultatif de la chaîne d'audit : un seul écrivain à la fois, tous processus confondus.
const AUDIT_LOCK: i64 = 0x7261_6964_6565_0002;

/// Le groupe `default`, par son nom (il existe toujours : vérifié au démarrage).
const DEFAULT_GROUP_ID: &str = "(SELECT id FROM groups WHERE name = 'default')";

/// Message d'erreur : celui du serveur PostgreSQL quand il y en a un (contrainte, déclencheur…).
pub(crate) fn pe(e: postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) => format!("base : {} [{}]", d.message(), d.code().code()),
        None => format!("base : {}", with_causes(&e)),
    }
}

/// Une erreur et ses causes (« error performing TLS handshake : invalid peer certificate… »).
/// Aucune ne contient d'identifiant : le client ne met jamais le mot de passe dans ses erreurs.
pub(crate) fn with_causes(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let c_s = c.to_string();
        if !s.ends_with(&c_s) {
            s.push_str(" : ");
            s.push_str(&c_s);
        }
        cur = c.source();
    }
    s
}

/// Lecture typée d'une colonne, sans panique sur un type inattendu.
fn g<'a, T: FromSql<'a>>(r: &'a Row, i: usize) -> R<T> {
    r.try_get(i).map_err(pe)
}

type Job = Box<dyn FnOnce(R<&mut Client>) + Send>;

/// Le moteur : l'entrée du fil qui possède la connexion.
pub(crate) struct PgBackend {
    jobs: mpsc::Sender<Job>,
}

impl PgBackend {
    /// Connexion et vérification du schéma ([`super::pg_schema::check`]) tout de suite : un serveur
    /// qui ne peut pas les faire refuse de démarrer.
    pub(crate) fn open(conn: Connector) -> R<PgBackend> {
        let (ready_tx, ready_rx) = mpsc::sync_channel::<R<()>>(1);
        let (jobs, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("raidee-pg".into())
            .spawn(move || {
                let first = conn.connect().and_then(|mut c| super::pg_schema::check(&mut c, &conn.describe).map(|_| c));
                match first {
                    Ok(c) => {
                        let _ = ready_tx.send(Ok(()));
                        actor(&conn, Some(c), &rx);
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                    }
                }
            })
            .map_err(|e| format!("fil PostgreSQL : {e}"))?;
        ready_rx.recv().map_err(|_| "fil PostgreSQL arrêté au démarrage".to_string())??;
        Ok(PgBackend { jobs })
    }

    /// Exécute `f` sur la connexion, dans le fil dédié, et attend son résultat.
    fn call<T: Send + 'static>(&self, f: impl FnOnce(&mut Client) -> R<T> + Send + 'static) -> R<T> {
        let (tx, rx) = mpsc::sync_channel::<R<T>>(1);
        let job: Job = Box::new(move |c| {
            let _ = tx.send(c.and_then(f));
        });
        self.jobs.send(job).map_err(|_| "stockage PostgreSQL indisponible (fil arrêté)".to_string())?;
        rx.recv().map_err(|_| "stockage PostgreSQL : tâche interrompue".to_string())?
    }

    /// Une transaction : validée si `f` réussit, annulée sinon.
    fn tx<T: Send + 'static>(&self, f: impl FnOnce(&mut Transaction<'_>) -> R<T> + Send + 'static) -> R<T> {
        self.call(move |c| {
            let mut tx = c.transaction().map_err(pe)?;
            let out = f(&mut tx)?;
            tx.commit().map_err(pe)?;
            Ok(out)
        })
    }
}

/// La boucle du fil : une tâche à la fois, (re)connexion à la demande.
fn actor(conn: &Connector, mut client: Option<Client>, rx: &mpsc::Receiver<Job>) {
    for job in rx {
        if client.as_ref().is_some_and(Client::is_closed) {
            client = None;
        }
        if client.is_none() {
            match conn.connect() {
                Ok(c) => client = Some(c),
                Err(e) => {
                    job(Err(e));
                    continue;
                }
            }
        }
        let Some(c) = client.as_mut() else { continue };
        // une panique dans une tâche (bogue) ne doit pas tuer le stockage : la connexion, dans un
        // état inconnu, est jetée ; l'appelant reçoit une erreur (son canal de réponse est fermé)
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(Ok(c)))).is_ok();
        if !ok || client.as_ref().is_some_and(Client::is_closed) {
            client = None;
        }
    }
}

// ── requêtes partagées (connexion ou transaction) ──

/// Id d'un raidlet, créé (dans `default`) s'il n'est pas encore connu : un raidlet peut être
/// placé, surchargé ou invité avant de s'enrôler.
fn ensure_raidlet(c: &mut impl GenericClient, name: &str) -> R<i64> {
    c.execute(&format!("INSERT INTO raidlets (name, group_id) VALUES ($1, {DEFAULT_GROUP_ID}) ON CONFLICT (name) DO NOTHING"), &[&name])
        .map_err(pe)?;
    g(&c.query_one("SELECT id FROM raidlets WHERE name = $1", &[&name]).map_err(pe)?, 0)
}

fn group_id(c: &mut impl GenericClient, name: &str) -> R<Option<i64>> {
    c.query_opt("SELECT id FROM groups WHERE name = $1", &[&name]).map_err(pe)?.map(|r| g(&r, 0)).transpose()
}

/// Groupe déclaré d'un raidlet ; `None` : `default` (ou inconnu).
fn placement(c: &mut impl GenericClient, raidlet: &str) -> R<Option<String>> {
    let grp: Option<String> = c
        .query_opt("SELECT g.name FROM raidlets r JOIN groups g ON g.id = r.group_id WHERE r.name = $1", &[&raidlet])
        .map_err(pe)?
        .map(|r| g(&r, 0))
        .transpose()?;
    Ok(grp.filter(|x| x != "default"))
}

fn set_placement(c: &mut impl GenericClient, raidlet: &str, group: &str) -> R<()> {
    let gid = group_id(c, group)?.ok_or_else(|| format!("groupe inconnu : {group}"))?;
    let rid = ensure_raidlet(c, raidlet)?;
    c.execute("UPDATE raidlets SET group_id = $2 WHERE id = $1 AND group_id <> $2", &[&rid, &gid]).map_err(pe)?;
    Ok(())
}

fn policy_get(c: &mut impl GenericClient, scope: &str) -> R<Option<String>> {
    let row = match Scope::parse(scope)? {
        Scope::Group(n) => {
            c.query_opt("SELECT p.apply_mode FROM policies p JOIN groups x ON x.id = p.group_id WHERE x.name = $1", &[&n]).map_err(pe)?
        }
        Scope::Raidlet(n) => c
            .query_opt("SELECT p.apply_mode FROM policies p JOIN raidlets x ON x.id = p.raidlet_id WHERE x.name = $1", &[&n])
            .map_err(pe)?,
    };
    row.map(|r| g(&r, 0)).transpose()
}

fn policy_put(c: &mut impl GenericClient, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()> {
    match (Scope::parse(scope)?, apply) {
        (Scope::Group(n), Some(m)) => {
            let gid = group_id(c, n)?.ok_or_else(|| format!("groupe inconnu : {n}"))?;
            c.execute(
                "INSERT INTO policies (group_id, apply_mode, updated_by) VALUES ($1, $2, $3)
                 ON CONFLICT (group_id) DO UPDATE SET apply_mode = EXCLUDED.apply_mode, updated_by = EXCLUDED.updated_by",
                &[&gid, &m.as_str(), &by],
            )
            .map_err(pe)?;
        }
        (Scope::Raidlet(n), Some(m)) => {
            let rid = ensure_raidlet(c, n)?;
            c.execute(
                "INSERT INTO policies (raidlet_id, apply_mode, updated_by) VALUES ($1, $2, $3)
                 ON CONFLICT (raidlet_id) DO UPDATE SET apply_mode = EXCLUDED.apply_mode, updated_by = EXCLUDED.updated_by",
                &[&rid, &m.as_str(), &by],
            )
            .map_err(pe)?;
        }
        (Scope::Group(n), None) => {
            c.execute("DELETE FROM policies p USING groups x WHERE x.id = p.group_id AND x.name = $1", &[&n]).map_err(pe)?;
        }
        (Scope::Raidlet(n), None) => {
            c.execute("DELETE FROM policies p USING raidlets x WHERE x.id = p.raidlet_id AND x.name = $1", &[&n]).map_err(pe)?;
        }
    }
    Ok(())
}

/// Ajoute une entrée à la chaîne d'audit. À appeler DANS une transaction : le verrou consultatif
/// (relâché à sa fin) sérialise les écrivains, et une écriture et son audit sont validées ensemble.
/// `created_at` reçoit exactement la seconde hachée.
fn audit_in(c: &mut impl GenericClient, principal: &str, event: &str, detail: &serde_json::Value) -> R<String> {
    c.execute("SELECT pg_advisory_xact_lock($1)", &[&AUDIT_LOCK]).map_err(pe)?;
    let prev: String = match c.query_opt("SELECT hash FROM audit_entries ORDER BY id DESC LIMIT 1", &[]).map_err(pe)? {
        Some(r) => g(&r, 0)?,
        None => "genesis".into(),
    };
    let ts = now();
    let hash = chain_entry(&prev, ts, principal, event, detail);
    c.execute(
        "INSERT INTO audit_entries (created_at, principal, event, prev_hash, hash, detail) VALUES (to_timestamp($1::bigint), $2, $3, $4, $5, $6)",
        &[&ts, &principal, &event, &prev, &hash, detail],
    )
    .map_err(pe)?;
    Ok(hash)
}

const AUDIT_COLS: &str = "id, extract(epoch FROM created_at)::bigint, principal, event, detail, hash";

fn row_audit(r: &Row) -> R<AuditRow> {
    Ok(AuditRow { seq: g(r, 0)?, ts: g(r, 1)?, principal: g(r, 2)?, event: g(r, 3)?, detail: g(r, 4)?, hash: g(r, 5)? })
}

const RAIDLET_SELECT: &str = "SELECT r.name, e.pubkey, e.status, extract(epoch FROM e.last_seen_at)::bigint, g.name
     FROM raidlet_enrollments e JOIN raidlets r ON r.id = e.raidlet_id JOIN groups g ON g.id = r.group_id";

fn row_raidlet(r: &Row) -> R<RaidletRow> {
    Ok(RaidletRow { name: g(r, 0)?, pubkey: g(r, 1)?, status: g(r, 2)?, last_seen: g(r, 3)?, group: g(r, 4)? })
}

const PROPOSAL_SELECT: &str = "SELECT p.public_id, p.target, r.name, p.script, p.reason, COALESCE(p.risk, ''), COALESCE(p.rollback, ''),
       p.timeout_s, p.proposed_by, extract(epoch FROM p.created_at)::bigint, extract(epoch FROM p.expires_at)::bigint,
       p.status, p.decided_by, extract(epoch FROM p.decided_at)::bigint, p.note, p.result
     FROM proposals p JOIN raidlets r ON r.id = p.raidlet_id";

fn row_proposal(r: &Row) -> R<Proposal> {
    let timeout: i32 = g(r, 7)?;
    let script: String = g(r, 3)?;
    Ok(Proposal {
        id: g(r, 0)?,
        target: g(r, 1)?,
        raidlet: g(r, 2)?,
        // donnée dérivée : recalculée depuis le script lu, jamais stockée à côté (elle ne peut
        // donc pas diverger du script que l'approbation désigne)
        script_sha256: raidee_trust::sha256_hex(script.as_bytes()),
        script,
        reason: g(r, 4)?,
        risk: g(r, 5)?,
        rollback: g(r, 6)?,
        timeout_s: u32::try_from(timeout).map_err(|_| "délai de proposition négatif en base".to_string())?,
        proposed_by: g(r, 8)?,
        created: g(r, 9)?,
        expires: g(r, 10)?,
        status: g(r, 11)?,
        decided_by: g(r, 12)?,
        decided_at: g(r, 13)?,
        note: g(r, 14)?,
        result: g(r, 15)?,
    })
}

/// JSONB ne sait pas stocker U+0000 dans une chaîne. Le résultat d'une proposition (sortie brute
/// d'un programme) peut en contenir : il est remplacé par U+FFFD. Ce résultat n'est qu'informatif :
/// la sortie exacte est dans `mission_outputs` (octets) et son sha256 dans l'audit.
fn without_nul(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value as V;
    match v {
        V::String(s) => V::String(s.replace('\0', "\u{fffd}")),
        V::Array(a) => V::Array(a.iter().map(without_nul).collect()),
        V::Object(o) => V::Object(o.iter().map(|(k, v)| (k.replace('\0', "\u{fffd}"), without_nul(v))).collect()),
        other => other.clone(),
    }
}

/// Une transaction vue par l'inventaire (ADR 0021).
struct PgTx<'a, 'b>(&'a mut Transaction<'b>);

impl InvTx for PgTx<'_, '_> {
    fn group_description(&mut self, name: &str) -> R<Option<String>> {
        self.0
            .query_opt("SELECT COALESCE(description, '') FROM groups WHERE name = $1", &[&name])
            .map_err(pe)?
            .map(|r| g(&r, 0))
            .transpose()
    }
    fn group_insert(&mut self, name: &str, description: &str, by: &str) -> R<()> {
        self.0
            .execute("INSERT INTO groups (name, description, created_by) VALUES ($1, NULLIF($2, ''), $3)", &[&name, &description, &by])
            .map_err(pe)?;
        Ok(())
    }
    fn group_set_description(&mut self, name: &str, description: &str) -> R<()> {
        self.0.execute("UPDATE groups SET description = NULLIF($2, '') WHERE name = $1", &[&name, &description]).map_err(pe)?;
        Ok(())
    }
    fn group_exists(&mut self, name: &str) -> R<bool> {
        Ok(group_id(self.0, name)?.is_some())
    }
    fn group_delete(&mut self, name: &str) -> R<()> {
        // la clé étrangère refuse de supprimer un groupe qui a encore des membres
        self.0.execute("DELETE FROM groups WHERE name = $1", &[&name]).map_err(pe)?;
        Ok(())
    }
    fn groups(&mut self) -> R<Vec<(String, String, Option<String>)>> {
        let rows = self
            .0
            .query(
                "SELECT x.name, COALESCE(x.description, ''), p.apply_mode FROM groups x LEFT JOIN policies p ON p.group_id = x.id ORDER BY x.name COLLATE \"C\"",
                &[],
            )
            .map_err(pe)?;
        rows.iter().map(|r| Ok((g(r, 0)?, g(r, 1)?, g(r, 2)?))).collect()
    }
    fn policy(&mut self, scope: &str) -> R<Option<String>> {
        policy_get(self.0, scope)
    }
    fn set_policy(&mut self, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()> {
        policy_put(self.0, scope, apply, by)
    }
    fn placement(&mut self, raidlet: &str) -> R<Option<String>> {
        placement(self.0, raidlet)
    }
    fn set_placement(&mut self, raidlet: &str, group: &str, _by: &str) -> R<()> {
        set_placement(self.0, raidlet, group)
    }
    fn declared_raidlets(&mut self) -> R<Vec<String>> {
        let rows = self
            .0
            .query(
                "SELECT r.name FROM raidlets r JOIN groups x ON x.id = r.group_id
                 WHERE x.name <> 'default' OR EXISTS (SELECT 1 FROM policies p WHERE p.raidlet_id = r.id)
                 ORDER BY r.name COLLATE \"C\"",
                &[],
            )
            .map_err(pe)?;
        rows.iter().map(|r| g(r, 0)).collect()
    }
    fn listed_raidlets(&mut self) -> R<Vec<(String, String, Option<String>)>> {
        let rows = self
            .0
            .query(
                "SELECT r.name, x.name, p.apply_mode FROM raidlets r JOIN groups x ON x.id = r.group_id
                 LEFT JOIN policies p ON p.raidlet_id = r.id
                 WHERE x.name <> 'default' OR p.id IS NOT NULL OR EXISTS (SELECT 1 FROM raidlet_enrollments e WHERE e.raidlet_id = r.id)
                 ORDER BY r.name COLLATE \"C\"",
                &[],
            )
            .map_err(pe)?;
        rows.iter().map(|r| Ok((g(r, 0)?, g(r, 1)?, g(r, 2)?))).collect()
    }
    fn audit(&mut self, principal: &str, event: &str, detail: &serde_json::Value) -> R<String> {
        audit_in(self.0, principal, event, detail)
    }
}

impl Backend for PgBackend {
    fn kind(&self) -> &'static str {
        "postgres"
    }

    fn user_insert(&self, name: &str, role: Role, token: &NewToken) -> R<()> {
        let (name, id, hash) = (name.to_owned(), token.id.clone(), token.hash.clone());
        self.tx(move |tx| {
            let uid: i64 =
                g(&tx.query_one("INSERT INTO users (name, role) VALUES ($1, $2) RETURNING id", &[&name, &role.as_str()]).map_err(pe)?, 0)?;
            tx.execute(
                "INSERT INTO user_tokens (user_id, public_id, label, token_hash) VALUES ($1, $2, 'initial', $3)",
                &[&uid, &id, &hash],
            )
            .map_err(pe)?;
            Ok(())
        })
    }

    fn token_insert(&self, user: &str, label: &str, token: &NewToken) -> R<()> {
        let (user, label, id, hash) = (user.to_owned(), label.to_owned(), token.id.clone(), token.hash.clone());
        self.tx(move |tx| {
            // ligne de l'utilisateur verrouillée : deux créations simultanées ne dépassent pas le plafond
            let uid: i64 = match tx.query_opt("SELECT id FROM users WHERE name = $1 FOR UPDATE", &[&user]).map_err(pe)? {
                Some(r) => g(&r, 0)?,
                None => return Err(format!("utilisateur inconnu : {user}")),
            };
            let n: i64 = g(&tx.query_one("SELECT count(*) FROM user_tokens WHERE user_id = $1", &[&uid]).map_err(pe)?, 0)?;
            if n >= super::MAX_TOKENS_PER_USER {
                return Err(format!("{user} a déjà {n} jetons (maximum {}) : révoquez-en un", super::MAX_TOKENS_PER_USER));
            }
            tx.execute(
                "INSERT INTO user_tokens (user_id, public_id, label, token_hash) VALUES ($1, $2, $3, $4)",
                &[&uid, &id, &label, &hash],
            )
            .map_err(pe)?;
            Ok(())
        })
    }

    fn token_replace(&self, user: &str, old_id: &str, token: &NewToken) -> R<()> {
        let (user, old_id, id, hash) = (user.to_owned(), old_id.to_owned(), token.id.clone(), token.hash.clone());
        self.tx(move |tx| {
            // filtré par utilisateur : l'id d'un jeton d'autrui ne donne aucune prise
            let row = tx
                .query_opt(
                    "SELECT t.id, t.user_id, t.label FROM user_tokens t JOIN users u ON u.id = t.user_id
                     WHERE t.public_id = $1 AND u.name = $2 FOR UPDATE OF t",
                    &[&old_id, &user],
                )
                .map_err(pe)?
                .ok_or_else(|| format!("jeton inconnu : {old_id}"))?;
            let (tid, uid, label): (i64, i64, String) = (g(&row, 0)?, g(&row, 1)?, g(&row, 2)?);
            tx.execute("DELETE FROM user_tokens WHERE id = $1", &[&tid]).map_err(pe)?;
            tx.execute(
                "INSERT INTO user_tokens (user_id, public_id, label, token_hash) VALUES ($1, $2, $3, $4)",
                &[&uid, &id, &label, &hash],
            )
            .map_err(pe)?;
            Ok(())
        })
    }

    fn token_revoke(&self, user: &str, id: &str) -> R<bool> {
        let (user, id) = (user.to_owned(), id.to_owned());
        self.call(move |c| {
            let n = c
                .execute(
                    "DELETE FROM user_tokens t USING users u WHERE u.id = t.user_id AND t.public_id = $1 AND u.name = $2",
                    &[&id, &user],
                )
                .map_err(pe)?;
            Ok(n == 1)
        })
    }

    fn token_revoke_others(&self, user: &str, keep: &str) -> R<usize> {
        let (user, keep) = (user.to_owned(), keep.to_owned());
        self.call(move |c| {
            let n = c
                .execute(
                    "DELETE FROM user_tokens t USING users u WHERE u.id = t.user_id AND u.name = $1 AND t.public_id <> $2",
                    &[&user, &keep],
                )
                .map_err(pe)?;
            usize::try_from(n).map_err(|e| e.to_string())
        })
    }

    fn tokens(&self, user: &str) -> R<Vec<(String, String, i64)>> {
        let user = user.to_owned();
        self.call(move |c| {
            let rows = c
                .query(
                    "SELECT t.public_id, t.label, extract(epoch FROM t.created_at)::bigint FROM user_tokens t JOIN users u ON u.id = t.user_id
                     WHERE u.name = $1 ORDER BY t.created_at, t.id",
                    &[&user],
                )
                .map_err(pe)?;
            rows.iter().map(|r| Ok((g(r, 0)?, g(r, 1)?, g(r, 2)?))).collect()
        })
    }

    fn user_by_token_hash(&self, hash: &str) -> R<Option<(String, String, String)>> {
        let hash = hash.to_owned();
        self.call(move |c| {
            c.query_opt(
                "SELECT u.name, u.role, t.public_id FROM user_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = $1",
                &[&hash],
            )
            .map_err(pe)?
            .map(|r| Ok((g(&r, 0)?, g(&r, 1)?, g(&r, 2)?)))
            .transpose()
        })
    }

    fn users(&self) -> R<Vec<(String, String)>> {
        self.call(|c| {
            let rows = c.query("SELECT name, role FROM users ORDER BY name COLLATE \"C\"", &[]).map_err(pe)?;
            rows.iter().map(|r| Ok((g(r, 0)?, g(r, 1)?))).collect()
        })
    }

    fn join_put(&self, name: &str, secret_hash: &str, expires: i64, auto_approve: bool, group: Option<&str>, by: &str) -> R<()> {
        let (name, hash, group, by) = (name.to_owned(), secret_hash.to_owned(), group.map(str::to_owned), by.to_owned());
        self.tx(move |tx| {
            let gid = match &group {
                Some(gn) => Some(group_id(tx, gn)?.ok_or_else(|| format!("groupe inconnu : {gn}"))?),
                None => None,
            };
            let rid = ensure_raidlet(tx, &name)?;
            tx.execute(
                "INSERT INTO join_tokens (raidlet_id, group_id, expires_at, secret_hash, created_by, auto_approve, used)
                 VALUES ($1, $2, to_timestamp($3::bigint), $4, $5, $6, false)
                 ON CONFLICT (raidlet_id) DO UPDATE SET group_id = EXCLUDED.group_id, expires_at = EXCLUDED.expires_at,
                   secret_hash = EXCLUDED.secret_hash, created_by = EXCLUDED.created_by, auto_approve = EXCLUDED.auto_approve, used = false",
                &[&rid, &gid, &expires, &hash, &by, &auto_approve],
            )
            .map_err(pe)?;
            Ok(())
        })
    }

    fn enroll(&self, name: &str, secret_hash: &str, pubkey: &str) -> R<(&'static str, String)> {
        let (name, hash, pubkey) = (name.to_owned(), secret_hash.to_owned(), pubkey.to_owned());
        self.tx(move |tx| {
            let row = tx
                .query_opt(
                    "SELECT j.id, j.secret_hash, extract(epoch FROM j.expires_at)::bigint, j.auto_approve, j.used, x.name
                     FROM join_tokens j JOIN raidlets r ON r.id = j.raidlet_id LEFT JOIN groups x ON x.id = j.group_id
                     WHERE r.name = $1 FOR UPDATE OF j",
                    &[&name],
                )
                .map_err(pe)?
                .ok_or("aucun jeton pour ce nom")?;
            let jid: i64 = g(&row, 0)?;
            let t = JoinRow {
                secret_hash: g(&row, 1)?,
                expires: g(&row, 2)?,
                auto_approve: g(&row, 3)?,
                used: g(&row, 4)?,
                group: g(&row, 5)?,
            };
            let placed = placement(tx, &name)?;
            let plan = enroll_decide(&t, &hash, placed.as_deref(), now())?;
            if group_id(tx, &plan.group)?.is_none() {
                return Err(format!("groupe « {} » inconnu (supprimé depuis l'émission du jeton ?)", plan.group));
            }
            // consommé une seule fois, même si un autre processus enrôle en même temps
            if tx.execute("UPDATE join_tokens SET used = true WHERE id = $1 AND NOT used", &[&jid]).map_err(pe)? != 1 {
                return Err("jeton déjà utilisé".into());
            }
            let rid = ensure_raidlet(tx, &name)?;
            tx.execute(
                "INSERT INTO raidlet_enrollments (raidlet_id, enrolled_at, pubkey, status) VALUES ($1, to_timestamp($2::bigint), $3, $4)
                 ON CONFLICT (raidlet_id) DO UPDATE SET enrolled_at = EXCLUDED.enrolled_at, last_seen_at = NULL,
                   pubkey = EXCLUDED.pubkey, status = EXCLUDED.status",
                &[&rid, &now(), &pubkey, &plan.status],
            )
            .map_err(pe)?;
            if plan.place {
                set_placement(tx, &name, &plan.group)?;
            }
            Ok((plan.status, plan.group))
        })
    }

    fn raidlet(&self, name: &str) -> R<Option<RaidletRow>> {
        let name = name.to_owned();
        self.call(move |c| {
            c.query_opt(&format!("{RAIDLET_SELECT} WHERE r.name = $1"), &[&name]).map_err(pe)?.map(|r| row_raidlet(&r)).transpose()
        })
    }

    fn raidlet_key_upgrade(&self, name: &str, old: &str, new: &str) -> R<bool> {
        let (name, old, new) = (name.to_owned(), old.to_owned(), new.to_owned());
        self.call(move |c| {
            let n = c
                .execute(
                    "UPDATE raidlet_enrollments e SET pubkey = $3 FROM raidlets r WHERE r.id = e.raidlet_id AND r.name = $1 AND e.pubkey = $2",
                    &[&name, &old, &new],
                )
                .map_err(pe)?;
            Ok(n > 0)
        })
    }

    fn raidlet_status(&self, name: &str, status: &str) -> R<bool> {
        let (name, status) = (name.to_owned(), status.to_owned());
        self.call(move |c| {
            let n = c
                .execute(
                    "UPDATE raidlet_enrollments e SET status = $2 FROM raidlets r WHERE r.id = e.raidlet_id AND r.name = $1",
                    &[&name, &status],
                )
                .map_err(pe)?;
            Ok(n > 0)
        })
    }

    fn raidlet_seen(&self, name: &str) -> R<()> {
        let name = name.to_owned();
        self.call(move |c| {
            c.execute(
                "UPDATE raidlet_enrollments e SET last_seen_at = to_timestamp($2::bigint) FROM raidlets r WHERE r.id = e.raidlet_id AND r.name = $1",
                &[&name, &now()],
            )
            .map_err(pe)?;
            Ok(())
        })
    }

    fn raidlets(&self) -> R<Vec<RaidletRow>> {
        self.call(|c| {
            let rows = c.query(&format!("{RAIDLET_SELECT} ORDER BY r.name COLLATE \"C\""), &[]).map_err(pe)?;
            rows.iter().map(row_raidlet).collect()
        })
    }

    fn audit(&self, principal: &str, event: &str, detail: &serde_json::Value) -> R<String> {
        let (principal, event, detail) = (principal.to_owned(), event.to_owned(), detail.clone());
        self.tx(move |tx| audit_in(tx, &principal, &event, &detail))
    }

    fn audit_list(&self, limit: i64) -> R<Vec<AuditRow>> {
        self.call(move |c| {
            let rows = c.query(&format!("SELECT {AUDIT_COLS} FROM audit_entries ORDER BY id DESC LIMIT $1"), &[&limit]).map_err(pe)?;
            rows.iter().map(row_audit).collect()
        })
    }

    fn audit_feed(&self, kinds: &[&str], limit: i64) -> R<Vec<AuditRow>> {
        let kinds: Vec<String> = kinds.iter().map(|k| k.to_string()).collect();
        self.call(move |c| {
            let rows = c
                .query(
                    &format!(
                        "SELECT {AUDIT_COLS} FROM (SELECT * FROM audit_entries WHERE event = ANY($1) ORDER BY id DESC LIMIT $2) t ORDER BY id"
                    ),
                    &[&kinds, &limit],
                )
                .map_err(pe)?;
            rows.iter().map(row_audit).collect()
        })
    }

    fn audit_verify(&self) -> R<usize> {
        self.call(|c| {
            // toute la chaîne, en flux (pas en mémoire) et sans le délai par requête
            let mut tx = c.build_transaction().read_only(true).start().map_err(pe)?;
            tx.batch_execute("SET LOCAL statement_timeout = 0").map_err(pe)?;
            let mut it = tx
                .query_raw(
                    "SELECT id, extract(epoch FROM created_at)::bigint, principal, event, detail, prev_hash, hash FROM audit_entries ORDER BY id",
                    std::iter::empty::<&(dyn postgres::types::ToSql + Sync)>(),
                )
                .map_err(pe)?;
            let mut v = ChainVerifier::default();
            while let Some(r) = it.next().map_err(pe)? {
                let detail: serde_json::Value = g(&r, 4)?;
                let (principal, event, prev, hash): (String, String, String, String) = (g(&r, 2)?, g(&r, 3)?, g(&r, 5)?, g(&r, 6)?);
                v.push(ChainRow { seq: g(&r, 0)?, ts: g(&r, 1)?, principal: &principal, event: &event, detail: &detail, prev: &prev, hash: &hash })?;
            }
            drop(it);
            tx.commit().map_err(pe)?;
            Ok(v.count())
        })
    }

    fn mission_output_put(&self, o: &MissionOutput) -> R<()> {
        let o = o.clone();
        self.tx(move |tx| {
            let rid = ensure_raidlet(tx, &o.raidlet)?;
            let duration = i64::try_from(o.duration_ms).map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO mission_outputs (raidlet_id, duration_ms, redactions, exit_code, mission_id, principal, target, raidlet_audit_hash, stdout, stderr, truncated)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &rid,
                    &duration,
                    &i64::from(o.redactions),
                    &o.exit,
                    &o.mission,
                    &o.principal,
                    &o.target,
                    &o.raidlet_audit,
                    &o.stdout.as_bytes(),
                    &o.stderr.as_bytes(),
                    &o.truncated,
                ],
            )
            .map_err(pe)?;
            Ok(())
        })
    }

    fn mission_output(&self, mission: &str) -> R<Option<MissionOutput>> {
        let mission = mission.to_owned();
        self.call(move |c| {
            let Some(r) = c
                .query_opt(
                    "SELECT m.mission_id, m.principal, m.target, r.name, m.exit_code, m.stdout, m.stderr, m.truncated, m.redactions,
                            m.duration_ms, m.raidlet_audit_hash, extract(epoch FROM m.created_at)::bigint
                     FROM mission_outputs m JOIN raidlets r ON r.id = m.raidlet_id WHERE m.mission_id = $1",
                    &[&mission],
                )
                .map_err(pe)?
            else {
                return Ok(None);
            };
            let text = |b: Vec<u8>| String::from_utf8(b).map_err(|_| "sortie de mission : UTF-8 invalide en base".to_string());
            Ok(Some(MissionOutput {
                mission: g(&r, 0)?,
                principal: g(&r, 1)?,
                target: g(&r, 2)?,
                raidlet: g(&r, 3)?,
                exit: g(&r, 4)?,
                stdout: text(g(&r, 5)?)?,
                stderr: text(g(&r, 6)?)?,
                truncated: g(&r, 7)?,
                redactions: u32::try_from(g::<i64>(&r, 8)?).map_err(|e| e.to_string())?,
                duration_ms: u64::try_from(g::<i64>(&r, 9)?).map_err(|e| e.to_string())?,
                raidlet_audit: g(&r, 10)?,
                created: g(&r, 11)?,
            }))
        })
    }

    fn proposal_add(&self, p: &Proposal) -> R<()> {
        let p = p.clone();
        self.tx(move |tx| {
            let rid = ensure_raidlet(tx, &p.raidlet)?;
            let timeout = i32::try_from(p.timeout_s).map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO proposals (raidlet_id, expires_at, created_at, timeout_s, public_id, target, script, reason, risk, rollback, proposed_by, status)
                 VALUES ($1, to_timestamp($2::bigint), to_timestamp($3::bigint), $4, $5, $6, $7, $8, NULLIF($9, ''), NULLIF($10, ''), $11, 'pending')",
                &[&rid, &p.expires, &p.created, &timeout, &p.id, &p.target, &p.script, &p.reason, &p.risk, &p.rollback, &p.proposed_by],
            )
            .map_err(pe)?;
            Ok(())
        })
    }

    fn proposal(&self, id: &str) -> R<Option<Proposal>> {
        let id = id.to_owned();
        self.call(move |c| {
            c.query_opt(&format!("{PROPOSAL_SELECT} WHERE p.public_id = $1"), &[&id]).map_err(pe)?.map(|r| row_proposal(&r)).transpose()
        })
    }

    fn proposals(&self, status: Option<&str>, limit: i64) -> R<Vec<Proposal>> {
        let status = status.map(str::to_owned);
        self.call(move |c| {
            let rows = match &status {
                Some(s) => c
                    .query(&format!("{PROPOSAL_SELECT} WHERE p.status = $1 ORDER BY p.created_at DESC, p.id DESC LIMIT $2"), &[s, &limit])
                    .map_err(pe)?,
                None => c.query(&format!("{PROPOSAL_SELECT} ORDER BY p.created_at DESC, p.id DESC LIMIT $1"), &[&limit]).map_err(pe)?,
            };
            rows.iter().map(row_proposal).collect()
        })
    }

    fn proposal_transition(&self, id: &str, from: &str, to: &str, by: Option<&str>, note: Option<&str>) -> R<bool> {
        let (id, from, to, by, note) = (id.to_owned(), from.to_owned(), to.to_owned(), by.map(str::to_owned), note.map(str::to_owned));
        self.call(move |c| {
            let at = by.as_ref().map(|_| now());
            let n = c
                .execute(
                    "UPDATE proposals SET status = $3, decided_by = COALESCE($4, decided_by),
                       decided_at = COALESCE(to_timestamp($5::bigint), decided_at), note = COALESCE($6, note)
                     WHERE public_id = $1 AND status = $2 AND ($2 <> 'pending' OR expires_at > to_timestamp($7::bigint))",
                    &[&id, &from, &to, &by, &at, &note, &now()],
                )
                .map_err(pe)?;
            Ok(n == 1)
        })
    }

    fn proposal_finish(&self, id: &str, status: &str, result: &serde_json::Value) -> R<()> {
        let (id, status, result) = (id.to_owned(), status.to_owned(), without_nul(result));
        self.call(move |c| {
            c.execute(
                "UPDATE proposals SET status = $2, result = $3 WHERE public_id = $1 AND status = 'running'",
                &[&id, &status, &result],
            )
            .map_err(pe)?;
            Ok(())
        })
    }

    fn proposals_expire(&self) -> R<usize> {
        self.call(|c| {
            let n = c
                .execute(
                    "UPDATE proposals SET status = 'expired' WHERE status = 'pending' AND expires_at <= to_timestamp($1::bigint)",
                    &[&now()],
                )
                .map_err(pe)?;
            usize::try_from(n).map_err(|e| e.to_string())
        })
    }

    fn raidlet_group_set(&self, name: &str, group: &str, _by: &str) -> R<bool> {
        let (name, group) = (name.to_owned(), group.to_owned());
        self.tx(move |tx| {
            if group_id(tx, &group)?.is_none() {
                return Ok(false);
            }
            set_placement(tx, &name, &group)?;
            Ok(true)
        })
    }

    fn raidlet_group(&self, name: &str) -> R<String> {
        let name = name.to_owned();
        self.call(move |c| Ok(placement(c, &name)?.unwrap_or_else(|| "default".into())))
    }

    fn group_exists(&self, name: &str) -> R<bool> {
        let name = name.to_owned();
        self.call(move |c| Ok(group_id(c, &name)?.is_some()))
    }

    fn group_create(&self, name: &str, description: &str, by: &str) -> R<bool> {
        let (name, description, by) = (name.to_owned(), description.to_owned(), by.to_owned());
        self.call(move |c| {
            let n = c
                .execute(
                    "INSERT INTO groups (name, description, created_by) VALUES ($1, NULLIF($2, ''), $3) ON CONFLICT (name) DO NOTHING",
                    &[&name, &description, &by],
                )
                .map_err(pe)?;
            Ok(n == 1)
        })
    }

    fn group_describe(&self, name: &str, description: &str) -> R<bool> {
        let (name, description) = (name.to_owned(), description.to_owned());
        self.call(move |c| {
            Ok(c.execute("UPDATE groups SET description = NULLIF($2, '') WHERE name = $1", &[&name, &description]).map_err(pe)? == 1)
        })
    }

    fn group_delete(&self, name: &str) -> R<GroupDelete> {
        let name = name.to_owned();
        self.tx(move |tx| {
            let members: i64 = g(
                &tx.query_one("SELECT count(*) FROM raidlets r JOIN groups x ON x.id = r.group_id WHERE x.name = $1", &[&name])
                    .map_err(pe)?,
                0,
            )?;
            if members > 0 {
                return Ok(GroupDelete::NotEmpty(members));
            }
            // sa politique part avec lui (ON DELETE CASCADE), et les jetons d'enrôlement émis pour
            // lui deviennent caducs : un raidlet ne retombe jamais dans un autre groupe
            if tx.execute("DELETE FROM groups WHERE name = $1", &[&name]).map_err(pe)? == 0 {
                return Ok(GroupDelete::NotFound);
            }
            Ok(GroupDelete::Deleted)
        })
    }

    fn groups(&self) -> R<Vec<GroupRow>> {
        self.call(|c| {
            let rows = c
                .query(
                    "SELECT x.name, COALESCE(x.description, ''), x.created_by, extract(epoch FROM x.created_at)::bigint, p.apply_mode
                     FROM groups x LEFT JOIN policies p ON p.group_id = x.id ORDER BY x.name COLLATE \"C\"",
                    &[],
                )
                .map_err(pe)?;
            let mut groups: Vec<GroupRow> = rows
                .iter()
                .map(|r| {
                    Ok(GroupRow {
                        name: g(r, 0)?,
                        description: g(r, 1)?,
                        created_by: g(r, 2)?,
                        created: g(r, 3)?,
                        apply: g(r, 4)?,
                        members: vec![],
                    })
                })
                .collect::<R<_>>()?;
            let rows = c
                .query(
                    "SELECT r.name, x.name, EXISTS (SELECT 1 FROM raidlet_enrollments e WHERE e.raidlet_id = r.id)
                     FROM raidlets r JOIN groups x ON x.id = r.group_id
                     WHERE x.name <> 'default' OR EXISTS (SELECT 1 FROM raidlet_enrollments e WHERE e.raidlet_id = r.id)
                     ORDER BY r.name COLLATE \"C\"",
                    &[],
                )
                .map_err(pe)?;
            for r in &rows {
                let (raidlet, grp, enrolled): (String, String, bool) = (g(r, 0)?, g(r, 1)?, g(r, 2)?);
                if let Some(x) = groups.iter_mut().find(|x| x.name == grp) {
                    x.members.push(GroupMember { name: raidlet, enrolled });
                }
            }
            Ok(groups)
        })
    }

    fn policy_set(&self, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()> {
        let (scope, by) = (scope.to_owned(), by.to_owned());
        self.tx(move |tx| policy_put(tx, &scope, apply, &by))
    }

    fn policies(&self) -> R<Vec<(String, String, String, i64)>> {
        self.call(|c| {
            let rows = c
                .query(
                    "SELECT COALESCE('group:' || x.name, 'raidlet:' || r.name), p.apply_mode, p.updated_by,
                            extract(epoch FROM p.updated_at)::bigint
                     FROM policies p LEFT JOIN groups x ON x.id = p.group_id LEFT JOIN raidlets r ON r.id = p.raidlet_id
                     ORDER BY COALESCE('group:' || x.name, 'raidlet:' || r.name) COLLATE \"C\"",
                    &[],
                )
                .map_err(pe)?;
            rows.iter().map(|r| Ok((g(r, 0)?, g(r, 1)?, g(r, 2)?, g(r, 3)?))).collect()
        })
    }

    fn policy_inputs(&self, raidlet: &str) -> R<PolicyInputs> {
        let raidlet = raidlet.to_owned();
        self.call(move |c| {
            let group = placement(c, &raidlet)?.unwrap_or_else(|| "default".into());
            Ok(PolicyInputs {
                raidlet: policy_get(c, &format!("raidlet:{raidlet}"))?,
                group_policy: policy_get(c, &format!("group:{group}"))?,
                group,
            })
        })
    }

    fn inventory_export(&self) -> R<Inventory> {
        self.call(|c| {
            let mut tx = c.build_transaction().read_only(true).start().map_err(pe)?;
            let inv = crate::inventory::export(&mut PgTx(&mut tx))?;
            tx.commit().map_err(pe)?;
            Ok(inv)
        })
    }

    fn inventory_apply(&self, inv: &Inventory, prune: bool, dry_run: bool, by: &str) -> R<Vec<Change>> {
        let (inv, by) = (inv.clone(), by.to_owned());
        self.call(move |c| {
            let mut tx = c.transaction().map_err(pe)?;
            let out = crate::inventory::apply(&mut PgTx(&mut tx), &inv, prune, dry_run, &by)?;
            // simulation : la transaction est annulée, rien n'est écrit
            if dry_run { tx.rollback() } else { tx.commit() }.map_err(pe)?;
            Ok(out)
        })
    }

    #[cfg(test)]
    fn raw_execute(&self, sql: &str) -> R<u64> {
        let sql = sql.to_owned();
        self.call(move |c| c.execute(sql.as_str(), &[]).map_err(pe))
    }
}

/// Base de test : un schéma neuf (`search_path`) dans la base de `dsn`, migré par
/// [`super::pg_schema::apply_all`], puis ouvert comme en service (vérification comprise).
#[cfg(test)]
pub(crate) fn open_test(dsn: &str, schema: &str) -> R<PgBackend> {
    use std::str::FromStr;
    let mut cfg = postgres::Config::from_str(dsn).map_err(|e| format!("RAIDEE_TEST_PG_DSN : {e}"))?;
    // nom d'application = schéma : un test peut viser SES connexions (coupure simulée)
    cfg.options(&format!("-c search_path={schema}")).application_name(schema);
    let conn = Connector::build(cfg, crate::state::TlsMode::Disable, None)?;
    let mut c = conn.connect()?;
    c.batch_execute(&format!("CREATE SCHEMA {schema}")).map_err(pe)?;
    super::pg_schema::apply_all(&mut c)?;
    drop(c);
    PgBackend::open(conn)
}

/// Connexion directe au schéma de test (attaques en SQL direct, vérifications du schéma).
#[cfg(test)]
pub(crate) fn test_client(dsn: &str, schema: &str) -> R<(Client, Connector)> {
    use std::str::FromStr;
    let mut cfg = postgres::Config::from_str(dsn).map_err(|e| format!("RAIDEE_TEST_PG_DSN : {e}"))?;
    cfg.options(&format!("-c search_path={schema}"));
    let conn = Connector::build(cfg, crate::state::TlsMode::Disable, None)?;
    Ok((conn.connect()?, conn))
}

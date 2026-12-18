//! Schéma PostgreSQL : les migrations de `deploy/postgres/` (format sql-migrate), embarquées dans
//! le binaire.
//!
//! En production, le serveur n'exécute AUCUN DDL : la plateforme de bases gérées applique les migrations
//! et les note dans `gorp_migrations` ; au démarrage, [`check`] refuse une base en retard ou en
//! avance sur ce binaire (fail-closed : un serveur ne devine pas un schéma), ou dont les protections
//! d'ajout seul sont désactivées. Pour le développement, les tests et le banc, `raidee server db
//! migrate` applique les MÊMES fichiers, de la même façon que sql-migrate (une transaction par
//! fichier, une ligne `gorp_migrations` par fichier) : les deux chemins sont interchangeables.

use super::R;
use crate::state::StorageSection;
use postgres::Client;

/// Les migrations, dans l'ordre (le nom est l'identifiant noté par sql-migrate).
pub(crate) const MIGRATIONS: &[(&str, &str)] = &[
    ("v0001.sql", include_str!("../../../../deploy/postgres/v0001.sql")),
    ("v0002.sql", include_str!("../../../../deploy/postgres/v0002.sql")),
    ("v0003.sql", include_str!("../../../../deploy/postgres/v0003.sql")),
    ("v0004.sql", include_str!("../../../../deploy/postgres/v0004.sql")),
    ("v0005.sql", include_str!("../../../../deploy/postgres/v0005.sql")),
];

/// Table de suivi de sql-migrate (même définition que celle qu'il crée).
const TRACKING_DDL: &str = "CREATE TABLE IF NOT EXISTS gorp_migrations (id text NOT NULL PRIMARY KEY, applied_at timestamp with time zone)";

/// Les déclencheurs sans lesquels l'audit et les sorties ne sont plus en ajout seul.
const APPEND_ONLY_TRIGGERS: [&str; 4] =
    ["audit_entries_append_only", "audit_entries_no_truncate", "mission_outputs_append_only", "mission_outputs_no_truncate"];

/// Verrou consultatif des migrations (deux `db migrate` simultanés ne se marchent pas dessus).
const MIGRATE_LOCK: i64 = 0x7261_6964_6565_0001;

fn pe(e: postgres::Error) -> String {
    super::pg::pe(e)
}

/// Sections `Up` et `Down` d'un fichier sql-migrate. Refuse ce que sql-migrate traiterait
/// silencieusement autrement : du SQL avant `-- +migrate Up` (ignoré par lui), une directive
/// inconnue (`notransaction`…), une section manquante.
pub(crate) fn sections(name: &str, sql: &str) -> R<(String, String)> {
    let (mut up, mut down) = (String::new(), String::new());
    let mut cur: Option<bool> = None; // None : avant Up ; Some(true) : Up ; Some(false) : Down
    for line in sql.lines() {
        let t = line.trim();
        if let Some(d) = t.strip_prefix("-- +migrate ") {
            match d.trim() {
                "Up" if cur.is_none() => cur = Some(true),
                "Down" if cur == Some(true) => cur = Some(false),
                "StatementBegin" | "StatementEnd" if cur.is_some() => {}
                other => return Err(format!("{name} : directive « {other} » inattendue ici")),
            }
            continue;
        }
        match cur {
            None if !t.is_empty() && !t.starts_with("--") => {
                return Err(format!("{name} : SQL avant « -- +migrate Up » (sql-migrate l'ignorerait)"));
            }
            None => {}
            Some(true) => {
                up.push_str(line);
                up.push('\n');
            }
            Some(false) => {
                down.push_str(line);
                down.push('\n');
            }
        }
    }
    let has_sql = |s: &str| s.lines().any(|l| !l.trim().is_empty() && !l.trim().starts_with("--"));
    if !has_sql(&up) || !has_sql(&down) {
        return Err(format!("{name} : sections Up et Down obligatoires"));
    }
    Ok((up, down))
}

/// Migrations notées dans la base ; `None` si la table de suivi n'existe pas.
fn applied(c: &mut Client) -> R<Option<Vec<String>>> {
    let exists: bool = c.query_one("SELECT to_regclass('gorp_migrations') IS NOT NULL", &[]).map_err(pe)?.get(0);
    if !exists {
        return Ok(None);
    }
    let rows = c.query("SELECT id FROM gorp_migrations ORDER BY id", &[]).map_err(pe)?;
    Ok(Some(rows.iter().map(|r| r.get::<_, String>(0)).collect()))
}

/// État du schéma face à ce binaire.
#[derive(Debug)]
pub struct DbStatus {
    /// `sqlite` ou `postgres`.
    pub backend: &'static str,
    /// Où (fichier, ou hôtes/base ; jamais d'identifiant).
    pub location: String,
    /// Migrations attendues par ce binaire et non appliquées.
    pub missing: Vec<String>,
    /// Migrations appliquées que ce binaire ne connaît pas (base plus récente).
    pub unknown: Vec<String>,
    /// Migrations appliquées.
    pub applied: Vec<String>,
}

impl DbStatus {
    /// La base est exactement au niveau de ce binaire.
    pub fn up_to_date(&self) -> bool {
        self.missing.is_empty() && self.unknown.is_empty()
    }
}

fn compare(backend: &'static str, location: String, applied: Vec<String>) -> DbStatus {
    let expected: Vec<String> = MIGRATIONS.iter().map(|(n, _)| n.to_string()).collect();
    let missing = expected.iter().filter(|e| !applied.contains(e)).cloned().collect();
    let unknown = applied.iter().filter(|a| !expected.contains(a)).cloned().collect();
    DbStatus { backend, location, missing, unknown, applied }
}

/// Vérification au démarrage (code de sécurité) : refuse une base sans schéma, en retard ou en
/// avance sur ce binaire, sans groupe `default`, ou dont l'audit et les sorties ne sont plus
/// protégés (déclencheur absent ou désactivé). Le message dit quoi faire ; aucun DDL n'est tenté.
pub(crate) fn check(c: &mut Client, location: &str) -> R<()> {
    let Some(list) = applied(c)? else {
        return Err(format!(
            "PostgreSQL {location} : schéma absent (table gorp_migrations introuvable) ; appliquer les migrations de deploy/postgres, ou `raidee server db migrate` en développement"
        ));
    };
    let st = compare("postgres", location.to_string(), list);
    if !st.unknown.is_empty() {
        return Err(format!(
            "PostgreSQL {location} : schéma plus récent que ce binaire (migrations inconnues : {}) ; mettre à jour raidee-server",
            st.unknown.join(", ")
        ));
    }
    if !st.missing.is_empty() {
        return Err(format!(
            "PostgreSQL {location} : schéma en retard (migrations manquantes : {}) ; appliquer les migrations de deploy/postgres",
            st.missing.join(", ")
        ));
    }
    let rows = c
        .query(
            "SELECT t.tgname::text FROM pg_trigger t
             WHERE t.tgrelid IN (to_regclass('audit_entries'), to_regclass('mission_outputs'))
               AND NOT t.tgisinternal AND t.tgenabled IN ('O', 'A')",
            &[],
        )
        .map_err(pe)?;
    let active: Vec<String> = rows.iter().map(|r| r.get(0)).collect();
    let off: Vec<&str> = APPEND_ONLY_TRIGGERS.iter().copied().filter(|t| !active.iter().any(|a| a == t)).collect();
    if !off.is_empty() {
        return Err(format!("PostgreSQL {location} : protection d'ajout seul inactive ({}) : refus de démarrer (I8)", off.join(", ")));
    }
    let default: bool = c.query_one("SELECT EXISTS (SELECT 1 FROM groups WHERE name = 'default')", &[]).map_err(pe)?.get(0);
    if !default {
        return Err(format!("PostgreSQL {location} : groupe « default » absent (migration v0004 ?)"));
    }
    Ok(())
}

/// Applique les migrations manquantes, dans l'ordre, une transaction par fichier, notée dans
/// `gorp_migrations` comme le fait sql-migrate. Refuse une base en avance ou trouée.
pub(crate) fn apply_all(c: &mut Client) -> R<Vec<String>> {
    c.batch_execute(TRACKING_DDL).map_err(pe)?;
    let mut done = Vec::new();
    for (name, sql) in MIGRATIONS {
        let (up, _) = sections(name, sql)?;
        let mut tx = c.transaction().map_err(pe)?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATE_LOCK]).map_err(pe)?;
        let list: Vec<String> = tx.query("SELECT id FROM gorp_migrations", &[]).map_err(pe)?.iter().map(|r| r.get(0)).collect();
        let st = compare("postgres", String::new(), list.clone());
        if !st.unknown.is_empty() {
            return Err(format!("schéma plus récent que ce binaire (migrations inconnues : {})", st.unknown.join(", ")));
        }
        if list.iter().any(|a| a == name) {
            continue;
        }
        // un fichier plus récent déjà appliqué alors que celui-ci manque : base incohérente
        if list.iter().any(|a| a.as_str() > *name) {
            return Err(format!("{name} manque alors que des migrations plus récentes sont appliquées : base incohérente"));
        }
        tx.batch_execute(&up).map_err(|e| format!("{name} : {}", pe(e)))?;
        tx.execute("INSERT INTO gorp_migrations (id, applied_at) VALUES ($1, now())", &[name]).map_err(pe)?;
        tx.commit().map_err(pe)?;
        done.push(name.to_string());
    }
    Ok(done)
}

/// Défait toutes les migrations (sections Down, en ordre inverse). Tests seulement : vérifie que
/// chaque Down défait exactement son Up (Down défait Up, Down sans orphelin).
#[cfg(test)]
pub(crate) fn rollback_all(c: &mut Client) -> R<()> {
    for (name, sql) in MIGRATIONS.iter().rev() {
        let (_, down) = sections(name, sql)?;
        let mut tx = c.transaction().map_err(pe)?;
        tx.batch_execute(&down).map_err(|e| format!("{name} (down) : {}", pe(e)))?;
        tx.execute("DELETE FROM gorp_migrations WHERE id = $1", &[name]).map_err(pe)?;
        tx.commit().map_err(pe)?;
    }
    Ok(())
}

/// `raidee server db migrate` : applique les migrations manquantes. SQLite : rien à faire (le
/// schéma est créé et migré à l'ouverture).
pub fn migrate(storage: Option<&StorageSection>, data_dir: &std::path::Path) -> R<DbStatus> {
    match storage.map(|s| s.validate()).transpose()? {
        None | Some(crate::state::BackendKind::Sqlite) => {
            let path = data_dir.join("raidee.db");
            super::Store::open_with(storage, data_dir, false, Box::new(|_: &str| {}))?;
            Ok(DbStatus { backend: "sqlite", location: path.display().to_string(), missing: vec![], unknown: vec![], applied: vec![] })
        }
        Some(crate::state::BackendKind::Postgres) => {
            let conn = super::pg_conn::Connector::from_section(storage.ok_or("[storage] absent")?)?;
            let mut c = conn.connect()?;
            let done = apply_all(&mut c)?;
            check(&mut c, &conn.describe)?;
            Ok(compare("postgres", conn.describe.clone(), done))
        }
    }
}

/// `raidee server db status` : où en est le schéma.
pub fn status(storage: Option<&StorageSection>, data_dir: &std::path::Path) -> R<DbStatus> {
    match storage.map(|s| s.validate()).transpose()? {
        None | Some(crate::state::BackendKind::Sqlite) => {
            let path = data_dir.join("raidee.db");
            Ok(DbStatus { backend: "sqlite", location: path.display().to_string(), missing: vec![], unknown: vec![], applied: vec![] })
        }
        Some(crate::state::BackendKind::Postgres) => {
            let conn = super::pg_conn::Connector::from_section(storage.ok_or("[storage] absent")?)?;
            let mut c = conn.connect()?;
            let list = applied(&mut c)?.unwrap_or_default();
            Ok(compare("postgres", conn.describe.clone(), list))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Les règles maison des migrations (conventions sql-migrate) qu'un test peut vérifier
    /// sans base : un fichier qui les enfreint ne part pas en revue.
    #[test]
    fn migrations_follow_the_house_rules() {
        for (i, (name, sql)) in MIGRATIONS.iter().enumerate() {
            assert_eq!(*name, format!("v{:04}.sql", i + 1), "noms séquentiels : noms séquentiels");
            let (up, down) = sections(name, sql).expect("Up et Down présents : Up et Down");
            let code: String = sql.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n").to_uppercase();
            for (bad, rule) in [
                ("DEFAULT NULL", "pas de DEFAULT NULL"),
                ("IF NOT EXISTS", "pas de IF [NOT] EXISTS"),
                ("IF EXISTS", "pas de IF [NOT] EXISTS"),
                ("TIMETZ", "pas de TIMETZ"),
                ("OWNER TO", "pas de OWNER TO"),
                ("PUBLIC.", "pas de schéma public explicite"),
                ("SERIAL", "pas de serial"),
                ("VARCHAR", "TEXT + CHECK"),
                (" TIMESTAMP ", "TIMESTAMPTZ"),
                ("CREATE EXTENSION", "extensions dans admin/"),
            ] {
                assert!(!code.contains(bad), "{name} : {bad} ({rule})");
            }
            if code.contains("CREATE FUNCTION") {
                assert!(
                    sql.contains("-- +migrate StatementBegin") && sql.contains("-- +migrate StatementEnd"),
                    "{name} : procédures entre StatementBegin/End"
                );
                assert!(!code.contains("CREATE TABLE"), "{name} : une procédure stockée a son propre fichier");
            }
            assert!(!up.is_empty() && !down.is_empty());
        }
    }

    #[test]
    fn misplaced_sql_and_unknown_directives_are_refused() {
        assert!(sections("x", "CREATE TABLE a (id int);\n-- +migrate Up\nSELECT 1;\n-- +migrate Down\nSELECT 1;\n").is_err());
        assert!(sections("x", "-- +migrate Up notransaction\nSELECT 1;\n-- +migrate Down\nSELECT 1;\n").is_err());
        assert!(sections("x", "-- +migrate Up\nSELECT 1;\n").is_err(), "Down manquant");
        assert!(sections("x", "-- +migrate Down\nSELECT 1;\n-- +migrate Up\nSELECT 1;\n").is_err(), "Down avant Up");
        let (up, down) = sections("x", "-- c\n-- +migrate Up\nSELECT 1;\n-- +migrate Down\nSELECT 2;\n").expect("ok");
        assert_eq!((up.trim(), down.trim()), ("SELECT 1;", "SELECT 2;"));
    }
}

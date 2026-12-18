//! Plugin `sql` : diagnostiquer une base PostgreSQL, en lecture seule (capacité `sql-ro`).
//!
//! `sql query "<SELECT …>" [--max-rows N] [--json]`  une requête de lecture de l'agent
//! `sql activity [--all]`                             sessions (pg_stat_activity)
//! `sql locks`                                        chaînes de blocage (pg_blocking_pids)
//! `sql tables [--name schéma]`                       tailles, tuples morts, derniers VACUUM/ANALYZE
//! `sql databases`                                    tailles, connexions, âge des XID
//! `sql settings [--name motif]`                      paramètres modifiés (ou filtrés par nom)
//! `sql replication`                                  émetteurs, récepteur, slots, retard
//!
//! Le plugin ne choisit ni la base ni le compte (la cible les fixe) et ne contourne aucune
//! garantie : toute requête, y compris les siennes, passe par `SqlRo::query` (transaction
//! READ ONLY annulée, instruction unique, plafonds, compte vérifié). Sortie texte (colonnes
//! séparées par des tabulations, pour `awk -F'\t'`) ou JSON Lines avec `--json` (pour `jq`).
//! Une troncature est signalée sur la sortie d'erreur.

use raidee_plugin_api::{ArgKind, ArgSpec, CapSet, Effect, Invocation, Output, OutputKind, Plugin, SqlRows, Tool, ToolError, ToolSpec};
use serde_json::{Map, Value};

/// Le plugin.
pub struct Sql;

impl Plugin for Sql {
    fn name(&self) -> &'static str {
        "sql"
    }
    fn tools(&self) -> Vec<Box<dyn Tool>> {
        vec![Box::new(SqlTool)]
    }
}

/// L'outil `sql`.
pub struct SqlTool;

static SQL_SPEC: ToolSpec = ToolSpec {
    name: "sql",
    summary: "PostgreSQL en lecture : query, activity, locks, tables, databases, settings, replication",
    args: &[
        ArgSpec {
            short: None,
            name: "verb",
            kind: ArgKind::Enum(&["query", "activity", "locks", "tables", "databases", "settings", "replication"]),
            required: true,
            help: "action",
        },
        // Texte libre par nature : sa longueur et sa forme (une instruction de lecture) sont
        // bornées par la capacité, qui refuse tout le reste.
        ArgSpec {
            short: None,
            name: "query",
            kind: ArgKind::Str { pattern: r"(?s)[^\x00]+" },
            required: false,
            help: "requête (query) : SELECT, WITH, VALUES, TABLE, SHOW ou EXPLAIN",
        },
        ArgSpec {
            short: None,
            name: "name",
            kind: ArgKind::Str { pattern: r"[A-Za-z0-9_.%]{1,128}" },
            required: false,
            help: "schéma (tables) ou motif LIKE de nom (settings)",
        },
        ArgSpec {
            short: None,
            name: "max-rows",
            kind: ArgKind::Int { min: 1, max: 100_000 },
            required: false,
            help: "lignes au plus (défaut 200 ; plafonné par la cible)",
        },
        ArgSpec { short: Some('a'), name: "all", kind: ArgKind::Flag, required: false, help: "activity : sessions inactives comprises" },
        ArgSpec { short: None, name: "json", kind: ArgKind::Flag, required: false, help: "un objet JSON par ligne (pour jq)" },
    ],
    caps: &["sql-ro"],
    effect: Effect::Read,
    output: OutputKind::Text,
};

const ACTIVITY: &str = r"SELECT pid, usename::text AS user, datname::text AS db, application_name AS app,
  client_addr::text AS client, state, wait_event_type, wait_event, backend_type,
  date_trunc('second', now() - xact_start)::text AS xact_age,
  date_trunc('second', now() - query_start)::text AS query_age,
  left(regexp_replace(query, '\s+', ' ', 'g'), 300) AS query
FROM pg_stat_activity
WHERE pid <> pg_backend_pid() AND ($1::text = 'all' OR (state IS DISTINCT FROM 'idle' AND backend_type = 'client backend'))
ORDER BY query_start NULLS LAST";

const LOCKS: &str = r"SELECT a.pid AS blocked_pid, a.usename::text AS blocked_user,
  date_trunc('second', now() - a.query_start)::text AS waiting,
  left(regexp_replace(a.query, '\s+', ' ', 'g'), 200) AS blocked_query,
  b.pid AS blocking_pid, b.usename::text AS blocking_user, b.state AS blocking_state,
  date_trunc('second', now() - b.xact_start)::text AS blocking_xact_age,
  left(regexp_replace(b.query, '\s+', ' ', 'g'), 200) AS blocking_query
FROM pg_stat_activity a
CROSS JOIN LATERAL unnest(pg_blocking_pids(a.pid)) AS bp(pid)
JOIN pg_stat_activity b ON b.pid = bp.pid
ORDER BY a.query_start";

const TABLES: &str = r"SELECT schemaname::text AS schema, relname::text AS table,
  pg_total_relation_size(relid) AS total_bytes, pg_size_pretty(pg_total_relation_size(relid)) AS total,
  n_live_tup AS live, n_dead_tup AS dead, seq_scan, idx_scan,
  last_vacuum::text, last_autovacuum::text, last_analyze::text, last_autoanalyze::text
FROM pg_stat_user_tables
WHERE $1::text = '' OR schemaname = $1::text
ORDER BY pg_total_relation_size(relid) DESC";

const DATABASES: &str = r"SELECT d.datname::text AS db,
  CASE WHEN has_database_privilege(d.oid, 'CONNECT') THEN pg_database_size(d.oid) END AS bytes,
  CASE WHEN has_database_privilege(d.oid, 'CONNECT') THEN pg_size_pretty(pg_database_size(d.oid)) END AS size,
  s.numbackends AS connections, age(d.datfrozenxid) AS xid_age, s.xact_commit, s.xact_rollback,
  s.deadlocks, s.temp_bytes, s.conflicts
FROM pg_database d LEFT JOIN pg_stat_database s ON s.datid = d.oid
WHERE NOT d.datistemplate
ORDER BY 2 DESC NULLS LAST";

const SETTINGS: &str = r"SELECT name, setting, unit, source, pending_restart
FROM pg_settings
WHERE CASE WHEN $1::text = '' THEN source NOT IN ('default', 'override') ELSE name LIKE $1::text END
ORDER BY name";

const REPLICATION: &str = r"WITH lsn AS (
  SELECT CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_lsn() END AS cur)
SELECT 'sender' AS kind, application_name AS name, client_addr::text AS peer, state, sync_state AS mode,
  pg_wal_lsn_diff(lsn.cur, replay_lsn)::bigint AS lag_bytes, replay_lag::text AS lag
FROM pg_stat_replication, lsn
UNION ALL
SELECT 'receiver', slot_name::text, sender_host, status, NULL, NULL,
  date_trunc('second', now() - last_msg_receipt_time)::text
FROM pg_stat_wal_receiver
UNION ALL
SELECT 'slot', slot_name::text, database::text, CASE WHEN active THEN 'active' ELSE 'inactive' END, slot_type,
  pg_wal_lsn_diff(lsn.cur, restart_lsn)::bigint, NULL
FROM pg_replication_slots, lsn";

impl Tool for SqlTool {
    fn spec(&self) -> &ToolSpec {
        &SQL_SPEC
    }

    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let db = caps.sql()?;
        let verb = inv.get("verb").unwrap_or("");
        let max_rows = inv.get("max-rows").and_then(|n| n.parse::<u64>().ok()).unwrap_or(200);
        let name = inv.get("name").unwrap_or("");
        if verb != "query" && inv.get("query").is_some() {
            return Err(ToolError::BadArg(format!("{verb} ne prend pas de requête (voir `sql query`)")));
        }
        if !matches!(verb, "tables" | "settings") && inv.get("name").is_some() {
            return Err(ToolError::BadArg("--name : seulement pour tables et settings".into()));
        }
        let rows = match verb {
            "query" => {
                let q = inv.get("query").ok_or_else(|| ToolError::BadArg("sql query \"SELECT …\"".into()))?;
                db.query(q, &[], max_rows)?
            }
            "activity" => db.query(ACTIVITY, &[if inv.flag("all") { "all" } else { "" }], max_rows)?,
            "locks" => db.query(LOCKS, &[], max_rows)?,
            "tables" => db.query(TABLES, &[name], max_rows)?,
            "databases" => db.query(DATABASES, &[], max_rows)?,
            "settings" => db.query(SETTINGS, &[name], max_rows)?,
            "replication" => db.query(REPLICATION, &[], max_rows)?,
            other => return Err(ToolError::BadArg(format!("action inconnue : {other}"))),
        };
        Ok(render(&rows, inv.flag("json")))
    }
}

/// Une valeur JSON typée d'après le type PostgreSQL de sa colonne (texte sinon).
fn typed(type_name: &str, v: &str) -> Value {
    match type_name {
        "int2" | "int4" | "int8" | "oid" | "xid" => v.parse::<i64>().map(Value::from).unwrap_or_else(|_| Value::from(v)),
        "float4" | "float8" | "numeric" => match v.parse::<f64>() {
            // un numeric au-delà de la précision d'un f64 reste une chaîne exacte
            Ok(f) if f.is_finite() && (type_name != "numeric" || f.to_string() == v) => Value::from(f),
            _ => Value::from(v),
        },
        "bool" => match v {
            "t" | "true" => Value::Bool(true),
            "f" | "false" => Value::Bool(false),
            _ => Value::from(v),
        },
        "json" | "jsonb" => serde_json::from_str(v).unwrap_or_else(|_| Value::from(v)),
        _ => Value::from(v),
    }
}

/// Une cellule en texte : tabulations et retours à la ligne échappés (une ligne = un
/// enregistrement), `NULL` pour l'absence de valeur.
fn cell(v: &Option<String>) -> String {
    match v {
        None => "NULL".into(),
        Some(s) => s.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n").replace('\r', "\\r"),
    }
}

fn render(rows: &SqlRows, json: bool) -> Output {
    let mut out = String::new();
    if json {
        // noms en double (SELECT 1 AS a, 2 AS a) : suffixe _2, _3… pour ne rien perdre
        let mut names: Vec<String> = Vec::new();
        for c in &rows.columns {
            let mut n = c.name.clone();
            let mut k = 2;
            while names.contains(&n) {
                n = format!("{}_{k}", c.name);
                k += 1;
            }
            names.push(n);
        }
        for r in &rows.rows {
            let mut m = Map::new();
            for ((n, c), v) in names.iter().zip(&rows.columns).zip(r) {
                m.insert(n.clone(), v.as_deref().map_or(Value::Null, |v| typed(&c.type_name, v)));
            }
            out.push_str(&Value::Object(m).to_string());
            out.push('\n');
        }
    } else {
        out.push_str(&rows.columns.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join("\t"));
        out.push('\n');
        for r in &rows.rows {
            out.push_str(&r.iter().map(cell).collect::<Vec<_>>().join("\t"));
            out.push('\n');
        }
    }
    let mut o = Output::text(out);
    if let Some(t) = &rows.truncated {
        o.stderr = format!("sql : résultat tronqué ({t}) : affiner la requête ou --max-rows\n").into_bytes();
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use raidee_plugin_api::{SqlColumn, SqlRo, parse_args};
    use std::sync::Mutex;

    /// Une base factice : enregistre les requêtes reçues.
    #[derive(Default)]
    struct Fake {
        seen: Mutex<Vec<(String, Vec<String>, u64)>>,
    }

    impl SqlRo for Fake {
        fn query(&self, sql: &str, params: &[&str], max_rows: u64) -> Result<SqlRows, ToolError> {
            self.seen.lock().expect("verrou").push((sql.to_string(), params.iter().map(|p| p.to_string()).collect(), max_rows));
            Ok(SqlRows {
                columns: vec![
                    SqlColumn { name: "a".into(), type_name: "int8".into() },
                    SqlColumn { name: "a".into(), type_name: "text".into() },
                    SqlColumn { name: "j".into(), type_name: "jsonb".into() },
                    SqlColumn { name: "b".into(), type_name: "bool".into() },
                    SqlColumn { name: "n".into(), type_name: "numeric".into() },
                ],
                rows: vec![vec![
                    Some("42".into()),
                    Some("x\ty\nz".into()),
                    Some(r#"{"k":1}"#.into()),
                    Some("t".into()),
                    Some("123456789012345678901234567890.5".into()),
                ]],
                truncated: Some("plus de 1 lignes".into()),
            })
        }
        fn check(&self) -> Result<String, ToolError> {
            Ok("ok".into())
        }
    }

    fn run(fake: &Fake, args: &[&str]) -> Result<Output, ToolError> {
        let inv = parse_args(&SQL_SPEC, &args.iter().map(|s| s.to_string()).collect::<Vec<_>>())?;
        let caps = CapSet { sql: Some(fake), ..CapSet::default() };
        SqlTool.run(&inv, &caps)
    }

    #[test]
    fn query_transmise_telle_quelle_et_bornee() {
        let f = Fake::default();
        let o = run(&f, &["query", "SELECT 1; DROP TABLE x", "--max-rows", "5"]).expect("test");
        // le plugin ne filtre pas : c'est la capacité qui refuse (ici factice)
        assert_eq!(f.seen.lock().expect("verrou")[0], ("SELECT 1; DROP TABLE x".into(), vec![], 5));
        let text = String::from_utf8(o.stdout).expect("test");
        assert_eq!(text.lines().next(), Some("a\ta\tj\tb\tn"));
        assert!(text.contains("x\\ty\\nz"), "{text}");
        assert!(String::from_utf8(o.stderr).expect("test").contains("tronqué"));
        assert!(run(&f, &["query", "SELECT 1", "--max-rows", "1000000"]).is_err());
    }

    #[test]
    fn json_type_les_valeurs() {
        let f = Fake::default();
        let o = run(&f, &["query", "SELECT 1", "--json"]).expect("test");
        let v: Value = serde_json::from_slice(&o.stdout).expect("test");
        assert_eq!(v["a"], 42);
        assert_eq!(v["a_2"], "x\ty\nz");
        assert_eq!(v["j"]["k"], 1);
        assert_eq!(v["b"], true);
        assert_eq!(v["n"], "123456789012345678901234567890.5");
    }

    #[test]
    fn verbes_fixes_parametres_lies() {
        let f = Fake::default();
        run(&f, &["settings", "--name", "work_%"]).expect("test");
        run(&f, &["tables", "--name", "public"]).expect("test");
        run(&f, &["activity", "--all"]).expect("test");
        let seen = f.seen.lock().expect("verrou");
        assert_eq!(seen[0].1, vec!["work_%".to_string()]);
        assert!(!seen[0].0.contains("work_"), "le filtre est un paramètre, pas du SQL concaténé");
        assert_eq!(seen[1].1, vec!["public".to_string()]);
        assert_eq!(seen[2].1, vec!["all".to_string()]);
    }

    #[test]
    fn arguments_hors_bornes_refuses() {
        let f = Fake::default();
        // injection par le filtre : refusée par le motif
        assert!(run(&f, &["settings", "--name", "x' OR 1=1 --"]).is_err());
        // un verbe fixe n'accepte pas de requête libre
        assert!(run(&f, &["activity", "SELECT 1"]).is_err());
        assert!(run(&f, &["locks", "--name", "x"]).is_err());
        assert!(run(&f, &["query"]).is_err());
        assert!(run(&f, &["drop"]).is_err());
        assert!(f.seen.lock().expect("verrou").is_empty());
    }

    #[test]
    fn sans_capacite_pas_d_acces() {
        let inv = parse_args(&SQL_SPEC, &["locks".to_string()]).expect("test");
        assert!(matches!(SqlTool.run(&inv, &CapSet::default()), Err(ToolError::MissingCap("sql-ro"))));
    }
}

//! Tests du stockage, joués sur les DEUX moteurs.
//!
//! Chaque test partagé est une fonction `fn(&Store)` ; la macro `both!` en fait un test SQLite
//! (toujours joué) et un test PostgreSQL, ignoré par défaut (il apparaît comme « ignored » dans le
//! résumé de `cargo test`) : `scripts/pg-test.sh` démarre une base jetable, exporte
//! `RAIDEE_TEST_PG_DSN` et les joue avec `--include-ignored`. Chaque test PostgreSQL a son propre
//! schéma, migré par les fichiers de `deploy/postgres`, supprimé à la fin.

use super::*;
use crate::inventory::Inventory;

fn sqlite_store() -> Store {
    Store::open(Path::new(":memory:")).expect("open")
}

/// Un stockage PostgreSQL sur un schéma neuf, supprimé à la fin du test.
pub(crate) struct PgTest {
    store: Store,
    dsn: String,
    schema: String,
}

impl std::ops::Deref for PgTest {
    type Target = Store;
    fn deref(&self) -> &Store {
        &self.store
    }
}

impl Drop for PgTest {
    fn drop(&mut self) {
        if let Ok((mut c, _)) = pg::test_client(&self.dsn, "public") {
            let _ = c.batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema));
        }
    }
}

fn pg_dsn() -> String {
    std::env::var("RAIDEE_TEST_PG_DSN").expect("RAIDEE_TEST_PG_DSN absent : DSN d'une base PostgreSQL jetable (voir scripts/pg-test.sh)")
}

fn new_schema() -> String {
    format!("t_{}", &sha256_hex(random_b64(16).as_bytes())[..16])
}

fn pg_store() -> PgTest {
    let (dsn, schema) = (pg_dsn(), new_schema());
    let b = pg::open_test(&dsn, &schema).expect("base de test");
    PgTest { store: Store { b: Box::new(b), replica: None }, dsn, schema }
}

macro_rules! both {
    ($($name:ident),* $(,)?) => {
        mod on_sqlite {
            $( #[test] fn $name() { super::$name(&super::sqlite_store()) } )*
        }
        mod on_postgres {
            $(
                #[test]
                #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
                fn $name() { super::$name(&super::pg_store()) }
            )*
        }
    };
}

both!(
    tokens_are_hashed_and_resolvable,
    several_tokens_each_valid_and_revocable_alone,
    rotation_replaces_the_token_atomically,
    tokens_of_another_user_are_out_of_reach,
    token_count_and_labels_are_bounded,
    mission_outputs_are_kept_once_and_never_altered,
    feed_history_only_returns_listed_kinds_in_order,
    join_token_is_single_use,
    enrollment_lands_in_the_token_group_and_keeps_it,
    enrollment_uses_the_declared_placement,
    attack_token_group_conflicting_with_inventory_is_refused_without_effect,
    attack_token_for_a_deleted_group_is_refused,
    groups_cannot_be_deleted_while_used_and_default_never,
    audit_chain_verifies_and_is_append_only,
    proposal_transitions_are_atomic,
    expired_proposals_cannot_be_approved,
    apply_policy_resolution,
    user_names_cannot_impersonate_a_policy,
    raidlet_listing_and_status,
    inventory_apply_creates_then_is_idempotent,
    inventory_dry_run_writes_nothing,
    inventory_attack_one_bad_entry_rejects_the_whole_file,
    inventory_prune_removes_undeclared_but_never_default,
    inventory_and_its_audit_are_one_transaction,
);

fn audit_table(s: &Store) -> &'static str {
    if s.kind() == "postgres" { "audit_entries" } else { "audit" }
}

/// L'erreur vient bien du déclencheur d'ajout seul (et pas d'une faute de SQL du test).
fn append_only_refusal(r: R<u64>) -> bool {
    r.is_err_and(|m| m.contains("ajout seul") || m.contains("append-only"))
}

fn tokens_are_hashed_and_resolvable(s: &Store) {
    let t = s.user_add("alice", Role::Admin).expect("add");
    let (name, role, _) = s.user_by_token(&t).expect("q").expect("connu");
    assert_eq!((name.as_str(), role), ("alice", Role::Admin));
    assert_eq!(s.user_by_token("raidee_faux").expect("q"), None);
    // le jeton n'est stocké que haché
    let stored = s.raw_execute(&format!("UPDATE user_tokens SET label = label WHERE token_hash = '{t}'")).expect("q");
    assert_eq!(stored, 0);
    let hashed =
        s.raw_execute(&format!("UPDATE user_tokens SET label = label WHERE token_hash = '{}'", sha256_hex(t.as_bytes()))).expect("q");
    assert_eq!(hashed, 1);
}

// ── plusieurs jetons par utilisateur (ADR 0018) : ce qui doit marcher, ce qui est refusé ──

fn several_tokens_each_valid_and_revocable_alone(s: &Store) {
    let t1 = s.user_add("alice", Role::Operator).expect("add");
    let (id2, t2) = s.token_create("alice", "laptop").expect("create");
    assert!(s.user_by_token(&t1).expect("q").is_some());
    assert!(s.user_by_token(&t2).expect("q").is_some());
    assert_eq!(s.tokens("alice").expect("ls").len(), 2);
    assert!(s.token_revoke("alice", &id2).expect("revoke"));
    assert_eq!(s.user_by_token(&t2).expect("q"), None, "jeton révoqué : refusé aussitôt");
    assert!(s.user_by_token(&t1).expect("q").is_some(), "les autres jetons restent valides");
    assert!(!s.token_revoke("alice", &id2).expect("revoke"), "révoquer deux fois : sans effet");
    let (id3, _) = s.token_create("alice", "ci").expect("create");
    assert_eq!(s.token_revoke_others("alice", &id3).expect("others"), 1);
    assert_eq!(s.user_by_token(&t1).expect("q"), None);
}

fn rotation_replaces_the_token_atomically(s: &Store) {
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

fn tokens_of_another_user_are_out_of_reach(s: &Store) {
    let ta = s.user_add("alice", Role::Admin).expect("add");
    let tb = s.user_add("bob", Role::Viewer).expect("add");
    let (_, _, ida) = s.user_by_token(&ta).expect("q").expect("connu");
    // bob connaît l'id d'un jeton d'alice : ni rotation ni révocation, et rien ne change
    assert!(s.token_rotate("bob", &ida).is_err());
    assert!(!s.token_revoke("bob", &ida).expect("revoke"));
    assert!(s.user_by_token(&ta).expect("q").is_some());
    assert!(s.tokens("bob").expect("ls").iter().all(|(id, _, _)| id != &ida), "la liste ne montre que ses propres jetons");
    assert!(s.user_by_token(&tb).expect("q").is_some());
    assert_eq!(s.users().expect("users"), [("alice".to_string(), "admin".to_string()), ("bob".into(), "viewer".into())]);
}

fn token_count_and_labels_are_bounded(s: &Store) {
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
    assert!(s.user_add("alice", Role::Admin).is_err(), "utilisateur en double : refusé");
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

fn mission_outputs_are_kept_once_and_never_altered(s: &Store) {
    s.mission_output_put(&output("m-1")).expect("put");
    let got = s.mission_output("m-1").expect("get").expect("présente");
    assert_eq!((got.stdout.as_str(), got.principal.as_str(), got.redactions), ("ok\n", "alice", 1));
    assert!(got.created > 0);
    assert!(s.mission_output_put(&output("m-1")).is_err(), "une deuxième sortie pour la même mission : refusée");
    assert!(append_only_refusal(s.raw_execute("UPDATE mission_outputs SET principal = 'mallory'")), "retouche : refusée");
    assert!(append_only_refusal(s.raw_execute("DELETE FROM mission_outputs")), "effacement : refusé");
    assert_eq!(s.mission_output("m-1").expect("get").expect("présente").stdout, "ok\n");
    assert_eq!(s.mission_output("m-inconnue").expect("get"), None);
    // sortie binaire (NUL, octets de contrôle, UTF-8 multi-octets) : gardée à l'octet près
    let raw = MissionOutput { stdout: "a\0b\u{1}c é ✓\n".into(), stderr: "\0".into(), ..output("m-2") };
    s.mission_output_put(&raw).expect("put");
    let got = s.mission_output("m-2").expect("get").expect("présente");
    assert_eq!((got.stdout, got.stderr), (raw.stdout, raw.stderr));
}

fn feed_history_only_returns_listed_kinds_in_order(s: &Store) {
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
    let all = s.audit_list(3).expect("list");
    assert_eq!(all.iter().map(|r| r.event.as_str()).collect::<Vec<_>>(), ["access.denied", "mission.result", "token.created"]);
    assert_eq!(all[0].detail, serde_json::json!({"action": "users"}));
}

fn join_token_is_single_use(s: &Store) {
    let (secret, _) = s.join_create("srv1", 3600, true, None, "admin").expect("create");
    assert!(s.enroll("srv1", "mauvais", "pk").is_err());
    assert_eq!(s.enroll("srv1", &secret, "pk").expect("enroll"), ("approved", "default".into()));
    assert!(s.enroll("srv1", &secret, "pk").is_err(), "réutilisation");
    assert!(s.enroll("inconnu", &secret, "pk").is_err(), "aucun jeton pour ce nom");
    let (secret, _) = s.join_create("srv2", -1, true, None, "admin").expect("create");
    assert!(s.enroll("srv2", &secret, "pk").is_err(), "expiré");
}

fn enrollment_lands_in_the_token_group_and_keeps_it(s: &Store) {
    s.group_create("prod", "", "admin").expect("g");
    let (secret, _) = s.join_create("web1", 3600, false, Some("prod"), "admin").expect("create");
    assert_eq!(s.enroll("web1", &secret, "pk1").expect("enroll"), ("pending", "prod".into()));
    assert_eq!(s.raidlet("web1").expect("q").expect("row").group, "prod");
    // ré-enrôlement (nouvelle clé, jeton sans groupe) : le groupe ne retombe PAS dans default
    let (secret, _) = s.join_create("web1", 3600, true, None, "admin").expect("create");
    assert_eq!(s.enroll("web1", &secret, "pk2").expect("enroll"), ("approved", "prod".into()));
    let r = s.raidlet("web1").expect("q").expect("row");
    assert_eq!((r.pubkey.as_str(), r.status.as_str()), ("pk2", "approved"), "la nouvelle clé remplace l'ancienne");
}

fn enrollment_uses_the_declared_placement(s: &Store) {
    s.group_create("dev", "", "admin").expect("g");
    assert!(s.raidlet_group_set("app7", "dev", "admin").expect("place"), "placement d'un raidlet pas encore enrôlé");
    let (secret, _) = s.join_create("app7", 3600, true, None, "admin").expect("create");
    assert_eq!(s.enroll("app7", &secret, "pk").expect("enroll").1, "dev");
}

fn attack_token_group_conflicting_with_inventory_is_refused_without_effect(s: &Store) {
    s.group_create("dev", "", "admin").expect("g");
    s.group_create("prod", "", "admin").expect("g");
    s.policy_set("group:dev", Some(ApplyMode::Danger), "admin").expect("p");
    s.raidlet_group_set("db1", "prod", "admin").expect("place");
    // un jeton émis pour le groupe danger ne détourne pas un raidlet que l'inventaire met en prod
    let (secret, _) = s.join_create("db1", 3600, true, Some("dev"), "admin").expect("create");
    assert!(s.enroll("db1", &secret, "pk").is_err());
    assert!(s.raidlet("db1").expect("q").is_none(), "rien enregistré");
    assert_eq!(s.raidlet_group("db1").expect("g"), "prod");
    // le jeton n'est pas consommé par le refus : l'admin corrige l'un ou l'autre
    s.raidlet_group_set("db1", "dev", "admin").expect("place");
    assert!(s.enroll("db1", &secret, "pk").is_ok());
}

fn attack_token_for_a_deleted_group_is_refused(s: &Store) {
    s.group_create("tmp", "", "admin").expect("g");
    let (secret, _) = s.join_create("x1", 3600, true, Some("tmp"), "admin").expect("create");
    assert_eq!(s.group_delete("tmp").expect("del"), GroupDelete::Deleted);
    assert!(s.enroll("x1", &secret, "pk").is_err());
    assert!(s.raidlet("x1").expect("q").is_none());
    if s.kind() == "postgres" {
        // PostgreSQL : le jeton est parti avec son groupe (ON DELETE CASCADE) ; recréer un groupe du
        // même nom ne le ressuscite pas (SQLite garde le nom en texte : il revivrait)
        s.group_create("tmp", "", "admin").expect("g");
        assert!(s.enroll("x1", &secret, "pk").is_err());
    }
}

fn groups_cannot_be_deleted_while_used_and_default_never(s: &Store) {
    assert_eq!(s.group_delete("default").expect("del"), GroupDelete::Protected);
    assert_eq!(s.group_delete("nope").expect("del"), GroupDelete::NotFound);
    s.group_create("prod", "Production", "admin").expect("g");
    assert!(!s.group_create("prod", "", "admin").expect("g"), "déjà là");
    assert!(!s.raidlet_group_set("r1", "inconnu", "admin").expect("place"), "groupe inexistant : rien n'est écrit");
    assert_eq!(s.raidlet_group("r1").expect("g"), "default");
    s.raidlet_group_set("r1", "prod", "admin").expect("place");
    s.policy_set("group:prod", Some(ApplyMode::Off), "admin").expect("p");
    assert_eq!(s.group_delete("prod").expect("del"), GroupDelete::NotEmpty(1));
    assert!(s.raw_execute("DELETE FROM groups WHERE name = 'prod'").is_err(), "clé étrangère : même en SQL direct");
    s.raidlet_group_set("r1", "default", "admin").expect("place");
    assert_eq!(s.group_delete("prod").expect("del"), GroupDelete::Deleted);
    assert!(s.policies().expect("p").is_empty(), "sa politique part avec lui");
    s.group_create("staging", "", "admin").expect("g");
    assert!(s.group_describe("staging", "Pré-production").expect("d"));
    assert!(!s.group_describe("nope", "x").expect("d"));
    assert_eq!(s.groups().expect("groups").iter().find(|g| g.name == "default").map(|g| g.description.as_str()), Some("Default pool"));
    s.raidlet_group_set("r1", "staging", "admin").expect("place");
    let g = s.groups().expect("groups");
    assert_eq!(g.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["default", "staging"]);
    assert_eq!(g[1].description, "Pré-production");
    assert_eq!(g[1].members[0].name, "r1");
    assert!(!g[1].members[0].enrolled, "placé d'avance, pas encore enrôlé");
    assert!(s.group_exists("staging").expect("q") && !s.group_exists("prod").expect("q"));
}

fn audit_chain_verifies_and_is_append_only(s: &Store) {
    s.audit("a", "x", serde_json::json!({"k": 1})).expect("a");
    s.audit("b", "y", serde_json::json!({})).expect("b");
    // un détail riche : clés dans le désordre, unicode, nombres, imbrication (le moteur peut
    // réordonner ou reformater le JSON stocké ; la chaîne doit rester vérifiable)
    s.audit(
        "raidlet:r1",
        "z",
        serde_json::json!({"z": [1, 2.5, -3, 1e300, 0.1, 18446744073709551615u64], "a": {"é": "✓ \"q\" \\ \n", "b": null, "c": true}, "": ""}),
    )
    .expect("c");
    assert_eq!(s.audit_verify().expect("verify"), 3);
    let t = audit_table(s);
    assert!(append_only_refusal(s.raw_execute(&format!("DELETE FROM {t}"))));
    assert!(append_only_refusal(s.raw_execute(&format!("UPDATE {t} SET event='z'"))));
    assert_eq!(s.audit_verify().expect("verify"), 3);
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

fn proposal_transitions_are_atomic(s: &Store) {
    s.proposal_add(&prop("p-1", 3600)).expect("add");
    // une seule approbation gagne ; on ne repasse pas par « pending »
    assert!(s.proposal_transition("p-1", "pending", "approved", Some("alice"), Some("ok")).expect("t"));
    assert!(!s.proposal_transition("p-1", "pending", "approved", Some("alice"), None).expect("t"));
    assert!(!s.proposal_transition("p-1", "pending", "rejected", Some("alice"), None).expect("t"));
    // une seule exécution
    assert!(s.proposal_transition("p-1", "approved", "running", None, None).expect("t"));
    assert!(!s.proposal_transition("p-1", "approved", "running", None, None).expect("t"));
    s.proposal_finish("p-1", "done", &serde_json::json!({"exit": 0, "stdout": "a\0b"})).expect("finish");
    let p = s.proposal("p-1").expect("get").expect("some");
    assert_eq!((p.status.as_str(), p.decided_by.as_deref(), p.note.as_deref()), ("done", Some("alice"), Some("ok")));
    assert!(p.decided_at.is_some());
    assert_eq!(p.result.as_ref().and_then(|r| r.get("exit")), Some(&serde_json::json!(0)));
    assert_eq!(p.script_sha256, sha256_hex(p.script.as_bytes()));
    assert_eq!((p.risk.as_str(), p.rollback.as_str()), ("", ""));
    s.proposal_add(&prop("p-2", 3600)).expect("add");
    assert!(s.proposal_add(&prop("p-2", 3600)).is_err(), "id en double");
    let forged = Proposal { script_sha256: sha256_hex(b"autre chose"), ..prop("p-3", 3600) };
    assert!(s.proposal_add(&forged).is_err(), "hash qui ne correspond pas au script : refusé");
    let full = Proposal { risk: "faible".into(), rollback: "systemctl restart x".into(), ..prop("p-4", 3600) };
    s.proposal_add(&full).expect("add");
    let got = s.proposal("p-4").expect("get").expect("some");
    assert_eq!((got.risk.as_str(), got.rollback.as_str()), ("faible", "systemctl restart x"));
    let mut pending: Vec<String> = s.proposals(Some("pending"), 10).expect("ls").into_iter().map(|p| p.id).collect();
    pending.sort();
    assert_eq!(pending, ["p-2", "p-4"]);
    assert_eq!(s.proposals(None, 10).expect("ls").len(), 3);
    assert!(s.proposal("p-x").expect("get").is_none());
}

fn expired_proposals_cannot_be_approved(s: &Store) {
    s.proposal_add(&prop("p-2", -1)).expect("add");
    assert!(!s.proposal_transition("p-2", "pending", "approved", Some("alice"), None).expect("t"));
    assert_eq!(s.proposal("p-2").expect("get").expect("some").status, "expired");
}

fn apply_policy_resolution(s: &Store) {
    let (secret, _) = s.join_create("r1", 3600, true, None, "admin").expect("join");
    s.enroll("r1", &secret, "pk").expect("enroll");
    // défaut : humain
    assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Human);
    s.group_create("dev", "", "admin").expect("g");
    assert!(s.raidlet_group_set("r1", "dev", "admin").expect("grp"));
    s.policy_set("group:dev", Some(ApplyMode::Danger), "admin").expect("set");
    assert_eq!(s.apply_mode("r1").expect("m"), (ApplyMode::Danger, "group:dev".into()));
    // le raidlet l'emporte sur son groupe
    s.policy_set("raidlet:r1", Some(ApplyMode::Off), "admin").expect("set");
    assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Off);
    let pol = s.policies().expect("p");
    assert_eq!(pol.iter().map(|p| (p.0.as_str(), p.1.as_str())).collect::<Vec<_>>(), [("group:dev", "danger"), ("raidlet:r1", "off")]);
    s.policy_set("raidlet:r1", None, "admin").expect("clear");
    assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Danger);
    assert!(s.policy_set("mallory:r1", Some(ApplyMode::Danger), "admin").is_err(), "portée inconnue : refusée");
    if s.kind() == "postgres" {
        // une valeur illisible ne peut même pas entrer en base (contrainte CHECK)
        assert!(s.raw_execute("UPDATE policies SET apply_mode = 'yolo'").is_err());
        assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Danger);
    } else {
        // une valeur illisible en base vaut « off » (fail-closed)
        s.raw_execute("UPDATE policies SET apply = 'yolo' WHERE scope = 'group:dev'").expect("corrupt");
        assert_eq!(s.apply_mode("r1").expect("m").0, ApplyMode::Off);
    }
}

fn user_names_cannot_impersonate_a_policy(s: &Store) {
    assert!(s.user_add("policy:danger", Role::Approver).is_err());
    assert!(s.user_add("", Role::Viewer).is_err());
    assert!(s.user_add("alice", Role::Admin).is_ok());
}

fn raidlet_listing_and_status(s: &Store) {
    for n in ["b-2", "a-1"] {
        let (secret, _) = s.join_create(n, 3600, false, None, "admin").expect("join");
        s.enroll(n, &secret, "pk").expect("enroll");
    }
    // placé mais pas enrôlé : n'est pas un raidlet enrôlé
    s.group_create("g", "", "admin").expect("g");
    s.raidlet_group_set("c-3", "g", "admin").expect("place");
    let names: Vec<String> = s.raidlets().expect("ls").into_iter().map(|r| r.name).collect();
    assert_eq!(names, ["a-1", "b-2"]);
    assert!(s.raidlet_status("a-1", "approved").expect("st"));
    assert!(!s.raidlet_status("inconnu", "approved").expect("st"));
    assert_eq!(s.raidlet("a-1").expect("q").expect("row").last_seen, None);
    s.raidlet_seen("a-1").expect("seen");
    let r = s.raidlet("a-1").expect("q").expect("row");
    assert_eq!(r.status, "approved");
    assert!(r.last_seen.is_some_and(|t| t > 0));
    assert!(s.raidlet("c-3").expect("q").is_none());
}

// ── inventaire déclaratif (ADR 0021) ──

fn parse(t: &str) -> Inventory {
    toml::from_str(t).expect("toml")
}

const INV: &str = r#"
[groups.prod]
description = "Production"
apply = "human"

[groups.dev]
apply = "danger"

[raidlets.app7]
group = "dev"
apply = "off"

[raidlets.web1]
group = "prod"
"#;

fn inventory_apply_creates_then_is_idempotent(s: &Store) {
    let inv = parse(INV);
    let changes = s.inventory_apply(&inv, false, false, "admin").expect("apply");
    assert!(changes.iter().any(|c| c.op == "create" && c.name == "dev"));
    assert_eq!(s.raidlet_group("app7").expect("g"), "dev", "placé avant même d'être enrôlé");
    assert_eq!(s.apply_mode("app7").expect("m").0, ApplyMode::Off, "la surcharge l'emporte sur le groupe");
    assert_eq!(s.apply_mode("web1").expect("m").0, ApplyMode::Human);
    assert!(s.inventory_apply(&inv, false, false, "admin").expect("again").is_empty(), "idempotent");
    let exported = s.inventory_export().expect("export");
    assert_eq!(exported.raidlets.get("app7"), inv.raidlets.get("app7"));
    assert_eq!(exported.groups.keys().collect::<Vec<_>>(), ["default", "dev", "prod"]);
    assert!(s.inventory_apply(&exported, true, true, "admin").expect("plan").is_empty(), "l'export ré-appliqué ne change rien");
    let audits = s.audit_list(10).expect("audit");
    assert_eq!(audits.iter().filter(|a| a.event == "inventory.applied").count(), 1, "un audit par application effective");
    assert_eq!(s.audit_verify().expect("verify"), 1);
}

fn inventory_dry_run_writes_nothing(s: &Store) {
    let plan = s.inventory_apply(&parse(INV), false, true, "admin").expect("plan");
    assert!(!plan.is_empty());
    assert!(!s.group_exists("dev").expect("q"));
    assert_eq!(s.apply_mode("app7").expect("m").0, ApplyMode::Human);
    assert!(s.audit_list(10).expect("audit").is_empty(), "rien d'audité non plus");
}

fn inventory_attack_one_bad_entry_rejects_the_whole_file(s: &Store) {
    for bad in [
        "[groups.prod]\napply = \"yolo\"\n[groups.ok]\n",
        "[groups.prod]\napply = \"danger\"\n[raidlets.x]\ngroup = \"nulle-part\"\n",
        "[groups.\"a b\"]\n",
        "[groups.prod]\napply = \"danger\"\n[raidlets.\"policy:danger\"]\n",
        "[groups.prod]\ndescription = \"a\\u0007b\"\napply = \"danger\"\n",
        "[groups.prod]\napply = \"danger\"\n[groups.\"x'); DROP TABLE groups; --\"]\n",
    ] {
        let inv: Inventory = toml::from_str(bad).expect("toml");
        assert!(s.inventory_apply(&inv, false, false, "admin").is_err(), "refusé : {bad}");
    }
    assert!(!s.group_exists("prod").expect("q"), "aucun effet partiel");
    assert!(s.policies().expect("p").is_empty());
}

fn inventory_prune_removes_undeclared_but_never_default(s: &Store) {
    s.inventory_apply(&parse(INV), false, false, "admin").expect("apply");
    s.policy_set("group:default", Some(ApplyMode::Off), "admin").expect("p");
    let only_prod = parse("[groups.prod]\napply = \"human\"\n[raidlets.web1]\ngroup = \"prod\"\n");
    let changes = s.inventory_apply(&only_prod, true, false, "admin").expect("prune");
    assert!(changes.iter().any(|c| c.op == "delete" && c.name == "dev"));
    assert!(!s.group_exists("dev").expect("q"));
    assert!(s.group_exists("default").expect("q"), "default survit à tout");
    assert_eq!(s.raidlet_group("app7").expect("g"), "default", "le raidlet non déclaré revient dans default");
    assert_eq!(s.apply_mode("app7").expect("m").0, ApplyMode::Human, "surcharge et politique de default effacées");
    // prune sans le groupe référencé : refus
    let dangling = parse("[raidlets.web1]\ngroup = \"prod\"\n");
    assert!(s.inventory_apply(&dangling, true, false, "admin").is_err());
    assert!(s.group_exists("prod").expect("q"));
}

/// Un échec de la base EN COURS d'application (ici un déclencheur posé par le test refuse la
/// surcharge d'un raidlet, écrite après le groupe et sa politique) annule tout, audit compris.
fn inventory_and_its_audit_are_one_transaction(s: &Store) {
    if s.kind() == "postgres" {
        s.raw_execute("CREATE FUNCTION boom() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'boom'; END $$ LANGUAGE plpgsql").expect("f");
        s.raw_execute(
            "CREATE TRIGGER boom BEFORE INSERT ON policies FOR EACH ROW WHEN (NEW.raidlet_id IS NOT NULL) EXECUTE FUNCTION boom()",
        )
        .expect("t");
    } else {
        s.raw_execute(
            "CREATE TRIGGER boom BEFORE INSERT ON policies WHEN NEW.scope LIKE 'raidlet:%' BEGIN SELECT RAISE(ABORT, 'boom'); END",
        )
        .expect("t");
    }
    let inv = parse("[groups.a]\napply = \"danger\"\n[raidlets.r]\ngroup = \"a\"\napply = \"off\"\n");
    let err = s.inventory_apply(&inv, false, false, "admin").expect_err("refus de la base");
    assert!(err.contains("boom"), "{err}");
    assert!(!s.group_exists("a").expect("q"), "le groupe créé avant l'échec est annulé");
    assert_eq!(s.raidlet_group("r").expect("g"), "default");
    assert!(s.policies().expect("p").is_empty());
    assert!(s.audit_list(10).expect("audit").is_empty(), "pas d'audit d'une application annulée");
}

// ── propres à PostgreSQL ──

mod postgres_only {
    use super::*;

    fn client(t: &PgTest) -> postgres::Client {
        pg::test_client(&t.dsn, &t.schema).expect("client").0
    }

    #[test]
    #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
    fn attack_append_only_even_with_direct_sql_and_truncate() {
        let t = pg_store();
        t.audit("a", "x", serde_json::json!({})).expect("a");
        t.mission_output_put(&output("m-1")).expect("put");
        let mut c = client(&t);
        for sql in [
            "UPDATE audit_entries SET detail = '{}'::jsonb",
            "DELETE FROM audit_entries",
            "TRUNCATE audit_entries",
            "UPDATE mission_outputs SET stdout = '\\x00'::bytea",
            "DELETE FROM mission_outputs",
            "TRUNCATE mission_outputs",
            "TRUNCATE audit_entries, mission_outputs CASCADE",
        ] {
            let err = c.batch_execute(sql).expect_err(sql);
            assert!(format!("{err:?}").contains("append-only"), "{sql} : {err:?}");
        }
        assert_eq!(t.audit_verify().expect("verify"), 1);
        assert!(t.mission_output("m-1").expect("get").is_some());
    }

    #[test]
    #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
    fn attack_schema_mismatch_or_disabled_protection_refuses_startup() {
        let t = pg_store();
        let mut c = client(&t);
        let (_, conn) = pg::test_client(&t.dsn, &t.schema).expect("conn");
        let open = || pg::PgBackend::open(conn.clone()).map(|_| ());
        open().expect("schéma à jour : démarrage");
        // base plus récente que le binaire
        c.batch_execute("INSERT INTO gorp_migrations (id, applied_at) VALUES ('v9999.sql', now())").expect("ins");
        assert!(open().expect_err("refus").contains("plus récent"));
        c.batch_execute("DELETE FROM gorp_migrations WHERE id = 'v9999.sql'").expect("del");
        // base en retard
        c.batch_execute("DELETE FROM gorp_migrations WHERE id = 'v0004.sql'").expect("del");
        assert!(open().expect_err("refus").contains("retard"));
        c.batch_execute("INSERT INTO gorp_migrations (id, applied_at) VALUES ('v0004.sql', now())").expect("ins");
        // protection d'ajout seul désactivée
        c.batch_execute("ALTER TABLE audit_entries DISABLE TRIGGER audit_entries_append_only").expect("disable");
        assert!(open().expect_err("refus").contains("ajout seul"));
        c.batch_execute("ALTER TABLE audit_entries ENABLE TRIGGER audit_entries_append_only").expect("enable");
        c.batch_execute("DROP TRIGGER mission_outputs_no_truncate ON mission_outputs").expect("drop");
        assert!(open().expect_err("refus").contains("mission_outputs_no_truncate"));
        open().expect_err("toujours refusé");
    }

    #[test]
    #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
    fn absent_schema_refuses_startup_and_the_server_runs_no_ddl() {
        let (dsn, schema) = (pg_dsn(), new_schema());
        let (mut c, conn) = pg::test_client(&dsn, &schema).expect("client");
        c.batch_execute(&format!("CREATE SCHEMA {schema}")).expect("schema");
        let err = pg::PgBackend::open(conn).map(|_| ()).expect_err("refus");
        assert!(err.contains("schéma absent"), "{err}");
        let n: i64 = c
            .query_one("SELECT count(*) FROM pg_class k JOIN pg_namespace n ON n.oid = k.relnamespace WHERE n.nspname = $1", &[&schema])
            .expect("q")
            .get(0);
        assert_eq!(n, 0, "le démarrage n'a rien créé");
        c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).expect("drop");
    }

    #[test]
    #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
    fn down_reverses_up_completely() {
        let (dsn, schema) = (pg_dsn(), new_schema());
        let (mut c, _) = pg::test_client(&dsn, &schema).expect("client");
        c.batch_execute(&format!("CREATE SCHEMA {schema}")).expect("schema");
        assert_eq!(pg_schema::apply_all(&mut c).expect("up").len(), pg_schema::MIGRATIONS.len());
        assert!(pg_schema::apply_all(&mut c).expect("again").is_empty(), "rejouer : rien à faire");
        pg_schema::rollback_all(&mut c).expect("down");
        let left: Vec<String> = c
            .query(
                "SELECT k.relname::text FROM pg_class k JOIN pg_namespace n ON n.oid = k.relnamespace
                 WHERE n.nspname = $1 AND k.relname NOT LIKE 'gorp_migrations%'
                 UNION ALL SELECT p.proname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = $1",
                &[&schema],
            )
            .expect("q")
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert!(left.is_empty(), "objets orphelins après Down : {left:?}");
        assert_eq!(pg_schema::apply_all(&mut c).expect("up again").len(), pg_schema::MIGRATIONS.len());
        c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).expect("drop");
    }

    #[test]
    #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
    fn attack_sql_injection_through_names_and_texts_is_inert() {
        let t = pg_store();
        let evil = "x'); DROP TABLE users; --";
        assert!(t.user_add(evil, Role::Admin).is_err(), "nom refusé par la validation");
        assert!(t.group_create(evil, "", "admin").is_err(), "nom refusé par la base (CHECK), sans effet");
        assert!(!t.raidlet_group_set(evil, "default", "admin").unwrap_or(false));
        assert!(t.audit_feed(&[evil], 10).expect("feed").is_empty());
        assert!(t.tokens(evil).expect("tokens").is_empty());
        assert!(t.user_by_token(evil).expect("q").is_none());
        // les textes libres sont stockés tels quels et relus à l'identique
        let script = format!("echo '{evil}'; $(rm -rf /) `id`");
        let p = Proposal { script_sha256: sha256_hex(script.as_bytes()), script, reason: evil.into(), note: None, ..prop("p-1", 3600) };
        t.proposal_add(&p).expect("add");
        assert!(t.proposal_transition("p-1", "pending", "rejected", Some("alice"), Some(evil)).expect("t"));
        let got = t.proposal("p-1").expect("get").expect("some");
        assert_eq!((got.script.as_str(), got.reason.as_str(), got.note.as_deref()), (p.script.as_str(), evil, Some(evil)));
        t.audit(evil, "x", serde_json::json!({"v": evil})).expect("audit");
        assert_eq!(t.audit_list(1).expect("list")[0].principal, evil);
        // tout est toujours là
        t.user_add("alice", Role::Admin).expect("users intacte");
        assert_eq!(t.audit_verify().expect("verify"), 1);
    }

    #[test]
    #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
    fn concurrent_servers_keep_a_single_linear_audit_chain() {
        let t = pg_store();
        let (_, conn) = pg::test_client(&t.dsn, &t.schema).expect("conn");
        let other = Store { b: Box::new(pg::PgBackend::open(conn).expect("second serveur")), replica: None };
        std::thread::scope(|sc| {
            for (i, s) in [&*t, &other].into_iter().enumerate() {
                sc.spawn(move || {
                    for n in 0..40 {
                        s.audit(&format!("srv{i}"), "x", serde_json::json!({"n": n})).expect("audit");
                    }
                });
            }
        });
        assert_eq!(t.audit_verify().expect("verify"), 80, "aucune fourche : prev_hash unique et verrou");
    }

    #[test]
    #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
    fn a_lost_connection_fails_one_call_then_reconnects() {
        let t = pg_store();
        t.audit("a", "x", serde_json::json!({})).expect("a");
        let mut c = client(&t);
        // le client de test porte le même nom d'application : on ne coupe que les autres
        let killed: i64 = c
            .query_one(
                "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                 WHERE application_name = $1 AND pid <> pg_backend_pid()) k",
                &[&t.schema],
            )
            .expect("kill")
            .get(0);
        assert_eq!(killed, 1, "la connexion du stockage a bien été coupée");
        // pg_terminate_backend est asynchrone : attendre que le processus serveur ait disparu, sinon
        // l'appel « sacrifié » ci-dessous peut encore réussir et la coupure tomber sur le suivant
        for _ in 0..100 {
            let left: i64 = c
                .query_one("SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND pid <> pg_backend_pid()", &[&t.schema])
                .expect("attente")
                .get(0);
            if left == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // la tâche en cours peut échouer (jamais rejouée) ; la suivante rouvre une connexion
        let _ = t.audit_list(1);
        assert_eq!(t.audit_list(1).expect("reconnexion").len(), 1);
        t.audit("b", "y", serde_json::json!({})).expect("écriture après reconnexion");
        assert_eq!(t.audit_verify().expect("verify"), 2);
    }

    #[test]
    #[ignore = "PostgreSQL : RAIDEE_TEST_PG_DSN + --include-ignored (scripts/pg-test.sh)"]
    fn database_constraints_back_the_application_rules() {
        let t = pg_store();
        let mut c = client(&t);
        for sql in [
            "INSERT INTO users (name, role) VALUES ('policy:danger', 'admin')",
            "INSERT INTO users (name, role) VALUES ('eve', 'root')",
            "INSERT INTO groups (name, created_by) VALUES ('a b', 'x')",
            "INSERT INTO policies (apply_mode, updated_by) VALUES ('off', 'x')",
            "INSERT INTO audit_entries (created_at, principal, event, prev_hash, hash, detail) VALUES (now(), 'a', 'e', 'genesis', 'zz', '{}')",
            "INSERT INTO audit_entries (created_at, principal, event, prev_hash, hash, detail) VALUES (now(), 'a', 'e', 'genesis', repeat('a', 64), '[]')",
        ] {
            assert!(c.batch_execute(sql).is_err(), "refusé par la base : {sql}");
        }
        // deux entrées d'audit ne peuvent pas revendiquer le même prédécesseur (pas de fourche)
        t.audit("a", "x", serde_json::json!({})).expect("a");
        let forked = c.batch_execute(
            "INSERT INTO audit_entries (created_at, principal, event, prev_hash, hash, detail) VALUES (now(), 'm', 'e', 'genesis', repeat('b', 64), '{}')",
        );
        assert!(forked.is_err(), "fourche refusée");
    }
}

//! Réplication S3 (ADR 0026) contre un faux S3 en mémoire : ce qui doit marcher (aller-retour,
//! rotation, redémarrage), et les cas d'attaque ou de panne (préfixe incohérent, trou dans les
//! segments, mauvaise clé, deux serveurs sur un préfixe, S3 en panne, CURRENT illisible).

use super::replica::{self, Start};
use super::s3::S3;
use super::{Role, Store, crypt};
use crate::state::StorageSection;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Un S3 minimal : un seau `b`, adressage par chemin, signatures non vérifiées.
#[derive(Default)]
struct Fake {
    objs: Mutex<BTreeMap<String, Vec<u8>>>,
    fail_put: AtomicBool,
    fail_get: AtomicBool,
    puts: AtomicUsize,
}

impl Fake {
    fn keys(&self) -> Vec<String> {
        self.objs.lock().expect("lock").keys().cloned().collect()
    }
    fn get(&self, k: &str) -> Option<Vec<u8>> {
        self.objs.lock().expect("lock").get(k).cloned()
    }
    fn put(&self, k: &str, v: &[u8]) {
        self.objs.lock().expect("lock").insert(k.to_string(), v.to_vec());
    }
    fn remove(&self, k: &str) {
        self.objs.lock().expect("lock").remove(k);
    }
}

async fn handle(State(f): State<Arc<Fake>>, method: Method, uri: Uri, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    let Some(key) = uri.path().strip_prefix("/b/").map(str::to_string).or_else(|| (uri.path() == "/b").then(String::new)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match method {
        Method::GET if q.get("list-type").map(String::as_str) == Some("2") => {
            if f.fail_get.load(Ordering::SeqCst) {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            let prefix = q.get("prefix").cloned().unwrap_or_default();
            let delim = q.contains_key("delimiter");
            let (mut contents, mut prefixes) = (String::new(), std::collections::BTreeSet::new());
            for (k, v) in f.objs.lock().expect("lock").iter().filter(|(k, _)| k.starts_with(&prefix)) {
                let rest = &k[prefix.len()..];
                match rest.find('/') {
                    Some(i) if delim => {
                        prefixes.insert(format!("{prefix}{}", &rest[..=i]));
                    }
                    _ => contents.push_str(&format!(
                        "<Contents><Key>{k}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>\"x\"</ETag><Size>{}</Size></Contents>",
                        v.len()
                    )),
                }
            }
            let cp: String = prefixes.iter().map(|p| format!("<CommonPrefixes><Prefix>{p}</Prefix></CommonPrefixes>")).collect();
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>b</Name><Prefix>{prefix}</Prefix><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>{contents}{cp}</ListBucketResult>"
            );
            ([(axum::http::header::CONTENT_TYPE, "application/xml")], xml).into_response()
        }
        Method::GET => {
            if f.fail_get.load(Ordering::SeqCst) {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            match f.get(&key) {
                Some(v) => v.into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        Method::PUT => {
            if f.fail_put.load(Ordering::SeqCst) {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            f.puts.fetch_add(1, Ordering::SeqCst);
            f.put(&key, &body);
            StatusCode::OK.into_response()
        }
        Method::DELETE => {
            f.remove(&key);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

/// Démarre le faux S3 ; renvoie son état et son port.
fn fake_s3() -> (Arc<Fake>, u16) {
    let f = Arc::new(Fake::default());
    let (tx, rx) = std::sync::mpsc::channel();
    let f2 = f.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            tx.send(l.local_addr().expect("addr").port()).expect("port");
            let app = Router::new().fallback(handle).with_state(f2).layer(axum::extract::DefaultBodyLimit::disable());
            axum::serve(l, app).await.expect("serve");
        });
    });
    (f, rx.recv().expect("port"))
}

struct Env {
    root: PathBuf,
    port: u16,
}

impl Env {
    fn new(name: &str, port: u16) -> Env {
        let root = std::env::temp_dir().join(format!("raidee-replica-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("dir");
        std::fs::write(root.join("ak"), "AKIDTEST").expect("ak");
        std::fs::write(root.join("sk"), "secret-test").expect("sk");
        std::fs::write(root.join("mk"), "11".repeat(32)).expect("mk");
        Env { root, port }
    }

    fn section(&self, extra: &str) -> StorageSection {
        let r = &self.root;
        let src = format!(
            r#"
backend = "sqlite"
[encryption]
key_id = "k1"
key_file = "{mk}"
[replica]
endpoint = "http://127.0.0.1:{port}"
insecure_http = true
region = "test"
bucket = "b"
prefix = "srv/prod"
access_key_file = "{ak}"
secret_key_file = "{sk}"
interval_ms = 100
{extra}
"#,
            mk = r.join("mk").display(),
            ak = r.join("ak").display(),
            sk = r.join("sk").display(),
            port = self.port,
        );
        toml::from_str(&src).expect("section")
    }

    fn dir(&self, n: &str) -> PathBuf {
        let d = self.root.join(n);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    fn key(&self) -> crypt::DbKey {
        crypt::DbKey::load(self.section("").encryption.as_ref().expect("enc")).expect("clé")
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn open(s: &StorageSection, dir: &Path) -> Result<Store, String> {
    Store::open_with(Some(s), dir, true, Box::new(|_: &str| {}))
}

fn open_fenced(s: &StorageSection, dir: &Path, flag: Arc<AtomicBool>) -> Result<Store, String> {
    Store::open_with(Some(s), dir, true, Box::new(move |_: &str| flag.store(true, Ordering::SeqCst)))
}

fn current(f: &Fake) -> String {
    let b = f.get("srv/prod/CURRENT").expect("CURRENT");
    let v: serde_json::Value = serde_json::from_slice(&b).expect("json");
    v["generation"].as_str().expect("gen").to_string()
}

fn wait(cond: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if cond() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

#[test]
fn encrypted_wal_frame_headers_stay_in_clear() {
    // l'hypothèse dont dépend toute l'expédition : sqlite3mc chiffre les pages, pas les en-têtes
    let e = Env::new("walhdr", 1);
    let p = e.dir("a").join("raidee.db");
    let db = crypt::open(&p, Some(&e.key())).expect("open");
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('marqueur-wal-42');",
    )
    .expect("write");
    let w = std::fs::read(p.with_file_name("raidee.db-wal")).expect("wal");
    let h = super::wal::header(&w).expect("en-tête du journal lisible");
    assert!(super::wal::committed_end(&h, 0, &w) > super::wal::HEADER, "au moins une transaction validée visible");
    assert!(!w.windows(15).any(|x| x == b"marqueur-wal-42"), "pages du journal en clair");
}

#[test]
fn a_pod_without_disk_gets_its_database_back_from_s3() {
    let (f, port) = fake_s3();
    let e = Env::new("roundtrip", port);
    let s = e.section("");
    let a = e.dir("a");
    let st = open(&s, &a).expect("serveur neuf");
    assert!(st.replica_status().and_then(|x| x.generation).is_some(), "première génération publiée avant de servir");
    let tok = st.user_add("alice", Role::Admin).expect("user");
    st.audit("alice", "test.event", serde_json::json!({"n": 1})).expect("audit");
    // laisse le thread expédier au moins un segment, puis arrêt propre (la fin part aussi)
    assert!(wait(|| f.keys().iter().any(|k| k.ends_with(".seg"))), "un segment expédié");
    st.user_add("bob", Role::Viewer).expect("user");
    st.shutdown().expect("fin du journal expédiée");
    drop(st);
    // rien dans le seau n'est en clair
    for k in f.keys() {
        let v = f.get(&k).expect("obj");
        assert!(!v.windows(5).any(|x| x == b"alice"), "{k} contient un nom en clair");
    }
    // un autre « pod », disque vide : tout revient, y compris ce qui a été écrit juste avant l'arrêt
    let b = e.dir("b");
    let st2 = open(&s, &b).expect("restauration");
    let users: Vec<String> = st2.users().expect("users").into_iter().map(|u| u.0).collect();
    assert!(users.contains(&"alice".into()) && users.contains(&"bob".into()), "{users:?}");
    assert!(st2.user_by_token(&tok).expect("auth").is_some(), "le jeton d'alice vaut toujours");
    assert_eq!(st2.audit_verify().expect("chaîne d'audit intacte après restauration"), st2.audit_list(1000).expect("audit").len());
    st2.shutdown().expect("arrêt");
}

#[test]
fn generations_rotate_and_old_ones_are_pruned() {
    let (f, port) = fake_s3();
    let e = Env::new("rotate", port);
    let s = e.section("generation_size_mib = 1\ngenerations_retained = 1");
    let a = e.dir("a");
    let st = open(&s, &a).expect("ouvert");
    let g0 = current(&f);
    let big = "x".repeat(16 * 1024);
    for i in 0..200 {
        st.audit("t", "bulk", serde_json::json!({"i": i, "pad": big})).expect("audit");
        if i % 20 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(120));
        }
    }
    assert!(wait(|| current(&f) != g0), "rotation après 1 Mio de journal");
    st.audit("t", "last", serde_json::json!({})).expect("audit");
    st.shutdown().expect("arrêt");
    drop(st);
    let s3 = S3::new(s.replica.as_ref().expect("replica")).expect("s3");
    let d = replica::describe(&s3).expect("describe");
    let gens = d["generations"].as_array().expect("gens").len();
    assert!(gens <= 2, "rétention : courante + 1 ({gens}) : {d}");
    let b = e.dir("b");
    let st2 = open(&s, &b).expect("restauration");
    let n = st2.audit_verify().expect("chaîne intacte");
    assert!(n >= 201, "toutes les entrées reviennent ({n})");
}

#[test]
fn a_restart_on_the_same_disk_starts_from_the_local_database() {
    let (f, port) = fake_s3();
    let e = Env::new("restart", port);
    let s = e.section("");
    let a = e.dir("a");
    let st = open(&s, &a).expect("ouvert");
    st.user_add("alice", Role::Admin).expect("user");
    st.shutdown().expect("arrêt");
    drop(st);
    let g1 = current(&f);
    let s3 = S3::new(s.replica.as_ref().expect("r")).expect("s3");
    assert_eq!(replica::prepare(&s3, &a.join("raidee.db"), &e.key()).expect("prepare").0, Start::Local(g1.clone()));
    let st = open(&s, &a).expect("réouverture");
    assert_ne!(current(&f), g1, "nouvelle génération à chaque démarrage");
    assert!(st.users().expect("u").iter().any(|u| u.0 == "alice"));
}

#[test]
fn a_stale_local_database_is_set_aside_not_trusted() {
    let (f, port) = fake_s3();
    let e = Env::new("stale", port);
    let s = e.section("");
    let a = e.dir("a");
    let st = open(&s, &a).expect("a");
    st.shutdown().expect("arrêt");
    drop(st);
    // un autre serveur reprend depuis le seau et écrit
    let b = e.dir("b");
    let st = open(&s, &b).expect("b");
    st.user_add("carol", Role::Admin).expect("user");
    st.shutdown().expect("arrêt b");
    drop(st);
    let _ = f;
    // a redémarre : sa base n'est plus la dernière publiée → mise de côté, restauration
    let st = open(&s, &a).expect("a de nouveau");
    assert!(st.users().expect("u").iter().any(|u| u.0 == "carol"), "la base vient du seau");
    let aside = std::fs::read_dir(&a).expect("ls").filter_map(|x| x.ok()).any(|x| x.file_name().to_string_lossy().contains(".stale-"));
    assert!(aside, "l'ancienne base est gardée de côté");
}

#[test]
fn two_servers_on_one_prefix_the_old_one_stops() {
    let (f, port) = fake_s3();
    let e = Env::new("fence", port);
    let s = e.section("");
    let flag = Arc::new(AtomicBool::new(false));
    let a = open_fenced(&s, &e.dir("a"), flag.clone()).expect("a");
    let _b = open(&s, &e.dir("b")).expect("b prend la main");
    assert!(wait(|| flag.load(Ordering::SeqCst)), "a constate qu'un autre serveur a pris la main");
    let st = a.replica_status().expect("status");
    assert!(st.last_error.unwrap_or_default().starts_with(replica::FENCED));
    let _ = f;
}

#[test]
fn inconsistent_buckets_are_refused_never_overwritten() {
    let (f, port) = fake_s3();
    let e = Env::new("refuse", port);
    let s = e.section("");
    // préfixe non vide sans CURRENT : refus, rien n'est écrit
    f.put("srv/prod/gens/00000003-deadbeef/base.db", b"x");
    let err = open(&s, &e.dir("a")).err().expect("refus");
    assert!(err.contains("pas de CURRENT"), "{err}");
    assert_eq!(f.keys().len(), 1, "rien d'écrit");
    f.remove("srv/prod/gens/00000003-deadbeef/base.db");
    // CURRENT illisible (S3 en panne au démarrage) : refus, jamais une base neuve
    let st = open(&s, &e.dir("b")).expect("b");
    st.user_add("dave", Role::Admin).expect("u");
    assert!(wait(|| f.keys().iter().any(|k| k.ends_with("0000000000.seg"))));
    st.user_add("erin", Role::Viewer).expect("u");
    st.shutdown().expect("arrêt");
    drop(st);
    f.fail_get.store(true, Ordering::SeqCst);
    let err = open(&s, &e.dir("c")).err().expect("refus");
    assert!(err.contains("HTTP 500"), "{err}");
    f.fail_get.store(false, Ordering::SeqCst);
    // CURRENT forgé vers une génération absente : refus
    let real = f.get("srv/prod/CURRENT").expect("c");
    f.put("srv/prod/CURRENT", br#"{"v":1,"generation":"99999999-00000000"}"#);
    assert!(open(&s, &e.dir("d")).is_err());
    f.put("srv/prod/CURRENT", &real);
    // trou dans les segments : refus (pas de base amputée). Limite connue : un segment retiré
    // EN FIN ne se distingue pas d'un segment pas encore expédié (ADR 0026)
    let g = current(&f);
    let segs: Vec<String> = f.keys().into_iter().filter(|k| k.contains(&g) && k.ends_with(".seg")).collect();
    assert!(segs.len() >= 2, "{segs:?}");
    let saved = f.get(&segs[0]).expect("seg");
    f.remove(&segs[0]);
    let err = open(&s, &e.dir("e")).err().expect("trou");
    assert!(err.contains("contigus"), "{err}");
    f.put(&segs[0], &saved);
    // mauvaise clé : refus avant tout téléchargement de base
    std::fs::write(e.root.join("mk"), "22".repeat(32)).expect("mk");
    let err = open(&s, &e.dir("f")).err().expect("mauvaise clé");
    assert!(err.contains("restaur") || err.contains("illisible"), "{err}");
    std::fs::write(e.root.join("mk"), "11".repeat(32)).expect("mk");
    // et la bonne clé reprend tout
    let st = open(&s, &e.dir("g")).expect("g");
    assert!(st.users().expect("u").iter().any(|u| u.0 == "dave"));
}

#[test]
fn an_s3_outage_delays_shipping_but_loses_nothing() {
    let (f, port) = fake_s3();
    let e = Env::new("outage", port);
    let s = e.section("");
    let st = open(&s, &e.dir("a")).expect("a");
    f.fail_put.store(true, Ordering::SeqCst);
    for i in 0..5 {
        st.user_add(&format!("u{i}"), Role::Viewer).expect("écritures acceptées pendant la panne");
    }
    assert!(wait(|| st.replica_status().and_then(|x| x.last_error).is_some()), "la panne se voit dans l'état");
    f.fail_put.store(false, Ordering::SeqCst);
    assert!(wait(|| st.replica_status().is_some_and(|x| x.last_error.is_none())), "rattrapage");
    st.shutdown().expect("arrêt");
    drop(st);
    let st = open(&s, &e.dir("b")).expect("b");
    assert_eq!(st.users().expect("u").len(), 5);
}

#[test]
fn replication_requires_encryption_and_safe_settings() {
    let e = Env::new("cfg", 1);
    let mut s = e.section("");
    s.encryption = None;
    assert!(s.validate().expect_err("sans chiffrement").contains("exige"));
    let bad = [
        "endpoint = \"http://x\"",
        "prefix = \"../x\"",
        "prefix = \"/x\"",
        "interval_ms = 1",
        "secret_key = \"en-clair\"",
        "access_key_env = \"A\"",
    ];
    for b in bad {
        let src = format!(
            "backend = \"sqlite\"\n[encryption]\nkey_id = \"k\"\nkey_env = \"K\"\n[replica]\nregion = \"r\"\nbucket = \"b\"\naccess_key_file = \"/a\"\nsecret_key_file = \"/s\"\n{}{}{}",
            if b.starts_with("endpoint") { "" } else { "endpoint = \"https://s3\"\n" },
            if b.starts_with("prefix") { "" } else { "prefix = \"p\"\n" },
            b
        );
        let r = toml::from_str::<StorageSection>(&src).map_err(|e| e.to_string()).and_then(|s| s.validate().map(|_| ()));
        assert!(r.is_err(), "accepté à tort : {b}");
    }
    let src = "backend = \"sqlite\"\n[encryption]\nkey_id = \"k\"\nkey = \"00\"\n";
    let s: StorageSection = toml::from_str(src).expect("parse");
    assert!(s.validate().is_err(), "clé en clair dans server.toml");
}

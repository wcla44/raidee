//! Réplication continue de la base SQLite vers S3 et restauration au démarrage (ADR 0026).
//!
//! But : un serveur sans volume persistant (pod Kubernetes) qui ne perd rien d'un redémarrage,
//! sans PostgreSQL. Le principe est celui de l'expédition de journal (« WAL shipping ») :
//!
//! ```text
//! <prefix>/CURRENT                          {"v":1,"generation":"00000007-1a2b3c4d"}
//! <prefix>/gens/<gen>/meta.json             descripteur de chiffrement de la génération
//! <prefix>/gens/<gen>/base.db               copie du fichier de base au début de la génération
//! <prefix>/gens/<gen>/wal/0000000000.seg    transactions validées du journal, dans l'ordre
//! ```
//!
//! - Le serveur possède les points de contrôle (`wal_autocheckpoint=0`) : le fichier de base ne
//!   bouge pas pendant une génération, le journal ne fait que grandir. Toutes les `interval_ms`,
//!   les octets du journal ajoutés depuis le dernier envoi, coupés à la fin de la dernière
//!   transaction validée, partent comme segment suivant. Pages chiffrées par sqlite3mc : les
//!   segments partent tels quels, jamais en clair.
//! - Nouvelle génération (« rotation ») : au démarrage, quand le journal expédié dépasse
//!   `generation_size_mib`, ou si le journal a été remis à zéro dans notre dos. Sous le verrou de
//!   la connexion : fin du journal lue, point de contrôle TRUNCATE, copie du fichier de base.
//!   Puis, dans l'ordre : dernier segment de l'ancienne génération, meta, base, et seulement alors
//!   `CURRENT`. Une restauration ne voit donc jamais une génération incomplète.
//! - Restauration : si le disque local est vide, `CURRENT` → base + segments concaténés en
//!   `raidee.db-wal` ; SQLite rejoue le journal (et en vérifie les sommes) à l'ouverture.
//! - Arrêt propre (SIGTERM) : la fin du journal est expédiée avant de sortir (perte nulle) ; sur
//!   un arrêt brutal, on perd au plus `interval_ms`.
//!
//! Sécurité (fail-closed) :
//! - jamais de base neuve si `CURRENT` existe ou ne peut être lu (sinon une panne réseau au
//!   démarrage repartirait de zéro puis écraserait la vraie base) ; un préfixe non vide sans
//!   `CURRENT` est refusé ;
//! - segments contigus exigés (un trou = refus, pas une base silencieusement amputée) ;
//! - **un seul écrivain par préfixe** : chaque génération a un suffixe aléatoire (deux serveurs
//!   n'écrivent jamais le même objet), et un serveur qui voit `CURRENT` pointer ailleurs (un
//!   autre a pris la main) s'arrête au lieu de continuer à écrire seul dans son coin ;
//! - une base locale qui n'est pas celle que ce serveur a publiée en dernier (fichier
//!   `raidee.db.replica`) est mise de côté, puis la base est restaurée depuis le seau ;
//! - la réplication exige le chiffrement (vérifié par la configuration) ; le descripteur de
//!   chaque génération doit correspondre à la clé configurée.

use super::R;
use super::crypt::{DbKey, Descriptor};
use super::s3::S3;
use super::wal;
use crate::state::ReplicaSection;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// La connexion partagée avec le stockage.
pub(crate) type Db = Arc<Mutex<Connection>>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Current {
    v: u32,
    generation: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    v: u32,
    generation: String,
    encryption: Descriptor,
    created: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalState {
    v: u32,
    generation: String,
}

/// Écrit un fichier de façon atomique et durable (temporaire, fsync, renommage, fsync du dossier).
pub fn write_atomic(path: &Path, body: &[u8]) -> R<()> {
    use std::io::Write;
    let dir = path.parent().ok_or("chemin sans dossier")?;
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("{} : {e}", tmp.display()))?;
        f.write_all(body).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{} : {e}", path.display()))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Nom d'une génération : numéro croissant (ordre lexical = ordre chronologique) et suffixe
/// aléatoire (deux serveurs ne produisent jamais le même nom).
fn gen_name(seq: u64) -> String {
    format!("{seq:08}-{:08x}", rand::random::<u32>())
}

fn gen_seq(g: &str) -> Option<u64> {
    let (n, r) = g.split_once('-')?;
    (n.len() == 8 && r.len() == 8 && r.bytes().all(|b| b.is_ascii_hexdigit())).then_some(())?;
    n.parse().ok()
}

fn seg_name(g: &str, idx: u64) -> String {
    format!("gens/{g}/wal/{idx:010}.seg")
}

fn sibling(db: &Path, suffix: &str) -> PathBuf {
    let mut p = db.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

fn state_path(db: &Path) -> PathBuf {
    sibling(db, ".replica")
}

fn read_state(db: &Path) -> R<Option<LocalState>> {
    match std::fs::read(state_path(db)) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| format!("{} : {e}", state_path(db).display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn read_current(s3: &S3) -> R<Option<Current>> {
    match s3.get("CURRENT")? {
        None => Ok(None),
        Some(b) => {
            let c: Current = serde_json::from_slice(&b).map_err(|e| format!("CURRENT illisible : {e}"))?;
            if c.v != 1 || gen_seq(&c.generation).is_none() {
                return Err("CURRENT : format inconnu".into());
            }
            Ok(Some(c))
        }
    }
}

/// Les générations présentes dans le seau, triées.
fn generations(s3: &S3) -> R<Vec<String>> {
    let root = s3.key("gens/");
    let (_, prefixes) = s3.list("gens/", true)?;
    let mut g: Vec<String> = prefixes
        .iter()
        .filter_map(|p| p.strip_prefix(&root).map(|x| x.trim_end_matches('/').to_string()))
        .filter(|x| gen_seq(x).is_some())
        .collect();
    g.sort();
    Ok(g)
}

/// Ce que le démarrage a décidé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// Seau vide, pas de base locale : base neuve.
    Fresh,
    /// Seau vide, base locale : elle devient la première génération.
    Seed,
    /// La base locale est la dernière publiée par ce serveur : on repart d'elle.
    Local(String),
    /// Base restaurée depuis cette génération.
    Restored(String),
}

/// Avant d'ouvrir la base : décide d'où elle vient et la restaure si besoin. Renvoie aussi le
/// numéro de la prochaine génération.
pub fn prepare(s3: &S3, db: &Path, key: &DbKey) -> R<(Start, u64)> {
    let current = read_current(s3)?;
    let local = db.exists();
    match current {
        None => {
            // pas de CURRENT : seulement si le préfixe est vide (sinon : état inconnu, refus)
            let (keys, _) = s3.list("", false)?;
            if !keys.is_empty() {
                return Err(format!(
                    "{} contient {} objet(s) mais pas de CURRENT : état incohérent, refus (rien n'est écrasé)",
                    s3.root(),
                    keys.len()
                ));
            }
            Ok((if local { Start::Seed } else { Start::Fresh }, 1))
        }
        Some(c) => {
            let seq = gen_seq(&c.generation).unwrap_or(0) + 1;
            let mine = read_state(db)?.map(|s| s.generation);
            if local && mine.as_deref() == Some(c.generation.as_str()) {
                return Ok((Start::Local(c.generation), seq));
            }
            if local {
                set_aside(db)?;
            }
            restore(s3, &c.generation, db, key)?;
            Ok((Start::Restored(c.generation), seq))
        }
    }
}

/// Met de côté une base locale périmée (jamais supprimée : elle peut servir à une enquête).
fn set_aside(db: &Path) -> R<()> {
    let tag = format!(".stale-{}", now());
    for suf in ["", "-wal", "-shm", ".key", ".replica"] {
        let p = sibling(db, suf);
        if p.exists() {
            let to = sibling(db, &format!("{suf}{tag}"));
            std::fs::rename(&p, &to).map_err(|e| format!("{} : {e}", p.display()))?;
        }
    }
    eprintln!("⚠ base locale périmée (pas la dernière publiée par ce serveur) : mise de côté ({tag}), restauration depuis S3");
    Ok(())
}

/// Restaure une génération dans `db` (qui ne doit pas exister).
pub fn restore(s3: &S3, g: &str, db: &Path, key: &DbKey) -> R<()> {
    if gen_seq(g).is_none() {
        return Err(format!("génération invalide : {g}"));
    }
    let meta: Meta = serde_json::from_slice(&s3.get(&format!("gens/{g}/meta.json"))?.ok_or(format!("génération {g} sans meta.json"))?)
        .map_err(|e| format!("meta.json de {g} illisible : {e}"))?;
    if meta.v != 1 || meta.generation != g {
        return Err(format!("meta.json de {g} incohérent"));
    }
    key.check(&meta.encryption)?;
    // segments : contigus depuis 0, sinon refus (une base amputée ne passe pas pour complète)
    let seg_root = s3.key(&format!("gens/{g}/wal/"));
    let (keys, _) = s3.list(&format!("gens/{g}/wal/"), false)?;
    let mut idx: Vec<u64> = Vec::with_capacity(keys.len());
    for k in &keys {
        let n = k.strip_prefix(&seg_root).and_then(|x| x.strip_suffix(".seg")).filter(|x| x.len() == 10).and_then(|x| x.parse().ok());
        idx.push(n.ok_or(format!("objet inattendu dans la génération {g} : {k}"))?);
    }
    idx.sort_unstable();
    if idx.iter().enumerate().any(|(i, n)| *n != i as u64) {
        return Err(format!("génération {g} : segments non contigus, refus"));
    }
    let dir = db.parent().ok_or("chemin de base sans dossier")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let tmp_db = sibling(db, ".restoring");
    let tmp_wal = sibling(db, ".restoring-wal");
    if !s3.get_to_file(&format!("gens/{g}/base.db"), &tmp_db)? {
        return Err(format!("génération {g} sans base.db"));
    }
    {
        use std::io::Write;
        let mut w = std::fs::File::create(&tmp_wal).map_err(|e| e.to_string())?;
        for i in &idx {
            let b = s3.get(&seg_name(g, *i))?.ok_or(format!("segment {i} de {g} disparu pendant la restauration"))?;
            w.write_all(&b).map_err(|e| e.to_string())?;
        }
        w.sync_all().map_err(|e| e.to_string())?;
    }
    // en place : descripteur, journal, puis la base en dernier
    super::crypt::write_descriptor(db, &meta.encryption)?;
    let _ = std::fs::remove_file(sibling(db, "-shm"));
    if idx.is_empty() {
        let _ = std::fs::remove_file(&tmp_wal);
        let _ = std::fs::remove_file(sibling(db, "-wal"));
    } else {
        std::fs::rename(&tmp_wal, sibling(db, "-wal")).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp_db, db).map_err(|e| e.to_string())?;
    // la base restaurée doit s'ouvrir avec la clé et être saine (SQLite rejoue le journal ici)
    let c = super::crypt::open(db, Some(key))?;
    let ok: String = c.query_row("PRAGMA quick_check", [], |r| r.get(0)).map_err(|e| format!("base restaurée : {e}"))?;
    if ok != "ok" {
        return Err(format!("base restaurée de {g} corrompue : {ok}"));
    }
    eprintln!("◉ base restaurée depuis S3 : génération {g}, {} segment(s)", idx.len());
    Ok(())
}

/// État de la réplication, pour l'API et les journaux.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    /// Génération courante.
    pub generation: Option<String>,
    /// Segments expédiés dans la génération courante.
    pub segments: u64,
    /// Octets de journal expédiés dans la génération.
    pub shipped_bytes: u64,
    /// Dernier envoi réussi (secondes depuis l'époque).
    pub last_ok: Option<i64>,
    /// Dernière erreur (effacée au premier succès suivant).
    pub last_error: Option<String>,
}

struct Pending {
    tail: Option<(String, u64, Vec<u8>)>,
    new_gen: String,
    base: PathBuf,
    step: u8,
}

struct Shipper {
    s3: S3,
    db: Db,
    path: PathBuf,
    desc: Descriptor,
    cfg: ReplicaSection,
    cur_gen: Option<String>,
    /// Ce que `CURRENT` doit désigner (`None` : absent, seau neuf).
    fence: Option<String>,
    next_seq: u64,
    idx: u64,
    shipped: usize,
    gen_bytes: u64,
    salt: Option<[u8; 8]>,
    pending: Option<Pending>,
    status: Arc<Mutex<Status>>,
    last_fence: Instant,
}

/// Ce que lit le shipper sous le verrou de la connexion.
enum WalRead {
    Nothing,
    Bytes(Vec<u8>, usize, [u8; 8]),
    Reset,
}

impl Shipper {
    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Lit les transactions validées pas encore expédiées. À appeler sous le verrou.
    fn read_wal(&self) -> R<WalRead> {
        let p = sibling(&self.path, "-wal");
        let mut f = match std::fs::File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(if self.shipped > 0 { WalRead::Reset } else { WalRead::Nothing });
            }
            Err(e) => return Err(e.to_string()),
        };
        let len = f.metadata().map_err(|e| e.to_string())?.len() as usize;
        if len < self.shipped {
            return Ok(WalRead::Reset);
        }
        if len < wal::HEADER {
            return Ok(if self.shipped > 0 { WalRead::Reset } else { WalRead::Nothing });
        }
        let mut hb = [0u8; wal::HEADER];
        f.read_exact(&mut hb).map_err(|e| e.to_string())?;
        let h = wal::header(&hb).ok_or("en-tête du journal WAL illisible")?;
        if self.salt.is_some_and(|s| s != h.salt) || !wal::is_boundary(&h, self.shipped) {
            return Ok(WalRead::Reset);
        }
        f.seek(SeekFrom::Start(self.shipped as u64)).map_err(|e| e.to_string())?;
        let mut data = Vec::with_capacity(len - self.shipped);
        f.take((len - self.shipped) as u64).read_to_end(&mut data).map_err(|e| e.to_string())?;
        let end = wal::committed_end(&h, self.shipped, &data);
        if end == self.shipped {
            return Ok(WalRead::Nothing);
        }
        data.truncate(end - self.shipped);
        Ok(WalRead::Bytes(data, end, h.salt))
    }

    fn ok(&self) {
        let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        s.generation = self.cur_gen.clone();
        s.segments = self.idx;
        s.shipped_bytes = self.gen_bytes;
        s.last_ok = Some(now());
        s.last_error = None;
    }

    fn err(&self, e: &str) {
        let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        if s.last_error.as_deref() != Some(e) {
            eprintln!("⚠ réplication S3 : {e}");
        }
        s.last_error = Some(e.to_string());
    }

    /// Un tour : termine une rotation en cours, sinon expédie ; tourne si besoin.
    fn tick(&mut self) -> R<()> {
        if self.pending.is_some() {
            return self.finish_rotation();
        }
        if self.cur_gen.is_none() {
            return self.rotate(false);
        }
        let read = {
            let _g = self.lock();
            self.read_wal()?
        };
        match read {
            WalRead::Nothing => {}
            WalRead::Reset => return self.rotate(true),
            WalRead::Bytes(b, end, salt) => {
                let g = self.cur_gen.clone().ok_or("pas de génération")?;
                let n = b.len() as u64;
                self.s3.put(&seg_name(&g, self.idx), b)?;
                self.idx += 1;
                self.shipped = end;
                self.salt = Some(salt);
                self.gen_bytes += n;
                self.ok();
            }
        }
        if self.gen_bytes >= self.cfg.generation_size_mib << 20 {
            return self.rotate(false);
        }
        Ok(())
    }

    /// Nouvelle génération : sous le verrou, fin du journal + point de contrôle + copie de la
    /// base ; les envois suivent hors verrou.
    fn rotate(&mut self, reset: bool) -> R<()> {
        let base = sibling(&self.path, ".base-upload");
        let tail = {
            let db = self.lock();
            // après une remise à zéro imprévue, la fin du journal n'est pas fiable : la nouvelle
            // base contient de toute façon tout ce qui est validé
            let tail = match (&self.cur_gen, reset) {
                (Some(g), false) => match self.read_wal()? {
                    WalRead::Bytes(b, _, _) => Some((g.clone(), self.idx, b)),
                    _ => None,
                },
                _ => None,
            };
            let (busy, _, _): (i64, i64, i64) = db
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| format!("point de contrôle : {e}"))?;
            if busy != 0 {
                return Err("point de contrôle impossible (base occupée)".into());
            }
            std::fs::copy(&self.path, &base).map_err(|e| format!("copie de la base : {e}"))?;
            tail
        };
        let new_gen = gen_name(self.next_seq);
        self.next_seq += 1;
        self.pending = Some(Pending { tail, new_gen, base, step: 0 });
        // la nouvelle génération repart d'un journal vide
        self.shipped = 0;
        self.salt = None;
        self.finish_rotation()
    }

    fn finish_rotation(&mut self) -> R<()> {
        let Some(mut p) = self.pending.take() else { return Ok(()) };
        let r = self.rotation_steps(&mut p);
        if r.is_err() {
            self.pending = Some(p);
            return r;
        }
        let _ = std::fs::remove_file(&p.base);
        let old = self.cur_gen.replace(p.new_gen.clone());
        self.fence = Some(p.new_gen.clone());
        self.idx = 0;
        self.gen_bytes = 0;
        self.last_fence = Instant::now();
        self.ok();
        eprintln!("◉ réplication S3 : génération {}{}", p.new_gen, old.map(|o| format!(" (après {o})")).unwrap_or_default());
        if let Err(e) = self.retention() {
            self.err(&format!("rétention : {e}"));
        }
        Ok(())
    }

    fn rotation_steps(&self, p: &mut Pending) -> R<()> {
        let g = p.new_gen.clone();
        if p.step == 0 {
            if let Some((old, idx, b)) = &p.tail {
                self.s3.put(&seg_name(old, *idx), b.clone())?;
            }
            p.step = 1;
        }
        if p.step == 1 {
            let m = Meta { v: 1, generation: g.clone(), encryption: self.desc.clone(), created: now() };
            self.s3.put(&format!("gens/{g}/meta.json"), serde_json::to_vec(&m).map_err(|e| e.to_string())?)?;
            p.step = 2;
        }
        if p.step == 2 {
            self.s3.put_file(&format!("gens/{g}/base.db"), &p.base)?;
            p.step = 3;
        }
        if p.step == 3 {
            // garde : personne d'autre n'a pris la main depuis notre dernière génération
            self.fence_check()?;
            let c = Current { v: 1, generation: g.clone() };
            self.s3.put("CURRENT", serde_json::to_vec(&c).map_err(|e| e.to_string())?)?;
            p.step = 4;
        }
        if p.step == 4 {
            let st = LocalState { v: 1, generation: g };
            write_atomic(&state_path(&self.path), &serde_json::to_vec(&st).map_err(|e| e.to_string())?)?;
            p.step = 5;
        }
        Ok(())
    }

    /// `CURRENT` doit toujours désigner notre génération : sinon un autre serveur écrit dans ce
    /// préfixe, et continuer ferait diverger deux bases. Erreur [`FENCED`].
    fn fence_check(&self) -> R<()> {
        let now = read_current(&self.s3)?.map(|c| c.generation);
        if now == self.fence {
            return Ok(());
        }
        Err(format!(
            "{FENCED} : CURRENT désigne {} au lieu de {} ; un autre serveur écrit dans ce préfixe",
            now.as_deref().unwrap_or("rien"),
            self.fence.as_deref().unwrap_or("rien")
        ))
    }

    fn retention(&self) -> R<()> {
        let all = generations(&self.s3)?;
        let cur = self.cur_gen.as_deref().unwrap_or("");
        let older: Vec<&String> = all.iter().filter(|g| g.as_str() < cur).collect();
        let drop_n = older.len().saturating_sub(self.cfg.generations_retained);
        for g in &older[..drop_n] {
            let (keys, _) = self.s3.list(&format!("gens/{g}/"), false)?;
            // meta.json en dernier : une génération à moitié supprimée reste reconnaissable
            let (meta, rest): (Vec<_>, Vec<_>) = keys.into_iter().partition(|k| k.ends_with("/meta.json"));
            for k in rest.iter().chain(meta.iter()) {
                self.s3.delete(k, true)?;
            }
        }
        Ok(())
    }
}

/// Préfixe des erreurs « un autre serveur a pris la main ».
pub const FENCED: &str = "réplication arrêtée";

struct Ctl {
    stop: bool,
    flushed: Option<R<()>>,
}

/// Le thread de réplication.
pub struct Replicator {
    ctl: Arc<(Mutex<Ctl>, Condvar)>,
    status: Arc<Mutex<Status>>,
    timeout: Duration,
    handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Replicator {
    /// Démarre la réplication d'une base déjà ouverte (`wal_autocheckpoint=0`). La première
    /// action est une nouvelle génération (base d'un état connu). `on_fenced` est appelé si un
    /// autre serveur a pris la main (en production : arrêt du processus).
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        s3: S3,
        db: Db,
        path: &Path,
        key: &DbKey,
        cfg: &ReplicaSection,
        start: &Start,
        next_seq: u64,
        on_fenced: Box<dyn Fn(&str) + Send>,
    ) -> R<Replicator> {
        let status = Arc::new(Mutex::new(Status::default()));
        let mut sh = Shipper {
            s3,
            db,
            path: path.to_path_buf(),
            desc: key.descriptor(),
            cfg: cfg.clone(),
            cur_gen: None,
            fence: match start {
                Start::Fresh | Start::Seed => None,
                Start::Local(g) | Start::Restored(g) => Some(g.clone()),
            },
            next_seq,
            idx: 0,
            shipped: 0,
            gen_bytes: 0,
            salt: None,
            pending: None,
            status: status.clone(),
            last_fence: Instant::now(),
        };
        // la première génération est publiée avant de servir : un démarrage dont la base n'est
        // pas encore en sécurité dans le seau échoue tout de suite, pas en silence
        sh.tick()?;
        let ctl = Arc::new((Mutex::new(Ctl { stop: false, flushed: None }), Condvar::new()));
        let c2 = ctl.clone();
        let interval = Duration::from_millis(cfg.interval_ms);
        let handle = std::thread::Builder::new()
            .name("raidee-replica".into())
            .spawn(move || run(sh, c2, interval, on_fenced))
            .map_err(|e| e.to_string())?;
        Ok(Replicator { ctl, status, timeout: Duration::from_secs(cfg.shutdown_flush_timeout_s), handle: Mutex::new(Some(handle)) })
    }

    /// État courant.
    pub fn status(&self) -> Status {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Expédie la fin du journal puis arrête le thread (arrêt propre du serveur). Les écritures
    /// doivent être terminées. Borné par `shutdown_flush_timeout_s`.
    pub fn shutdown(&self) -> R<()> {
        let (m, cv) = &*self.ctl;
        let mut c = m.lock().unwrap_or_else(|p| p.into_inner());
        c.stop = true;
        cv.notify_all();
        let deadline = Instant::now() + self.timeout;
        while c.flushed.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("réplication : fin du journal non expédiée dans le délai".into());
            }
            c = cv.wait_timeout(c, left).map(|(g, _)| g).unwrap_or_else(|p| p.into_inner().0);
        }
        let r = c.flushed.take().unwrap_or(Ok(()));
        drop(c);
        if let Some(h) = self.handle.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = h.join();
        }
        r
    }
}

fn run(mut sh: Shipper, ctl: Arc<(Mutex<Ctl>, Condvar)>, interval: Duration, on_fenced: Box<dyn Fn(&str) + Send>) {
    let (m, cv) = &*ctl;
    let mut backoff = interval;
    loop {
        {
            let c = m.lock().unwrap_or_else(|p| p.into_inner());
            let (c, _) = cv.wait_timeout_while(c, backoff, |c| !c.stop).unwrap_or_else(|p| p.into_inner());
            if c.stop {
                break;
            }
        }
        // garde périodique (toutes les 10 périodes : 10 s par défaut) en plus de celle de chaque
        // rotation
        let mut r = Ok(());
        if sh.last_fence.elapsed() >= interval * 10 && sh.pending.is_none() && sh.cur_gen.is_some() {
            r = sh.fence_check();
            sh.last_fence = Instant::now();
        }
        if r.is_ok() {
            r = sh.tick();
        }
        match r {
            Ok(()) => backoff = interval,
            Err(e) if e.starts_with(FENCED) => {
                sh.err(&e);
                on_fenced(&e);
                let mut c = m.lock().unwrap_or_else(|p| p.into_inner());
                c.flushed = Some(Err(e));
                cv.notify_all();
                return;
            }
            Err(e) => {
                sh.err(&e);
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
    // arrêt : tout ce qui est validé part, rotation en cours comprise (le délai est borné par
    // l'appelant ; on essaie tant qu'il attend)
    let mut r = Err("non tenté".to_string());
    for _ in 0..30 {
        r = sh.tick().and_then(|_| if sh.pending.is_some() { sh.finish_rotation() } else { Ok(()) });
        if r.is_ok() {
            break;
        }
        sh.err(r.as_ref().err().map(String::as_str).unwrap_or(""));
        if r.as_ref().err().is_some_and(|e| e.starts_with(FENCED)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let mut c = m.lock().unwrap_or_else(|p| p.into_inner());
    c.flushed = Some(r);
    cv.notify_all();
}

/// `raidee server db replica status` : CURRENT et générations du seau.
pub fn describe(s3: &S3) -> R<serde_json::Value> {
    let current = read_current(s3)?.map(|c| c.generation);
    let mut gens = Vec::new();
    for g in generations(s3)? {
        let (keys, _) = s3.list(&format!("gens/{g}/wal/"), false)?;
        gens.push(serde_json::json!({ "generation": g, "segments": keys.len() }));
    }
    Ok(serde_json::json!({ "prefix": s3.root(), "current": current, "generations": gens }))
}

/// `raidee server db replica restore` : restaure une génération (défaut : CURRENT) dans un
/// dossier vide, sans toucher au seau (sauvegarde, enquête).
pub fn restore_to(s3: &S3, key: &DbKey, generation: Option<&str>, dir: &Path) -> R<PathBuf> {
    let g = match generation {
        Some(g) => g.to_string(),
        None => read_current(s3)?.ok_or("pas de CURRENT dans le seau")?.generation,
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("{} : {e}", dir.display()))?;
    let db = dir.join("raidee.db");
    if db.exists() {
        return Err(format!("{} existe déjà : choisissez un dossier vide", db.display()));
    }
    restore(s3, &g, &db, key)?;
    Ok(db)
}

/// Le seau a-t-il déjà une base (`CURRENT`) ?
pub fn has_current(s3: &S3) -> R<bool> {
    Ok(read_current(s3)?.is_some())
}

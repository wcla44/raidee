//! Chiffrement de la base SQLite au repos (ADR 0026). Code de sécurité.
//!
//! Le SQLite lié est SQLite3MultipleCiphers (`build.rs`) : chaque page de la base ET du journal
//! WAL est chiffrée et authentifiée par le pager, avant d'atteindre le disque. Ce module :
//!
//! - charge la clé maîtresse (fichier ou variable d'environnement, jamais `server.toml`) ;
//! - en dérive la clé de la base (HKDF-SHA256, contexte `raidee/v1/server-db`) : la clé maîtresse
//!   n'est jamais donnée telle quelle à SQLite, et pourra servir à d'autres usages sans réemploi ;
//! - tient le **descripteur** `raidee.db.key` posé à côté de la base : algorithme et nom de la
//!   clé, jamais la clé. Sa PRÉSENCE est la règle : présent, la base est chiffrée ; absent, elle
//!   est en clair. Une incohérence avec la configuration est une erreur, jamais un repli en clair.
//!
//! Ce que ça empêche : une base lisible sur le disque éphémère d'un pod, dans une sauvegarde ou
//! dans le seau S3 ; l'ouverture silencieuse d'une base en clair alors que le chiffrement est
//! demandé ; un binaire lié par erreur à un SQLite sans chiffrement (`PRAGMA key` y serait ignoré
//! en silence) : [`check_linked`] le refuse.
//!
//! Ce que ça n'empêche pas : un attaquant qui a la clé maîtresse ; le rejeu d'une ANCIENNE page
//! valide par quelqu'un qui peut écrire dans le seau (l'authentification est par page, pas
//! globale ; la chaîne de hachage de l'audit, elle, détecte une retouche, ADR 0019).

use super::R;
use crate::state::{Cipher, EncryptionSection};
use hkdf::Hkdf;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

/// Contexte de dérivation de la clé de la base.
const CONTEXT: &str = "raidee/v1/server-db";

/// Descripteur de chiffrement d'une base (fichier `<base>.key`, objet `meta.json` d'une génération).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    /// Version du format.
    pub v: u32,
    /// Algorithme des pages.
    pub cipher: Cipher,
    /// Nom de la clé maîtresse.
    pub key_id: String,
    /// Dérivation (`hkdf-sha256`).
    pub kdf: String,
    /// Contexte de dérivation.
    pub context: String,
}

/// La clé de la base, prête pour `PRAGMA hexkey` ; effacée de la mémoire à la fin.
pub struct DbKey {
    cipher: Cipher,
    key_id: String,
    hex: Zeroizing<String>,
}

impl std::fmt::Debug for DbKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // jamais la clé, même dans un message de débogage
        write!(f, "DbKey({}, {})", self.cipher.pragma_name(), self.key_id)
    }
}

impl DbKey {
    /// Charge la clé maîtresse décrite par la section et dérive celle de la base.
    pub fn load(s: &EncryptionSection) -> R<DbKey> {
        let raw = Zeroizing::new(match (&s.key_file, &s.key_env) {
            (Some(f), None) => std::fs::read_to_string(f).map_err(|e| format!("[storage.encryption] key_file {} : {e}", f.display()))?,
            (None, Some(v)) => std::env::var(v).map_err(|_| format!("[storage.encryption] variable {v} absente ou illisible"))?,
            _ => return Err("[storage.encryption] : exactement une source parmi key_file et key_env".into()),
        });
        let master = parse_master(raw.trim())?;
        Ok(DbKey::derive(s.cipher, &s.key_id, &master))
    }

    /// Dérive la clé de la base d'une clé maîtresse.
    pub fn derive(cipher: Cipher, key_id: &str, master: &[u8; 32]) -> DbKey {
        let hk = Hkdf::<Sha256>::new(None, master);
        let mut okm = Zeroizing::new([0u8; 32]);
        // 32 octets demandés à HKDF-SHA256 : toujours possible (limite 255 × 32)
        if hk.expand(CONTEXT.as_bytes(), okm.as_mut()).is_err() {
            unreachable!("HKDF-SHA256 : 32 octets toujours disponibles");
        }
        DbKey { cipher, key_id: key_id.to_string(), hex: Zeroizing::new(hex::encode(okm.as_ref())) }
    }

    /// Le descripteur de cette clé.
    pub fn descriptor(&self) -> Descriptor {
        Descriptor { v: 1, cipher: self.cipher, key_id: self.key_id.clone(), kdf: "hkdf-sha256".into(), context: CONTEXT.into() }
    }

    /// Vérifie qu'un descripteur trouvé (sur disque, dans le seau) correspond à cette clé.
    pub fn check(&self, d: &Descriptor) -> R<()> {
        if d.v != 1 || d.kdf != "hkdf-sha256" || d.context != CONTEXT {
            return Err(format!("descripteur de chiffrement inconnu (v{}, {}, {})", d.v, d.kdf, d.context));
        }
        if d.key_id != self.key_id {
            return Err(format!(
                "base chiffrée avec la clé « {} », la configuration donne « {} » (rotation de clé : pas encore prise en charge)",
                d.key_id, self.key_id
            ));
        }
        if d.cipher != self.cipher {
            return Err(format!("base chiffrée en {}, la configuration demande {}", d.cipher.pragma_name(), self.cipher.pragma_name()));
        }
        Ok(())
    }

    /// Clé la connexion : première instruction après l'ouverture, avant toute lecture.
    pub fn apply(&self, db: &Connection) -> R<()> {
        check_linked(db)?;
        let mut sql = format!("PRAGMA cipher = '{}'; PRAGMA hexkey = '{}';", self.cipher.pragma_name(), self.hex.as_str());
        let r = db.execute_batch(&sql);
        sql.zeroize();
        r.map_err(|e| format!("chiffrement : {e}"))?;
        // une mauvaise clé ne se voit qu'à la première lecture : la faire tout de suite
        db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
            .map_err(|_| "base illisible avec cette clé (mauvaise clé, mauvais algorithme ou fichier corrompu)".to_string())?;
        Ok(())
    }

    /// Chiffre en place une base en clair (serveur arrêté) : `PRAGMA rekey` de sqlite3mc, qui ne
    /// fonctionne pas en mode WAL, d'où le passage temporaire en journal classique.
    pub fn encrypt_in_place(&self, db: &Connection) -> R<()> {
        check_linked(db)?;
        let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0)).map_err(|e| e.to_string())?;
        if mode != "delete" {
            return Err(format!("impossible de quitter le mode WAL ({mode}) : un autre processus a-t-il la base ouverte ?"));
        }
        let mut sql = format!("PRAGMA cipher = '{}'; PRAGMA hexrekey = '{}';", self.cipher.pragma_name(), self.hex.as_str());
        let r = db.execute_batch(&sql);
        sql.zeroize();
        r.map_err(|e| format!("chiffrement : {e}"))?;
        db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn parse_master(s: &str) -> R<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("[storage.encryption] : la clé maîtresse doit faire 64 chiffres hexadécimaux (256 bits)".into());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| "[storage.encryption] : clé maîtresse illisible".to_string())?;
    Ok(out)
}

/// Le SQLite lié est-il sqlite3mc ? Sans lui, `PRAGMA key` serait ignoré et la base écrite en
/// clair : refus. Vérifié sur une base en mémoire (la base visée n'est pas encore clée : la
/// moindre requête y échouerait).
pub fn check_linked(_db: &Connection) -> R<()> {
    let mem = Connection::open_in_memory().map_err(|e| e.to_string())?;
    mem.query_row("SELECT sqlite3mc_version()", [], |r| r.get::<_, String>(0))
        .map(|_| ())
        .map_err(|_| "ce binaire n'est pas lié à SQLite3MultipleCiphers : chiffrement impossible, refus".to_string())
}

/// Chemin du descripteur d'une base.
pub fn descriptor_path(db: &Path) -> PathBuf {
    let mut p = db.as_os_str().to_owned();
    p.push(".key");
    PathBuf::from(p)
}

/// Lit le descripteur posé à côté d'une base (absent : `None`).
pub fn read_descriptor(db: &Path) -> R<Option<Descriptor>> {
    let p = descriptor_path(db);
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| format!("{} illisible : {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{} : {e}", p.display())),
    }
}

/// Écrit le descripteur (atomique : fichier temporaire, fsync, renommage).
pub fn write_descriptor(db: &Path, d: &Descriptor) -> R<()> {
    let body = serde_json::to_vec_pretty(d).map_err(|e| e.to_string())?;
    super::replica::write_atomic(&descriptor_path(db), &body)
}

/// Ouvre une base selon la règle du descripteur. `key` : la clé configurée (`None` : pas de
/// chiffrement demandé).
pub fn open(path: &Path, key: Option<&DbKey>) -> R<Connection> {
    let existing = path.exists();
    let desc = read_descriptor(path)?;
    match (key, desc, existing) {
        (Some(k), Some(d), true) => {
            k.check(&d)?;
            let db = Connection::open(path).map_err(|e| e.to_string())?;
            k.apply(&db)?;
            Ok(db)
        }
        (Some(k), _, false) => {
            // nouvelle base : le descripteur d'abord, pour qu'aucune base chiffrée n'existe sans lui
            write_descriptor(path, &k.descriptor())?;
            let db = Connection::open(path).map_err(|e| e.to_string())?;
            k.apply(&db)?;
            Ok(db)
        }
        (Some(_), None, true) => Err(format!(
            "{} est en clair alors que [storage.encryption] est configuré : chiffrez-la d'abord (raidee server db encrypt, serveur arrêté)",
            path.display()
        )),
        (None, Some(d), _) => Err(format!(
            "{} est chiffrée ({}, clé « {} ») mais [storage.encryption] est absent",
            path.display(),
            d.cipher.pragma_name(),
            d.key_id
        )),
        (None, None, _) => Connection::open(path).map_err(|e| e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: &str, b: u8) -> DbKey {
        DbKey::derive(Cipher::Aegis, id, &[b; 32])
    }

    #[test]
    fn the_linked_sqlite_is_sqlite3mc() {
        let db = Connection::open_in_memory().expect("mem");
        check_linked(&db).expect("sqlite3mc lié (sinon le chiffrement serait ignoré en silence)");
    }

    #[test]
    fn an_encrypted_db_is_unreadable_without_its_key_and_on_disk() {
        let d = std::env::temp_dir().join(format!("raidee-crypt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let p = d.join("raidee.db");
        let k = key("k1", 7);
        {
            let db = open(&p, Some(&k)).expect("création");
            db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('secret-marqueur-123');")
                .expect("écrit");
        }
        // ni la base ni son journal ne contiennent le texte en clair
        for f in ["raidee.db", "raidee.db-wal"] {
            if let Ok(b) = std::fs::read(d.join(f)) {
                assert!(!b.windows(19).any(|w| w == b"secret-marqueur-123"), "{f} en clair");
                assert!(!b.starts_with(b"SQLite format 3"), "{f} : en-tête SQLite en clair");
            }
        }
        // bonne clé : lisible
        let db = open(&p, Some(&k)).expect("réouverture");
        let v: String = db.query_row("SELECT x FROM t", [], |r| r.get(0)).expect("lu");
        assert_eq!(v, "secret-marqueur-123");
        drop(db);
        // attaque : même nom de clé, autre clé maîtresse → refus net, pas de base vide
        let err = open(&p, Some(&key("k1", 8))).expect_err("mauvaise clé");
        assert!(err.contains("illisible"), "{err}");
        // autre nom de clé → refus avant même d'essayer
        let err = open(&p, Some(&key("k2", 7))).expect_err("autre key_id");
        assert!(err.contains("k1"), "{err}");
        // attaque : chiffrement retiré de la config → refus, pas d'ouverture « en clair »
        let err = open(&p, None).expect_err("config sans chiffrement");
        assert!(err.contains("chiffrée"), "{err}");
        // descripteur supprimé (pour faire passer la base pour une base en clair) → illisible
        std::fs::remove_file(descriptor_path(&p)).expect("rm");
        let db = open(&p, None).expect("ouverture brute");
        assert!(db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)).is_err(), "rien de lisible sans clé");
        // et une config chiffrée face à une base sans descripteur : refus explicite
        drop(db);
        let err = open(&p, Some(&k)).expect_err("sans descripteur");
        assert!(err.contains("en clair"), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_plain_db_can_be_encrypted_in_place() {
        let d = std::env::temp_dir().join(format!("raidee-crypt-enc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let p = d.join("raidee.db");
        {
            let db = open(&p, None).expect("clair");
            db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('marqueur-en-clair');")
                .expect("écrit");
        }
        let k = key("k1", 9);
        {
            let db = Connection::open(&p).expect("open");
            k.encrypt_in_place(&db).expect("chiffre");
            write_descriptor(&p, &k.descriptor()).expect("desc");
        }
        let b = std::fs::read(&p).expect("lu");
        assert!(!b.windows(17).any(|w| w == b"marqueur-en-clair"));
        let db = open(&p, Some(&k)).expect("réouverture chiffrée");
        let v: String = db.query_row("SELECT x FROM t", [], |r| r.get(0)).expect("lu");
        assert_eq!(v, "marqueur-en-clair");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn master_keys_are_strict_and_never_printed() {
        assert!(parse_master("00").is_err());
        assert!(parse_master(&"g".repeat(64)).is_err());
        assert!(parse_master(&"ab".repeat(32)).is_ok());
        let k = key("k1", 1);
        assert!(!format!("{k:?}").contains(k.hex.as_str()));
        // deux clés maîtresses → deux clés de base différentes
        assert_ne!(key("k1", 1).hex.as_str(), key("k1", 2).hex.as_str());
    }
}

//! Confiance entre raidee-server, les raidlets et les clients.
//!
//! - **Clés hybrides Ed25519 + ML-DSA-87** (ADR 0029) : le serveur signe les missions ; chaque
//!   raidlet signe ses résultats et prouve son identité en signant un défi.
//! - **Signatures avec séparation de domaine** : un préfixe différent par usage, pour qu'une
//!   signature de résultat ne puisse jamais passer pour une signature de mission.
//! - **Jetons d'enrôlement** : URL + empreinte du certificat + clé de signature du serveur + secret
//!   à usage unique. Un seul copier-coller établit la confiance mutuelle.
//! - **TLS épinglé** : on fait confiance à *un* certificat (son empreinte), pas à une AC.
//! - **Audit chaîné** : chaque entrée contient le hash de la précédente.
//!
//! Code de sécurité : petit, testé, relu (AGENTS.md).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use raidee_proto::{Mission, MissionResult};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod release;
pub mod tls;

/// Erreurs de confiance.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    /// Encodage invalide (base64, JSON, longueur de clé…).
    #[error("encodage invalide : {0}")]
    Encoding(String),
    /// Signature absente ou invalide.
    #[error("signature invalide")]
    BadSignature,
    /// Jeton d'enrôlement invalide.
    #[error("jeton d'enrôlement invalide : {0}")]
    BadToken(String),
}

/// Octets aléatoires encodés en base64url (secrets, nonces, jetons).
pub fn random_b64(len: usize) -> String {
    let mut buf = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    B64URL.encode(buf)
}

/// SHA-256 en hexadécimal.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Préfixe des encodages hybrides (clé secrète, clé publique, signature), ADR 0029. Sans
/// préfixe : l'encodage Ed25519 historique (base64 brut).
const HY: &str = "hy1:";
const ED_PUB: usize = 32;
const ED_SIG: usize = 64;
const PQ_SEED: usize = 32;
/// FIPS 204, ML-DSA-87.
const PQ_PUB: usize = 2592;
const PQ_SIG: usize = 4627;

/// Paire de clés de signature : Ed25519, plus ML-DSA-87 (post-quantique) pour une clé hybride
/// (ADR 0029). Une signature hybride n'est valide que si LES DEUX signatures le sont : elle tient
/// tant que l'un des deux algorithmes tient (hybridation par concaténation, guide ANSSI PG-083).
///
/// La moitié ML-DSA est tirée au hasard, indépendamment de la moitié Ed25519 : la dériver de
/// la clé Ed25519 la livrerait à quiconque casse Ed25519.
pub struct Keypair {
    ed: SigningKey,
    pq: Option<aws_lc_rs::signature::PqdsaKeyPair>,
}

fn pq_generate() -> aws_lc_rs::signature::PqdsaKeyPair {
    // seule défaillance possible : le générateur aléatoire du système ; sans lui, rien ne vaut
    aws_lc_rs::signature::PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_87_SIGNING)
        .expect("ML-DSA-87 : génération de clé impossible (aléa du système indisponible)")
}

impl Keypair {
    /// Nouvelle paire HYBRIDE aléatoire (Ed25519 + ML-DSA-87).
    pub fn generate() -> Keypair {
        Keypair { ed: SigningKey::generate(&mut rand::rngs::OsRng), pq: Some(pq_generate()) }
    }
    /// Depuis la clé secrète encodée : `hy1:<base64(ed25519 ‖ graine ML-DSA)>`, ou base64 d'une
    /// clé Ed25519 seule (clé d'avant l'ADR 0029 : voir [`Keypair::upgraded`]).
    pub fn from_b64(s: &str) -> Result<Keypair, TrustError> {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix(HY) {
            let raw = zeroize::Zeroizing::new(B64.decode(rest).map_err(|e| TrustError::Encoding(e.to_string()))?);
            if raw.len() != 32 + PQ_SEED {
                return Err(TrustError::Encoding("clé hybride de 64 octets attendue".into()));
            }
            let mut ed = [0u8; 32];
            ed.copy_from_slice(&raw[..32]);
            let pq = aws_lc_rs::signature::PqdsaKeyPair::from_seed(&aws_lc_rs::signature::ML_DSA_87_SIGNING, &raw[32..])
                .map_err(|_| TrustError::Encoding("graine ML-DSA invalide".into()))?;
            let k = Keypair { ed: SigningKey::from_bytes(&ed), pq: Some(pq) };
            zeroize::Zeroize::zeroize(&mut ed);
            return Ok(k);
        }
        let raw = B64.decode(s).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| TrustError::Encoding("clé de 32 octets attendue".into()))?;
        Ok(Keypair { ed: SigningKey::from_bytes(&arr), pq: None })
    }
    /// La clé est-elle hybride ?
    pub fn is_hybrid(&self) -> bool {
        self.pq.is_some()
    }
    /// Clé historique (Ed25519 seule) complétée d'une moitié ML-DSA-87 neuve : MÊME identité
    /// Ed25519 (les épingles existantes reconnaissent la clé), plus la moitié post-quantique.
    /// `None` si la clé est déjà hybride. À PERSISTER avant usage : une moitié ML-DSA perdue est
    /// une identité perdue.
    pub fn upgraded(&self) -> Option<Keypair> {
        match self.pq {
            Some(_) => None,
            None => Some(Keypair { ed: self.ed.clone(), pq: Some(pq_generate()) }),
        }
    }
    /// Clé secrète encodée (à stocker en 0600).
    pub fn secret_b64(&self) -> String {
        match &self.pq {
            None => B64.encode(self.ed.to_bytes()),
            Some(pq) => {
                let mut raw = zeroize::Zeroizing::new(self.ed.to_bytes().to_vec());
                // la graine est gardée par aws-lc pour toute clé créée par generate/from_seed
                let seed = pq.seed().expect("graine ML-DSA conservée (clé créée par graine)");
                raw.extend_from_slice(seed.as_ref());
                format!("{HY}{}", B64.encode(raw.as_slice()))
            }
        }
    }
    /// Clé publique encodée : `hy1:<base64(ed25519 ‖ ML-DSA-87)>`, ou base64 Ed25519.
    pub fn public_b64(&self) -> String {
        use aws_lc_rs::signature::KeyPair as _;
        match &self.pq {
            None => B64.encode(self.ed.verifying_key().to_bytes()),
            Some(pq) => {
                let mut raw = self.ed.verifying_key().to_bytes().to_vec();
                raw.extend_from_slice(pq.public_key().as_ref());
                format!("{HY}{}", B64.encode(raw))
            }
        }
    }
    fn sign_ed_only(&self, domain: &[u8], msg: &[u8]) -> String {
        let mut data = domain.to_vec();
        data.extend_from_slice(msg);
        B64.encode(self.ed.sign(&data).to_bytes())
    }
    fn sign(&self, domain: &[u8], msg: &[u8]) -> String {
        let mut data = domain.to_vec();
        data.extend_from_slice(msg);
        let ed = self.ed.sign(&data).to_bytes();
        match &self.pq {
            None => B64.encode(ed),
            Some(pq) => {
                let mut sig = vec![0u8; PQ_SIG];
                // tampon à la taille exacte de ML-DSA-87 : seule une panne d'aws-lc peut échouer
                let n = pq.sign(&data, &mut sig).expect("ML-DSA-87 : signature impossible");
                sig.truncate(n);
                let mut raw = ed.to_vec();
                raw.extend_from_slice(&sig);
                format!("{HY}{}", B64.encode(raw))
            }
        }
    }
}

/// Une clé publique décodée.
enum PubKey {
    Classic(VerifyingKey),
    Hybrid(VerifyingKey, Vec<u8>),
}

fn parse_pub(s: &str) -> Result<PubKey, TrustError> {
    let s = s.trim();
    let (hy, raw) = match s.strip_prefix(HY) {
        Some(r) => (true, B64.decode(r).map_err(|e| TrustError::Encoding(e.to_string()))?),
        None => (false, B64.decode(s).map_err(|e| TrustError::Encoding(e.to_string()))?),
    };
    let need = if hy { ED_PUB + PQ_PUB } else { ED_PUB };
    if raw.len() != need {
        return Err(TrustError::Encoding(format!("clé publique de {need} octets attendue")));
    }
    let mut ed = [0u8; ED_PUB];
    ed.copy_from_slice(&raw[..ED_PUB]);
    let ed = VerifyingKey::from_bytes(&ed).map_err(|_| TrustError::Encoding("clé Ed25519 invalide".into()))?;
    Ok(if hy { PubKey::Hybrid(ed, raw[ED_PUB..].to_vec()) } else { PubKey::Classic(ed) })
}

/// Écrit un fichier secret de façon atomique : temporaire créé en 0600 (jamais lisible par
/// d'autres, même un instant), fsync, renommage. Un arrêt au milieu laisse l'ancienne clé intacte,
/// jamais un fichier tronqué (une clé perdue = une identité perdue).
pub fn write_secret_atomic(path: &std::path::Path, content: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let r = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r.map_err(|e| format!("{} : {e}", path.display()))
}

/// Nom du fichier, dans le dossier d'état du raidlet, où est gardée la clé hybride du serveur
/// adoptée en ligne (ADR 0029).
pub const SERVER_KEY_PIN_FILE: &str = "server_signing_key";

/// L'épingle effective de la clé du serveur : celle de la configuration, ou sa version hybride
/// adoptée en ligne (fichier [`SERVER_KEY_PIN_FILE`]) si elle porte la même identité Ed25519.
/// Une configuration qui épingle une AUTRE clé (ré-enrôlement) l'emporte toujours.
pub fn effective_server_pin(config_pin: &str, state_dir: Option<&std::path::Path>) -> String {
    let adopted = state_dir.and_then(|d| std::fs::read_to_string(d.join(SERVER_KEY_PIN_FILE)).ok());
    match adopted {
        Some(a)
            if is_hybrid_public(&a) && same_ed25519(config_pin, &a) && (!is_hybrid_public(config_pin) || config_pin.trim() == a.trim()) =>
        {
            a.trim().to_string()
        }
        _ => config_pin.trim().to_string(),
    }
}

/// La clé publique est-elle hybride (Ed25519 + ML-DSA-87) ?
pub fn is_hybrid_public(pubkey: &str) -> bool {
    matches!(parse_pub(pubkey), Ok(PubKey::Hybrid(..)))
}

/// Deux clés publiques ont-elles la même identité Ed25519 ? (une clé historique et sa version
/// hybride, après [`Keypair::upgraded`])
pub fn same_ed25519(a: &str, b: &str) -> bool {
    let ed = |k: &str| match parse_pub(k) {
        Ok(PubKey::Classic(e) | PubKey::Hybrid(e, _)) => Some(e.to_bytes()),
        Err(_) => None,
    };
    matches!((ed(a), ed(b)), (Some(x), Some(y)) if x == y)
}

/// Vérifie une signature.
///
/// - clé HYBRIDE : la signature doit être hybride et ses DEUX moitiés valides ; une signature
///   Ed25519 seule est refusée (pas de rétrogradation) ;
/// - clé historique (Ed25519) : la moitié Ed25519 est vérifiée, que la signature soit hybride ou
///   non (transition : un serveur à jour signe pour des raidlets qui n'épinglent encore que sa
///   moitié Ed25519 ; la protection est alors celle d'avant, ni plus ni moins).
fn verify(pubkey: &str, domain: &[u8], msg: &[u8], sig: &str) -> Result<(), TrustError> {
    let key = parse_pub(pubkey)?;
    let sig = sig.trim();
    let (hy, raw) = match sig.strip_prefix(HY) {
        Some(r) => (true, B64.decode(r).map_err(|_| TrustError::BadSignature)?),
        None => (false, B64.decode(sig).map_err(|_| TrustError::BadSignature)?),
    };
    if raw.len() != if hy { ED_SIG + PQ_SIG } else { ED_SIG } {
        return Err(TrustError::BadSignature);
    }
    let mut data = domain.to_vec();
    data.extend_from_slice(msg);
    let mut ed_sig = [0u8; ED_SIG];
    ed_sig.copy_from_slice(&raw[..ED_SIG]);
    let ed_ok = |k: &VerifyingKey| k.verify(&data, &Signature::from_bytes(&ed_sig)).map_err(|_| TrustError::BadSignature);
    match key {
        PubKey::Classic(k) => ed_ok(&k),
        PubKey::Hybrid(k, pq) => {
            if !hy {
                return Err(TrustError::BadSignature);
            }
            ed_ok(&k)?;
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_87, &pq)
                .verify(&data, &raw[ED_SIG..])
                .map_err(|_| TrustError::BadSignature)
        }
    }
}

const D_MISSION: &[u8] = b"raidee-mission-v1\n";
const D_RESULT: &[u8] = b"raidee-result-v1\n";
const D_AUTH: &[u8] = b"raidee-auth-v1\n";
const D_KEY: &[u8] = b"raidee-server-key-v1\n";

fn mission_bytes(m: &Mission) -> Vec<u8> {
    let mut c = m.clone();
    c.signature = None;
    serde_json::to_vec(&c).unwrap_or_default()
}

fn result_bytes(r: &MissionResult) -> Vec<u8> {
    let mut c = r.clone();
    c.signature = None;
    serde_json::to_vec(&c).unwrap_or_default()
}

/// Signe une mission (serveur).
pub fn sign_mission(key: &Keypair, m: &mut Mission) {
    m.signature = None;
    m.signature = Some(key.sign(D_MISSION, &mission_bytes(m)));
}

/// Signe une mission avec la seule moitié Ed25519, pour un raidlet d'avant l'ADR 0029 (protocole
/// < 3) qui ne sait pas lire une signature hybride : exactement sa protection d'avant. Un raidlet
/// qui épingle la clé hybride refuse une telle signature (pas de rétrogradation).
pub fn sign_mission_classic(key: &Keypair, m: &mut Mission) {
    m.signature = None;
    m.signature = Some(key.sign_ed_only(D_MISSION, &mission_bytes(m)));
}

/// Vérifie la signature d'une mission (raidlet), avec la clé du serveur épinglée.
pub fn verify_mission(server_pub_b64: &str, m: &Mission) -> Result<(), TrustError> {
    let sig = m.signature.as_deref().ok_or(TrustError::BadSignature)?;
    verify(server_pub_b64, D_MISSION, &mission_bytes(m), sig)
}

/// Âge maximal d'une approbation au moment où la mission native est émise (secondes).
pub const MAX_APPROVAL_AGE_S: u64 = 3600;

/// Contrôle la preuve de validation d'une mission de l'anneau native, APRÈS `verify_mission`
/// (la preuve est couverte par la signature du serveur). Partagé par le raidlet et l'exécuteur
/// privilégié, qui l'appliquent chacun.
///
/// Empêche : une mission native sans validation ; une auto-validation (proposant = approbateur) ;
/// un script différent de celui qui a été approuvé ; une approbation périmée ou datée du futur.
pub fn check_approval(m: &Mission) -> Result<&raidee_proto::Approval, &'static str> {
    if m.ring != raidee_proto::Ring::Native {
        return Err("mission hors anneau native");
    }
    let a = m.approval.as_ref().ok_or("mission native sans validation")?;
    if a.approved_by.trim().is_empty() || a.proposed_by.trim().is_empty() || a.proposal.trim().is_empty() {
        return Err("validation incomplète");
    }
    if a.approved_by == a.proposed_by {
        return Err("auto-validation refusée (quatre yeux)");
    }
    if a.script_sha256 != sha256_hex(m.script.as_bytes()) {
        return Err("le script ne correspond pas au script approuvé");
    }
    if a.approved_at > m.issued_at + 60 || m.issued_at.saturating_sub(a.approved_at) > MAX_APPROVAL_AGE_S {
        return Err("validation périmée ou datée du futur");
    }
    Ok(a)
}

/// Signe un résultat (raidlet).
pub fn sign_result(key: &Keypair, r: &mut MissionResult) {
    r.signature = None;
    r.signature = Some(key.sign(D_RESULT, &result_bytes(r)));
}

/// Vérifie la signature d'un résultat (serveur), avec la clé enregistrée du raidlet.
pub fn verify_result(raidlet_pub_b64: &str, r: &MissionResult) -> Result<(), TrustError> {
    let sig = r.signature.as_deref().ok_or(TrustError::BadSignature)?;
    verify(raidlet_pub_b64, D_RESULT, &result_bytes(r), sig)
}

fn auth_bytes(nonce: &str, raidlet: &str, server_fp: &str) -> Vec<u8> {
    format!("{nonce}\n{raidlet}\n{server_fp}").into_bytes()
}

/// Preuve d'identité d'un raidlet : signature du défi, liée à son nom et au certificat du
/// serveur qu'il a vérifié (une preuve ne peut pas être rejouée vers un autre serveur).
pub fn sign_auth(key: &Keypair, nonce: &str, raidlet: &str, server_fp: &str) -> String {
    key.sign(D_AUTH, &auth_bytes(nonce, raidlet, server_fp))
}

/// Vérifie une preuve d'identité (serveur).
pub fn verify_auth(pub_b64: &str, nonce: &str, raidlet: &str, server_fp: &str, sig: &str) -> Result<(), TrustError> {
    verify(pub_b64, D_AUTH, &auth_bytes(nonce, raidlet, server_fp), sig)
}

fn key_bytes(new_pub: &str, raidlet: &str, session: &str) -> Vec<u8> {
    format!("{new_pub}\n{raidlet}\n{session}").into_bytes()
}

/// Annonce de la clé hybride du serveur à un raidlet qui n'épingle encore que sa moitié Ed25519
/// (ADR 0029) : preuve de possession des DEUX moitiés, liée au raidlet et à la session.
pub fn sign_server_key(key: &Keypair, raidlet: &str, session: &str) -> String {
    key.sign(D_KEY, &key_bytes(&key.public_b64(), raidlet, session))
}

/// Vérifie une annonce de clé serveur face à l'épingle actuelle du raidlet. Acceptée seulement si
/// la clé annoncée est hybride, porte la MÊME identité Ed25519 que l'épingle, et que la preuve
/// vérifie avec les deux moitiés. Une épingle déjà hybride n'accepte que la même clé.
pub fn verify_server_key(pinned: &str, new_pub: &str, raidlet: &str, session: &str, proof: &str) -> Result<(), TrustError> {
    if !is_hybrid_public(new_pub) || !same_ed25519(pinned, new_pub) {
        return Err(TrustError::BadSignature);
    }
    if is_hybrid_public(pinned) && pinned.trim() != new_pub.trim() {
        return Err(TrustError::BadSignature);
    }
    verify(new_pub, D_KEY, &key_bytes(new_pub, raidlet, session), proof)
}

/// Contenu d'un jeton d'enrôlement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JoinToken {
    /// Version du format.
    pub v: u32,
    /// URL du serveur.
    pub url: String,
    /// Empreinte du certificat TLS du serveur (`sha256:…`).
    pub fp: String,
    /// Clé publique de signature des missions (base64).
    pub sk: String,
    /// Nom attendu du raidlet.
    pub name: String,
    /// Secret à usage unique.
    pub secret: String,
    /// Expiration (secondes Unix).
    pub exp: u64,
}

const TOKEN_PREFIX: &str = "raidee-join-";

impl JoinToken {
    /// Encode en `raidee-join-…`.
    pub fn encode(&self) -> String {
        format!("{TOKEN_PREFIX}{}", B64URL.encode(serde_json::to_vec(self).unwrap_or_default()))
    }
    /// Décode un `raidee-join-…`.
    pub fn decode(s: &str) -> Result<JoinToken, TrustError> {
        let body = s.trim().strip_prefix(TOKEN_PREFIX).ok_or_else(|| TrustError::BadToken("préfixe raidee-join- absent".into()))?;
        let raw = B64URL.decode(body).map_err(|e| TrustError::BadToken(e.to_string()))?;
        let t: JoinToken = serde_json::from_slice(&raw).map_err(|e| TrustError::BadToken(e.to_string()))?;
        if t.v != 1 {
            return Err(TrustError::BadToken(format!("version {} inconnue", t.v)));
        }
        Ok(t)
    }
}

/// Hash d'une entrée d'audit chaînée : `sha256(précédent || contenu)`.
pub fn chain_hash(prev: &str, entry_json: &str) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(b"\n");
    h.update(entry_json.as_bytes());
    hex::encode(h.finalize())
}

#[cfg(test)]
mod hybrid_tests {
    use super::*;

    fn b64_raw(s: &str) -> Vec<u8> {
        B64.decode(s.trim_start_matches(HY)).expect("b64")
    }

    #[test]
    fn hybrid_signatures_need_both_halves() {
        let k = Keypair::generate();
        assert!(k.is_hybrid() && is_hybrid_public(&k.public_b64()));
        let sig = k.sign(D_MISSION, b"m");
        assert!(verify(&k.public_b64(), D_MISSION, b"m", &sig).is_ok());
        assert_eq!(b64_raw(&sig).len(), ED_SIG + PQ_SIG);
        // attaque : moitié ML-DSA altérée, moitié Ed25519 intacte → refus
        let mut raw = b64_raw(&sig);
        raw[ED_SIG + 10] ^= 1;
        assert!(verify(&k.public_b64(), D_MISSION, b"m", &format!("{HY}{}", B64.encode(&raw))).is_err());
        // attaque : moitié Ed25519 altérée, moitié ML-DSA intacte → refus
        let mut raw = b64_raw(&sig);
        raw[3] ^= 1;
        assert!(verify(&k.public_b64(), D_MISSION, b"m", &format!("{HY}{}", B64.encode(&raw))).is_err());
        // attaque : rétrogradation — seule la moitié Ed25519, présentée comme signature classique
        let ed_only = B64.encode(&b64_raw(&sig)[..ED_SIG]);
        assert!(verify(&k.public_b64(), D_MISSION, b"m", &ed_only).is_err(), "signature classique acceptée par une clé hybride");
        // autre domaine, autre message → refus
        assert!(verify(&k.public_b64(), D_RESULT, b"m", &sig).is_err());
        assert!(verify(&k.public_b64(), D_MISSION, b"x", &sig).is_err());
        // une moitié ML-DSA d'une autre clé greffée sur la bonne moitié Ed25519 → refus
        let other = Keypair::generate();
        let mut raw = b64_raw(&sig);
        raw[ED_SIG..].copy_from_slice(&b64_raw(&other.sign(D_MISSION, b"m"))[ED_SIG..]);
        assert!(verify(&k.public_b64(), D_MISSION, b"m", &format!("{HY}{}", B64.encode(&raw))).is_err());
    }

    #[test]
    fn keys_roundtrip_and_upgrade_keeps_the_ed25519_identity() {
        let k = Keypair::generate();
        let k2 = Keypair::from_b64(&k.secret_b64()).expect("relue");
        assert_eq!(k.public_b64(), k2.public_b64());
        let legacy = Keypair::from_b64(&B64.encode([7u8; 32])).expect("historique");
        assert!(!legacy.is_hybrid());
        let old_pub = legacy.public_b64();
        let up = legacy.upgraded().expect("historique");
        assert!(up.upgraded().is_none(), "déjà hybride");
        assert!(up.is_hybrid() && same_ed25519(&old_pub, &up.public_b64()));
        // une épingle historique vérifie la moitié Ed25519 d'une signature hybride (transition)
        assert!(verify(&old_pub, D_MISSION, b"m", &up.sign(D_MISSION, b"m")).is_ok());
        // deux mises à niveau de la même clé donnent deux moitiés ML-DSA différentes (aléa)
        let again = Keypair::from_b64(&B64.encode([7u8; 32])).expect("h").upgraded().expect("h");
        assert_ne!(again.public_b64(), up.public_b64());
        assert!(Keypair::from_b64("hy1:AAAA").is_err());
    }

    #[test]
    fn server_key_announcements_are_bound_and_cannot_swap_identity() {
        let legacy = Keypair::from_b64(&B64.encode([9u8; 32])).expect("h");
        let pin = legacy.public_b64();
        let srv = legacy.upgraded().expect("h");
        let proof = sign_server_key(&srv, "r1", "s1");
        assert!(verify_server_key(&pin, &srv.public_b64(), "r1", "s1", &proof).is_ok());
        // autre raidlet, autre session : refus (pas de rejeu de l'annonce)
        assert!(verify_server_key(&pin, &srv.public_b64(), "r2", "s1", &proof).is_err());
        assert!(verify_server_key(&pin, &srv.public_b64(), "r1", "s2", &proof).is_err());
        // attaque : une clé hybride d'un AUTRE serveur (autre identité Ed25519) → refus
        let evil = Keypair::generate();
        assert!(verify_server_key(&pin, &evil.public_b64(), "r1", "s1", &sign_server_key(&evil, "r1", "s1")).is_err());
        // attaque : même Ed25519 (volée) mais moitié ML-DSA de l'attaquant, une fois l'épingle hybride → refus
        let hybrid_pin = srv.public_b64();
        let swapped = Keypair::from_b64(&B64.encode([9u8; 32])).expect("h").upgraded().expect("h");
        assert!(verify_server_key(&hybrid_pin, &swapped.public_b64(), "r1", "s1", &sign_server_key(&swapped, "r1", "s1")).is_err());
        // annonce d'une clé classique : refus
        assert!(verify_server_key(&pin, &pin, "r1", "s1", &proof).is_err());
    }

    #[test]
    fn a_classic_mission_signature_passes_old_pins_only() {
        use raidee_proto::{Limits, RaidletId, Ring, TargetId};
        let srv = Keypair::from_b64(&B64.encode([3u8; 32])).expect("h").upgraded().expect("h");
        let old_pin = Keypair::from_b64(&B64.encode([3u8; 32])).expect("h").public_b64();
        let mut m = Mission {
            id: "m".into(),
            raidlet: RaidletId("r".into()),
            target: TargetId("t".into()),
            script: "true".into(),
            ring: Ring::Sandbox,
            limits: Limits { timeout_s: 1, max_output_bytes: 1024 },
            issued_at: 1,
            expires_at: 2,
            nonce: "n".into(),
            on_behalf_of: "x".into(),
            approval: None,
            session: None,
            signature: None,
        };
        sign_mission_classic(&srv, &mut m);
        assert!(verify_mission(&old_pin, &m).is_ok(), "raidlet d'avant l'ADR 0029");
        assert!(verify_mission(&srv.public_b64(), &m).is_err(), "rétrogradation refusée par une épingle hybride");
        sign_mission(&srv, &mut m);
        assert!(verify_mission(&srv.public_b64(), &m).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use raidee_proto::{Limits, RaidletId, Ring, TargetId};

    fn mission() -> Mission {
        Mission {
            id: "m1".into(),
            raidlet: RaidletId("srv1".into()),
            target: TargetId("srv1".into()),
            script: "uptime".into(),
            ring: Ring::Sandbox,
            limits: Limits { timeout_s: 30, max_output_bytes: 65536 },
            issued_at: 1,
            expires_at: 2,
            nonce: "n".into(),
            on_behalf_of: "alice".into(),
            approval: None,
            session: None,
            signature: None,
        }
    }

    fn native_mission() -> Mission {
        let mut m = mission();
        m.ring = raidee_proto::Ring::Native;
        m.issued_at = 1_800_000_000;
        m.expires_at = m.issued_at + 120;
        m.approval = Some(raidee_proto::Approval {
            proposal: "p-1".into(),
            proposed_by: "claude".into(),
            approved_by: "alice".into(),
            script_sha256: sha256_hex(m.script.as_bytes()),
            approved_at: m.issued_at,
        });
        m
    }

    #[test]
    fn approval_checks() {
        assert!(check_approval(&native_mission()).is_ok());
        // sandbox, ou native sans preuve
        assert!(check_approval(&mission()).is_err());
        let mut m = native_mission();
        m.approval = None;
        assert!(check_approval(&m).is_err());
        // auto-validation
        let mut m = native_mission();
        if let Some(a) = m.approval.as_mut() {
            a.approved_by = "claude".into();
        }
        assert_eq!(check_approval(&m).err(), Some("auto-validation refusée (quatre yeux)"));
        // script modifié après approbation
        let mut m = native_mission();
        m.script.push_str("; rm -rf /");
        assert_eq!(check_approval(&m).err(), Some("le script ne correspond pas au script approuvé"));
        // approbation périmée / du futur
        let mut m = native_mission();
        if let Some(a) = m.approval.as_mut() {
            a.approved_at = m.issued_at - MAX_APPROVAL_AGE_S - 1;
        }
        assert!(check_approval(&m).is_err());
        let mut m = native_mission();
        if let Some(a) = m.approval.as_mut() {
            a.approved_at = m.issued_at + 3600;
        }
        assert!(check_approval(&m).is_err());
    }

    #[test]
    fn approval_is_covered_by_signature() {
        let k = Keypair::generate();
        let mut m = native_mission();
        sign_mission(&k, &mut m);
        assert!(verify_mission(&k.public_b64(), &m).is_ok());
        if let Some(a) = m.approval.as_mut() {
            a.approved_by = "quelqu-un-d-autre".into();
        }
        assert!(verify_mission(&k.public_b64(), &m).is_err());
    }

    #[test]
    fn mission_signature_roundtrip_and_tamper() {
        let k = Keypair::generate();
        let mut m = mission();
        sign_mission(&k, &mut m);
        assert!(verify_mission(&k.public_b64(), &m).is_ok());
        m.script = "rm -rf /".into();
        assert!(verify_mission(&k.public_b64(), &m).is_err());
    }

    #[test]
    fn unsigned_mission_is_rejected() {
        let k = Keypair::generate();
        assert!(verify_mission(&k.public_b64(), &mission()).is_err());
    }

    #[test]
    fn signature_domains_do_not_mix() {
        // une signature d'authentification ne vaut pas signature de mission
        let k = Keypair::generate();
        let mut m = mission();
        m.signature = Some(sign_auth(&k, "x", "y", "z"));
        assert!(verify_mission(&k.public_b64(), &m).is_err());
    }

    #[test]
    fn auth_is_bound_to_server_fingerprint() {
        let k = Keypair::generate();
        let sig = sign_auth(&k, "nonce", "srv1", "sha256:aa");
        assert!(verify_auth(&k.public_b64(), "nonce", "srv1", "sha256:aa", &sig).is_ok());
        assert!(verify_auth(&k.public_b64(), "nonce", "srv1", "sha256:bb", &sig).is_err());
    }

    #[test]
    fn join_token_roundtrip() {
        let t = JoinToken {
            v: 1,
            url: "https://s:8443".into(),
            fp: "sha256:ab".into(),
            sk: "k".into(),
            name: "srv1".into(),
            secret: random_b64(32),
            exp: 9,
        };
        assert_eq!(JoinToken::decode(&t.encode()).expect("decode"), t);
        assert!(JoinToken::decode("garbage").is_err());
    }

    #[test]
    fn keypair_roundtrip() {
        let k = Keypair::generate();
        let k2 = Keypair::from_b64(&k.secret_b64()).expect("load");
        assert_eq!(k.public_b64(), k2.public_b64());
    }
}

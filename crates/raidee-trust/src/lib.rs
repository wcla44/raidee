//! Confiance entre raidee-server, les raidlets et les clients.
//!
//! - **Clés Ed25519** : le serveur signe les missions ; chaque raidlet signe ses résultats et
//!   prouve son identité en signant un défi.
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

/// Paire de clés Ed25519.
pub struct Keypair(SigningKey);

impl Keypair {
    /// Nouvelle paire aléatoire.
    pub fn generate() -> Keypair {
        Keypair(SigningKey::generate(&mut rand::rngs::OsRng))
    }
    /// Depuis la clé secrète encodée en base64.
    pub fn from_b64(s: &str) -> Result<Keypair, TrustError> {
        let raw = B64.decode(s.trim()).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| TrustError::Encoding("clé de 32 octets attendue".into()))?;
        Ok(Keypair(SigningKey::from_bytes(&arr)))
    }
    /// Clé secrète en base64 (à stocker en 0600).
    pub fn secret_b64(&self) -> String {
        B64.encode(self.0.to_bytes())
    }
    /// Clé publique en base64.
    pub fn public_b64(&self) -> String {
        B64.encode(self.0.verifying_key().to_bytes())
    }
    fn sign(&self, domain: &[u8], msg: &[u8]) -> String {
        let mut data = domain.to_vec();
        data.extend_from_slice(msg);
        B64.encode(self.0.sign(&data).to_bytes())
    }
}

fn verify(pubkey_b64: &str, domain: &[u8], msg: &[u8], sig_b64: &str) -> Result<(), TrustError> {
    let raw = B64.decode(pubkey_b64.trim()).map_err(|e| TrustError::Encoding(e.to_string()))?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| TrustError::Encoding("clé publique de 32 octets attendue".into()))?;
    let key = VerifyingKey::from_bytes(&arr).map_err(|_| TrustError::BadSignature)?;
    let sig_raw = B64.decode(sig_b64.trim()).map_err(|_| TrustError::BadSignature)?;
    let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| TrustError::BadSignature)?;
    let mut data = domain.to_vec();
    data.extend_from_slice(msg);
    key.verify(&data, &Signature::from_bytes(&sig_arr)).map_err(|_| TrustError::BadSignature)
}

const D_MISSION: &[u8] = b"raidee-mission-v1\n";
const D_RESULT: &[u8] = b"raidee-result-v1\n";
const D_AUTH: &[u8] = b"raidee-auth-v1\n";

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

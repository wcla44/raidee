//! TLS épinglé : on fait confiance à un certificat précis (son empreinte SHA-256), pas à une AC.
//!
//! Le serveur raidee utilise un certificat auto-signé ; son empreinte voyage dans le jeton
//! d'enrôlement (raidlets) et est donnée à `raidee login --fingerprint` (clients). La signature
//! de la poignée de main est vérifiée normalement : seul le choix du certificat de confiance change.

use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::sync::Arc;

/// Le fournisseur cryptographique des liens ENTRE composants raidee (serveur ↔ raidlets, CLI →
/// serveur) : aws-lc-rs, échange de clés **hybride post-quantique uniquement** (ADR 0028).
///
/// - `SECP384R1MLKEM1024` (P-384 + ML-KEM-1024) en premier : niveau de sécurité le plus élevé,
///   comme le recommande l'ANSSI (hybridation entre un mécanisme éprouvé et un standard
///   post-quantique ; courbe d'au moins 384 bits) ; c'est celui que négocient nos propres clients ;
/// - `X25519MLKEM768` ensuite : l'hybride que parlent les navigateurs (web UI jointe en direct).
///
/// Aucun groupe purement classique : un enregistrement du trafic aujourd'hui (jetons, sorties
/// de missions) ne pourra pas être déchiffré par un ordinateur quantique demain (« harvest now,
/// decrypt later »). Suites TLS 1.3 à clé de 256 bits seulement (AES-256-GCM, ChaCha20-Poly1305).
pub fn provider() -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
    CryptoProvider {
        kx_groups: vec![kx_group::SECP384R1MLKEM1024, kx_group::X25519MLKEM768],
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384, cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
        ..default_provider()
    }
}

/// Le fournisseur des connexions vers des services TIERS (S3, PostgreSQL, Prometheus/Mimir,
/// Loki, Graylog, API Kubernetes, sondes TLS) : hybride post-quantique proposé en premier, repli
/// classique accepté, car beaucoup de ces services ne parlent pas encore l'hybride (ADR 0028).
pub fn provider_external() -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    CryptoProvider {
        kx_groups: vec![kx_group::SECP384R1MLKEM1024, kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP384R1, kx_group::SECP256R1],
        ..default_provider()
    }
}

/// Versions TLS des liens entre composants raidee : TLS 1.3 seulement.
pub static INTERNAL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Empreinte d'un certificat : `sha256:<hex>` du DER.
pub fn fingerprint(cert_der: &[u8]) -> String {
    format!("sha256:{}", crate::sha256_hex(cert_der))
}

/// Vérificateur qui n'accepte que le certificat dont l'empreinte est épinglée.
#[derive(Debug)]
pub struct PinnedVerifier {
    fingerprint: String,
    provider: Arc<CryptoProvider>,
}

impl PinnedVerifier {
    /// Épingle `fingerprint` (`sha256:…`).
    pub fn new(fingerprint: &str) -> PinnedVerifier {
        PinnedVerifier { fingerprint: fingerprint.trim().to_ascii_lowercase(), provider: Arc::new(provider()) }
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if fingerprint(end_entity.as_ref()) == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "certificat du serveur inattendu (empreinte {} au lieu de {})",
                fingerprint(end_entity.as_ref()),
                self.fingerprint
            )))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Configuration client TLS épinglée.
pub fn pinned_client_config(fingerprint: &str) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(INTERNAL_VERSIONS)
        .expect("TLS 1.3 est pris en charge par aws-lc-rs")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(fingerprint)))
        .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, ServerConnection};

    /// Poignée de main en mémoire ; renvoie le groupe d'échange de clés négocié.
    fn handshake(client: rustls::ClientConfig, server: rustls::ServerConfig) -> Result<rustls::NamedGroup, String> {
        let mut c = ClientConnection::new(Arc::new(client), ServerName::try_from("localhost").expect("nom")).map_err(|e| e.to_string())?;
        let mut s = ServerConnection::new(Arc::new(server)).map_err(|e| e.to_string())?;
        for _ in 0..10 {
            let mut buf = Vec::new();
            c.write_tls(&mut buf).map_err(|e| e.to_string())?;
            s.read_tls(&mut &buf[..]).map_err(|e| e.to_string())?;
            s.process_new_packets().map_err(|e| format!("serveur : {e}"))?;
            let mut buf = Vec::new();
            s.write_tls(&mut buf).map_err(|e| e.to_string())?;
            c.read_tls(&mut &buf[..]).map_err(|e| e.to_string())?;
            c.process_new_packets().map_err(|e| format!("client : {e}"))?;
            if !c.is_handshaking() && !s.is_handshaking() {
                return c.negotiated_key_exchange_group().map(|g| g.name()).ok_or_else(|| "aucun groupe".into());
            }
        }
        Err("poignée de main inachevée".into())
    }

    fn server_config(p: CryptoProvider, versions: &[&'static rustls::SupportedProtocolVersion]) -> (rustls::ServerConfig, String) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
        let der = ck.cert.der().to_vec();
        let key = rustls::pki_types::PrivateKeyDer::try_from(ck.key_pair.serialize_der()).expect("clé");
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(p))
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(der.clone())], key)
            .expect("cert");
        (cfg, fingerprint(&der))
    }

    fn classical_only() -> CryptoProvider {
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        CryptoProvider { kx_groups: vec![kx_group::X25519, kx_group::SECP384R1, kx_group::SECP256R1], ..default_provider() }
    }

    #[test]
    fn raidee_components_negotiate_p384_mlkem1024() {
        let (srv, fp) = server_config(provider(), INTERNAL_VERSIONS);
        assert_eq!(handshake(pinned_client_config(&fp), srv).expect("poignée"), rustls::NamedGroup::secp384r1MLKEM1024);
    }

    #[test]
    fn a_classical_only_client_is_refused_by_raidee() {
        // attaque / régression : un client qui ne propose aucun groupe post-quantique
        let (srv, fp) = server_config(provider(), INTERNAL_VERSIONS);
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(classical_only()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(&fp)))
            .with_no_client_auth();
        assert!(handshake(client, srv).is_err(), "échange de clés classique accepté entre composants raidee");
    }

    #[test]
    fn a_raidee_client_refuses_a_classical_only_server() {
        // un faux serveur (ou un proxy qui rétrograde) sans post-quantique : le raidlet refuse
        let (srv, fp) = server_config(classical_only(), &[&rustls::version::TLS13, &rustls::version::TLS12]);
        assert!(handshake(pinned_client_config(&fp), srv).is_err(), "rétrogradation vers un échange classique acceptée");
    }

    #[test]
    fn browsers_get_x25519_mlkem768_and_third_parties_may_fall_back() {
        // un navigateur propose X25519MLKEM768 (pas P-384 + ML-KEM-1024) : accepté, toujours hybride
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        let browser = CryptoProvider { kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519], ..default_provider() };
        let (srv, fp) = server_config(provider(), INTERNAL_VERSIONS);
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(browser))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(&fp)))
            .with_no_client_auth();
        assert_eq!(handshake(client, srv).expect("poignée"), rustls::NamedGroup::X25519MLKEM768);
        // vers un service tiers classique : repli accepté (provider_external)
        let (srv, fp) = server_config(classical_only(), &[&rustls::version::TLS13]);
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider_external()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(&fp)))
            .with_no_client_auth();
        let g = handshake(client, srv).expect("repli");
        assert!(matches!(g, rustls::NamedGroup::X25519 | rustls::NamedGroup::secp384r1), "{g:?}");
    }
}

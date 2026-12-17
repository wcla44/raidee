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

/// Le fournisseur cryptographique de raidee (ring).
///
/// rustls le marque « déprécié » car il n'offre pas d'échange de clés post-quantique ; le passage à
/// aws-lc-rs (hybride X25519MLKEM768) demande cmake et une toolchain C au build : décision à prendre
/// (ADR à écrire). D'ici là, TLS 1.3 + X25519.
#[allow(deprecated)]
pub fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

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
        .with_safe_default_protocol_versions()
        .expect("le fournisseur ring prend en charge les versions TLS par défaut")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(fingerprint)))
        .with_no_client_auth()
}

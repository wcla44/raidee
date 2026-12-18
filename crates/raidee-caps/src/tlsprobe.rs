//! Poignée de main TLS **d'observation** : on enregistre la chaîne présentée et on la résume
//! (sujet, émetteur, SAN, validité, protocole, suite). Aucune donnée applicative n'est envoyée.
//! La chaîne n'est pas jugée (pas de magasin d'AC) : c'est une sonde, pas un client.

use raidee_plugin_api::ToolError;
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug)]
struct Recorder {
    chain: Mutex<Vec<Vec<u8>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        ee: &CertificateDer<'_>,
        im: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut c) = self.chain.lock() {
            c.push(ee.as_ref().to_vec());
            c.extend(im.iter().map(|x| x.as_ref().to_vec()));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn summarize(der: &[u8], i: usize) -> String {
    match x509_parser::parse_x509_certificate(der) {
        Ok((_, c)) => {
            let nb = c.validity().not_before.timestamp();
            let na = c.validity().not_after.timestamp();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            let days = (na - now) / 86400;
            let sans: Vec<String> = c
                .subject_alternative_name()
                .ok()
                .flatten()
                .map(|e| {
                    e.value
                        .general_names
                        .iter()
                        .map(|g| match g {
                            x509_parser::extensions::GeneralName::DNSName(d) => d.to_string(),
                            x509_parser::extensions::GeneralName::IPAddress(b) => match b.len() {
                                4 => std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
                                16 => <[u8; 16]>::try_from(*b).map(|a| std::net::Ipv6Addr::from(a).to_string()).unwrap_or_default(),
                                _ => format!("{b:?}"),
                            },
                            other => format!("{other}"),
                        })
                        .take(12)
                        .collect()
                })
                .unwrap_or_default();
            let state = if na < now {
                "EXPIRÉ".to_string()
            } else if nb > now {
                "PAS ENCORE VALIDE".to_string()
            } else if days < 14 {
                format!("expire dans {days} j !")
            } else {
                format!("expire dans {days} j")
            };
            format!(
                "[{i}] sujet    {}\n    émetteur {}\n    validité {} → {} ({state})\n{}",
                c.subject(),
                c.issuer(),
                c.validity().not_before,
                c.validity().not_after,
                if sans.is_empty() { String::new() } else { format!("    SAN      {}\n", sans.join(", ")) }
            )
        }
        Err(e) => format!("[{i}] certificat illisible : {e}\n"),
    }
}

/// Sonde TLS vers `addr`, en annonçant `sni`.
pub fn probe(addr: SocketAddr, sni: &str) -> Result<String, ToolError> {
    let provider = Arc::new(raidee_trust::tls::provider_external());
    let rec = Arc::new(Recorder { chain: Mutex::new(Vec::new()), provider: provider.clone() });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ToolError::Target(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(rec.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(sni.to_string()).map_err(|e| ToolError::BadArg(format!("SNI : {e}")))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| ToolError::Target(e.to_string()))?;
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| ToolError::Target(format!("{addr} : {e}")))?;
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let start = std::time::Instant::now();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| ToolError::Target(format!("poignée de main : {e}")))?;
    }
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    let version = conn.protocol_version().map(|v| format!("{v:?}")).unwrap_or_else(|| "?".into());
    let suite = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_else(|| "?".into());
    let alpn = conn.alpn_protocol().map(|a| String::from_utf8_lossy(a).into_owned()).unwrap_or_else(|| "-".into());
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();
    let mut sink = [0u8; 1];
    let _ = sock.read(&mut sink);
    let chain = rec.chain.lock().map(|c| c.clone()).unwrap_or_default();
    let mut out = format!(
        "{addr} (SNI {sni}) : {version}, {suite}, ALPN {alpn}, poignée de main {ms:.1} ms\nchaîne présentée : {} certificat(s) (non jugée : observation)\n",
        chain.len()
    );
    for (i, der) in chain.iter().enumerate() {
        out.push_str(&summarize(der, i));
    }
    Ok(out)
}

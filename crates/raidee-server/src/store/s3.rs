//! Client S3 minimal de la réplication (ADR 0026) : GET, PUT, LIST, DELETE d'objets.
//!
//! La signature SigV4 est faite par `rusty-s3` (sans E/S, URL présignées), le transport par
//! reqwest bloquant (rustls, racines du système ou `ca_file`) : appelé seulement depuis des
//! threads dédiés, jamais dans le runtime tokio.
//!
//! Sécurité : une URL présignée VAUT une autorisation pendant sa durée de vie. Elle n'apparaît
//! donc dans aucun message : les erreurs de reqwest sont dépouillées de leur URL
//! ([`reqwest::Error::without_url`]) et nos messages ne nomment que la clé d'objet.

use super::R;
use crate::state::ReplicaSection;
use rusty_s3::actions::{ListObjectsV2, S3Action};
use rusty_s3::{Bucket, Credentials, UrlStyle};
use std::io::Read;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

/// Durée de validité d'une URL présignée : le temps d'ENVOYER la requête (la signature est
/// vérifiée à sa réception, pas à la fin du transfert).
const SIGN: Duration = Duration::from_secs(120);

/// Un seau et un préfixe.
pub struct S3 {
    bucket: Bucket,
    creds: Credentials,
    prefix: String,
    http: reqwest::blocking::Client,
}

fn secret(file: &Option<std::path::PathBuf>, env: &Option<String>, what: &str) -> R<Zeroizing<String>> {
    let v = match (file, env) {
        (Some(f), None) => std::fs::read_to_string(f).map_err(|e| format!("[storage.replica] {what} {} : {e}", f.display()))?,
        (None, Some(v)) => std::env::var(v).map_err(|_| format!("[storage.replica] variable {v} ({what}) absente"))?,
        _ => return Err(format!("[storage.replica] : une source pour {what}")),
    };
    let v = Zeroizing::new(v.trim().to_string());
    if v.is_empty() {
        return Err(format!("[storage.replica] {what} vide"));
    }
    Ok(v)
}

fn net(e: reqwest::Error) -> String {
    e.without_url().to_string()
}

impl S3 {
    /// Client décrit par la section.
    pub fn new(s: &ReplicaSection) -> R<S3> {
        let url = s.endpoint.parse().map_err(|e| format!("[storage.replica] endpoint : {e}"))?;
        let style = if s.path_style { UrlStyle::Path } else { UrlStyle::VirtualHost };
        let bucket = Bucket::new(url, style, s.bucket.clone(), s.region.clone()).map_err(|e| format!("[storage.replica] : {e}"))?;
        let ak = secret(&s.access_key_file, &s.access_key_env, "access_key")?;
        let sk = secret(&s.secret_key_file, &s.secret_key_env, "secret_key")?;
        let creds = Credentials::new(ak.as_str(), sk.as_str());
        let mut roots = rustls::RootCertStore::empty();
        match &s.ca_file {
            Some(f) => {
                let pem = std::fs::read(f).map_err(|e| format!("[storage.replica] ca_file {} : {e}", f.display()))?;
                for c in rustls_pemfile_certs(&pem)? {
                    roots.add(c).map_err(|e| format!("[storage.replica] ca_file : {e}"))?;
                }
            }
            None => {
                for c in rustls_native_certs::load_native_certs().certs {
                    let _ = roots.add(c);
                }
            }
        }
        if roots.is_empty() && s.endpoint.starts_with("https://") {
            return Err("[storage.replica] : aucune autorité de certification".into());
        }
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(raidee_trust::tls::provider_external()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let http = reqwest::blocking::Client::builder()
            .use_preconfigured_tls(tls)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(600))
            // une redirection emmènerait la requête signée ailleurs
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!s.insecure_http)
            .build()
            .map_err(net)?;
        Ok(S3 { bucket, creds, prefix: s.prefix.trim_matches('/').to_string(), http })
    }

    /// Clé complète d'un objet relatif au préfixe.
    pub fn key(&self, rel: &str) -> String {
        format!("{}/{rel}", self.prefix)
    }

    /// L'objet, ou `None` s'il n'existe pas (404). Toute autre erreur est une erreur.
    pub fn get(&self, rel: &str) -> R<Option<Vec<u8>>> {
        let key = self.key(rel);
        let url = self.bucket.get_object(Some(&self.creds), &key).sign(SIGN);
        let r = self.http.get(url).send().map_err(|e| format!("S3 GET {key} : {}", net(e)))?;
        match r.status().as_u16() {
            404 => Ok(None),
            200 => {
                let mut b = Vec::new();
                r.take(u64::MAX).read_to_end(&mut b).map_err(|e| format!("S3 GET {key} : {e}"))?;
                Ok(Some(b))
            }
            c => Err(format!("S3 GET {key} : HTTP {c}")),
        }
    }

    /// Télécharge un objet dans un fichier ; faux s'il n'existe pas.
    pub fn get_to_file(&self, rel: &str, dst: &Path) -> R<bool> {
        let key = self.key(rel);
        let url = self.bucket.get_object(Some(&self.creds), &key).sign(SIGN);
        let mut r = self.http.get(url).send().map_err(|e| format!("S3 GET {key} : {}", net(e)))?;
        match r.status().as_u16() {
            404 => Ok(false),
            200 => {
                let mut f = std::fs::File::create(dst).map_err(|e| format!("{} : {e}", dst.display()))?;
                std::io::copy(&mut r, &mut f).map_err(|e| format!("S3 GET {key} : {e}"))?;
                f.sync_all().map_err(|e| e.to_string())?;
                Ok(true)
            }
            c => Err(format!("S3 GET {key} : HTTP {c}")),
        }
    }

    /// Écrit un objet.
    pub fn put(&self, rel: &str, body: Vec<u8>) -> R<()> {
        let key = self.key(rel);
        let url = self.bucket.put_object(Some(&self.creds), &key).sign(SIGN);
        let r = self.http.put(url).body(body).send().map_err(|e| format!("S3 PUT {key} : {}", net(e)))?;
        if !r.status().is_success() {
            return Err(format!("S3 PUT {key} : HTTP {}", r.status().as_u16()));
        }
        Ok(())
    }

    /// Écrit un objet depuis un fichier (sans le charger en mémoire).
    pub fn put_file(&self, rel: &str, src: &Path) -> R<()> {
        let key = self.key(rel);
        let f = std::fs::File::open(src).map_err(|e| format!("{} : {e}", src.display()))?;
        let len = f.metadata().map_err(|e| e.to_string())?.len();
        let url = self.bucket.put_object(Some(&self.creds), &key).sign(SIGN);
        let body = reqwest::blocking::Body::sized(f, len);
        let r = self.http.put(url).body(body).send().map_err(|e| format!("S3 PUT {key} : {}", net(e)))?;
        if !r.status().is_success() {
            return Err(format!("S3 PUT {key} : HTTP {}", r.status().as_u16()));
        }
        Ok(())
    }

    /// Supprime un objet (absent : sans erreur).
    pub fn delete(&self, rel_or_key: &str, absolute: bool) -> R<()> {
        let key = if absolute { rel_or_key.to_string() } else { self.key(rel_or_key) };
        let url = self.bucket.delete_object(Some(&self.creds), &key).sign(SIGN);
        let r = self.http.delete(url).send().map_err(|e| format!("S3 DELETE {key} : {}", net(e)))?;
        if !r.status().is_success() && r.status().as_u16() != 404 {
            return Err(format!("S3 DELETE {key} : HTTP {}", r.status().as_u16()));
        }
        Ok(())
    }

    /// Liste sous un préfixe relatif : (clés absolues, sous-préfixes absolus si `delimiter`).
    pub fn list(&self, rel: &str, delimiter: bool) -> R<(Vec<String>, Vec<String>)> {
        let prefix = self.key(rel);
        let (mut keys, mut prefixes, mut token) = (Vec::new(), Vec::new(), None::<String>);
        loop {
            let mut a = ListObjectsV2::new(&self.bucket, Some(&self.creds));
            a.with_prefix(prefix.as_str());
            if delimiter {
                a.with_delimiter("/");
            }
            if let Some(t) = &token {
                a.with_continuation_token(t.as_str());
            }
            let r = self.http.get(a.sign(SIGN)).send().map_err(|e| format!("S3 LIST {prefix} : {}", net(e)))?;
            if !r.status().is_success() {
                return Err(format!("S3 LIST {prefix} : HTTP {}", r.status().as_u16()));
            }
            let text = r.text().map_err(|e| format!("S3 LIST {prefix} : {}", net(e)))?;
            let page = ListObjectsV2::parse_response(&text).map_err(|e| format!("S3 LIST {prefix} : réponse illisible : {e}"))?;
            keys.extend(page.contents.into_iter().map(|c| c.key));
            prefixes.extend(page.common_prefixes.into_iter().map(|p| p.prefix));
            match page.next_continuation_token {
                Some(t) if !t.is_empty() => token = Some(t),
                _ => break,
            }
            if keys.len() > 1_000_000 {
                return Err(format!("S3 LIST {prefix} : plus d'un million d'objets, refus"));
            }
        }
        Ok((keys, prefixes))
    }

    /// Le préfixe absolu (`<prefix>/`).
    pub fn root(&self) -> String {
        format!("{}/", self.prefix)
    }
}

/// Certificats d'un PEM (sans dépendance de plus : rustls-pki-types sait lire le PEM).
fn rustls_pemfile_certs(pem: &[u8]) -> R<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<_> =
        rustls::pki_types::CertificateDer::pem_slice_iter(pem).collect::<Result<_, _>>().map_err(|e| format!("ca_file : {e}"))?;
    if certs.is_empty() {
        return Err("ca_file : aucun certificat".into());
    }
    Ok(certs)
}

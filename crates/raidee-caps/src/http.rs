//! Client HTTP commun des capacités réseau (k8s-ro, metrics-ro, alerts-ro) : GET uniquement,
//! délais et tailles de réponse plafonnés, TLS par AC fournie (ou HTTP clair en intra-cluster).

use raidee_plugin_api::ToolError;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Authentification d'une requête.
#[derive(Debug, Clone)]
pub enum Auth {
    /// Aucune.
    None,
    /// `Authorization: Bearer …`
    Bearer(String),
    /// Basique (Graylog : `<jeton>:token`).
    Basic(String, String),
}

/// Un client GET.
#[derive(Clone)]
pub struct Getter {
    client: reqwest::blocking::Client,
    /// Taille maximale d'une réponse.
    pub max_bytes: u64,
}

impl std::fmt::Debug for Getter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Getter")
    }
}

impl Getter {
    /// Client ; `ca_file` : AC à laquelle faire confiance (sinon : HTTP clair seulement).
    pub fn new(ca_file: Option<&Path>, timeout: Duration, max_bytes: u64) -> Result<Getter, String> {
        let mut roots = rustls::RootCertStore::empty();
        if let Some(ca) = ca_file {
            use rustls::pki_types::pem::PemObject;
            for c in rustls::pki_types::CertificateDer::pem_file_iter(ca).map_err(|e| format!("{} : {e}", ca.display()))? {
                roots.add(c.map_err(|e| format!("{} : {e}", ca.display()))?).map_err(|e| e.to_string())?;
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(raidee_trust::tls::provider_external()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::blocking::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("raidlet/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Getter { client, max_bytes })
    }

    /// GET ; jeton porteur facultatif.
    pub fn get(&self, url: &str, query: &[(&str, String)], bearer: Option<&str>) -> Result<Vec<u8>, ToolError> {
        self.get_auth(url, query, bearer.map(|t| Auth::Bearer(t.to_string())).unwrap_or(Auth::None))
    }

    /// GET avec une authentification donnée.
    pub fn get_auth(&self, url: &str, query: &[(&str, String)], auth: Auth) -> Result<Vec<u8>, ToolError> {
        self.get_with(url, query, auth, &[])
    }

    /// GET avec une authentification et des en-têtes supplémentaires (`X-Scope-OrgID` de Mimir…).
    /// Les valeurs d'en-tête sont validées par l'appelant à la configuration ; reqwest refuse en
    /// plus tout CR/LF (pas d'injection d'en-tête).
    pub fn get_with(&self, url: &str, query: &[(&str, String)], auth: Auth, headers: &[(&str, String)]) -> Result<Vec<u8>, ToolError> {
        let mut rb = self.client.get(url).query(query).header("accept", "application/json");
        for (k, v) in headers {
            rb = rb.header(*k, v.as_str());
        }
        match auth {
            Auth::None => {}
            Auth::Bearer(t) => rb = rb.bearer_auth(t),
            Auth::Basic(u, p) => rb = rb.basic_auth(u, Some(p)),
        }
        let r = rb.send().map_err(|e| ToolError::Target(format!("requête : {e}")))?;
        let status = r.status();
        let mut buf = Vec::new();
        r.take(self.max_bytes + 1).read_to_end(&mut buf).map_err(|e| ToolError::Target(e.to_string()))?;
        if buf.len() as u64 > self.max_bytes {
            return Err(ToolError::Target(format!("réponse trop volumineuse (> {} octets) : affiner la requête", self.max_bytes)));
        }
        if !status.is_success() {
            let msg = String::from_utf8_lossy(&buf);
            let msg = serde_json::from_slice::<serde_json::Value>(&buf)
                .ok()
                .and_then(|v| v["message"].as_str().or(v["error"].as_str()).map(str::to_string))
                .unwrap_or_else(|| msg.chars().take(300).collect());
            return Err(if status.as_u16() == 403 {
                ToolError::Denied(format!("{status} : {msg}"))
            } else {
                ToolError::Target(format!("{status} : {msg}"))
            });
        }
        Ok(buf)
    }
}

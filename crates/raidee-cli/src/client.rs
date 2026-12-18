//! Contextes (un par serveur, comme kubectl) et client HTTPS épinglé.

use raidee_cli_kit::Exit;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// `config.toml` : contextes, sans secret.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ClientConfig {
    /// Contexte courant.
    pub current: Option<String>,
    /// Contextes.
    #[serde(default)]
    pub contexts: BTreeMap<String, Context>,
}

/// Un serveur.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Context {
    /// URL.
    pub url: String,
    /// Empreinte épinglée du certificat (`sha256:…`) ; vide si `ca` est donné.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    /// Vérification par autorité de certification au lieu de l'épinglage (ADR 0025) : `system`
    /// (magasin du système) ou le chemin d'un fichier PEM d'AC. Pour un serveur derrière un proxy
    /// qui termine TLS avec un certificat d'AC (ingress).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    /// Clé publique de release épinglée (ADR 0016) : pour `raidee upgrade`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_key: Option<String>,
}

/// Répertoire de configuration du client.
pub fn dir() -> PathBuf {
    if let Some(d) = std::env::var_os("RAIDEE_CONFIG_DIR") {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"));
    base.join("raidee")
}

/// Charge la configuration.
pub fn load() -> ClientConfig {
    std::fs::read_to_string(dir().join("config.toml")).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
}

/// Enregistre la configuration.
pub fn save(c: &ClientConfig) -> Result<(), String> {
    std::fs::create_dir_all(dir()).map_err(|e| e.to_string())?;
    std::fs::write(dir().join("config.toml"), toml::to_string_pretty(c).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn creds() -> BTreeMap<String, String> {
    std::fs::read_to_string(dir().join("credentials.toml")).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
}

/// Enregistre (ou retire) le jeton d'un contexte, dans un fichier 0600.
pub fn set_token(ctx: &str, token: Option<&str>) -> Result<(), String> {
    let mut c = creds();
    match token {
        Some(t) => c.insert(ctx.to_string(), t.to_string()),
        None => c.remove(ctx),
    };
    std::fs::create_dir_all(dir()).map_err(|e| e.to_string())?;
    let p = dir().join("credentials.toml");
    std::fs::write(&p, toml::to_string(&c).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())
}

/// Comment faire confiance au serveur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// Un certificat précis (`sha256:…`) : serveur raidee en direct, certificat auto-signé.
    Pinned(String),
    /// Les autorités du magasin du système.
    SystemCa,
    /// Les autorités d'un fichier PEM.
    CaFile(PathBuf),
}

impl Trust {
    /// Depuis les options de `login` (exactement une des deux).
    pub fn from_flags(fingerprint: Option<String>, ca: Option<String>) -> Result<Trust, CallError> {
        match (fingerprint, ca) {
            (Some(fp), None) => {
                if !fp.trim().to_ascii_lowercase().starts_with("sha256:") {
                    return Err(CallError("--fingerprint : sha256:<hex> attendu".into(), Exit::Usage));
                }
                Ok(Trust::Pinned(fp))
            }
            (None, Some(ca)) => Ok(Trust::from_ca(&ca)),
            (Some(_), Some(_)) => Err(CallError("--fingerprint ou --ca, pas les deux".into(), Exit::Usage)),
            (None, None) => Err(CallError(
                "--fingerprint sha256:… (serveur en direct, affichée par raidee server init) ou --ca system|<fichier.pem> \
                 (serveur derrière un proxy TLS)"
                    .into(),
                Exit::Usage,
            )),
        }
    }

    fn from_ca(ca: &str) -> Trust {
        if ca == "system" { Trust::SystemCa } else { Trust::CaFile(PathBuf::from(ca)) }
    }

    /// Celle d'un contexte enregistré.
    pub fn of(ctx: &Context) -> Result<Trust, CallError> {
        match (&ctx.ca, ctx.fingerprint.is_empty()) {
            (Some(ca), _) => Ok(Trust::from_ca(ca)),
            (None, false) => Ok(Trust::Pinned(ctx.fingerprint.clone())),
            // un contexte sans ancre de confiance ne doit pas retomber sur « tout accepter »
            (None, true) => Err(CallError("contexte sans empreinte ni AC : refaire raidee login".into(), Exit::Usage)),
        }
    }

    /// Pour l'enregistrer dans un contexte : (empreinte, ca).
    pub fn to_context(&self) -> (String, Option<String>) {
        match self {
            Trust::Pinned(fp) => (fp.clone(), None),
            Trust::SystemCa => (String::new(), Some("system".into())),
            Trust::CaFile(p) => (String::new(), Some(p.display().to_string())),
        }
    }

    /// Configuration TLS. Fail-closed : un magasin ou un fichier sans aucune AC utilisable est une
    /// erreur, jamais une configuration qui n'accepterait rien… ou tout.
    fn tls_config(&self) -> Result<rustls::ClientConfig, CallError> {
        let roots = match self {
            Trust::Pinned(fp) => return Ok(raidee_trust::tls::pinned_client_config(fp)),
            Trust::SystemCa => {
                let found = rustls_native_certs::load_native_certs();
                let mut roots = rustls::RootCertStore::empty();
                let (added, _) = roots.add_parsable_certificates(found.certs);
                if added == 0 {
                    return Err(CallError("aucune autorité de certification dans le magasin du système".into(), Exit::Error));
                }
                roots
            }
            Trust::CaFile(path) => {
                use rustls::pki_types::{CertificateDer, pem::PemObject};
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
                    .map_err(|e| CallError(format!("{} : {e}", path.display()), Exit::Usage))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| CallError(format!("{} : PEM invalide : {e}", path.display()), Exit::Usage))?;
                let mut roots = rustls::RootCertStore::empty();
                let (added, _) = roots.add_parsable_certificates(certs);
                if added == 0 {
                    return Err(CallError(format!("{} : aucun certificat d'AC utilisable", path.display()), Exit::Usage));
                }
                roots
            }
        };
        // par AC = derrière un proxy (ingress) qui n'est pas raidee et ne parle peut-être pas
        // l'hybride post-quantique : proposé en premier, repli classique accepté (ADR 0028). En
        // mode épinglé (lien direct au serveur), `pinned_client_config` n'accepte que l'hybride.
        Ok(rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(raidee_trust::tls::provider_external()))
            .with_safe_default_protocol_versions()
            .map_err(|e| CallError(e.to_string(), Exit::Error))?
            .with_root_certificates(roots)
            .with_no_client_auth())
    }
}

/// Erreur d'appel : message et code de sortie.
pub struct CallError(pub String, pub Exit);

/// Un client prêt pour un contexte.
pub struct Client {
    http: reqwest::blocking::Client,
    /// URL du serveur.
    pub url: String,
    token: String,
    /// Clé de release épinglée (contexte, ou `RAIDEE_RELEASE_KEY`).
    pub release_key: Option<String>,
}

impl Client {
    /// Client pour une URL et une ancre de confiance données.
    pub fn new(url: &str, trust: &Trust, token: &str) -> Result<Client, CallError> {
        // jamais d'HTTP en clair : le jeton porteur partirait lisible sur le réseau
        if !url.starts_with("https://") {
            return Err(CallError(format!("{url} : https:// obligatoire (le jeton ne voyage jamais en clair)"), Exit::Usage));
        }
        let tls = trust.tls_config()?;
        let http = reqwest::blocking::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(std::time::Duration::from_secs(330))
            .user_agent(concat!("raidee/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| CallError(e.to_string(), Exit::Error))?;
        Ok(Client {
            http,
            url: url.trim_end_matches('/').to_string(),
            token: token.to_string(),
            release_key: std::env::var("RAIDEE_RELEASE_KEY").ok(),
        })
    }

    /// Client du contexte courant (ou de `name`).
    pub fn from_context(name: Option<&str>) -> Result<Client, CallError> {
        let cfg = load();
        let name = name
            .map(str::to_string)
            .or(cfg.current.clone())
            .ok_or_else(|| CallError("aucun contexte : raidee login <url> --fingerprint … --token-file …".into(), Exit::Usage))?;
        let ctx = cfg.contexts.get(&name).ok_or_else(|| CallError(format!("contexte inconnu : {name}"), Exit::Usage))?;
        let token = std::env::var("RAIDEE_TOKEN")
            .ok()
            .or_else(|| creds().get(&name).cloned())
            .ok_or_else(|| CallError(format!("pas de jeton pour {name} : raidee login"), Exit::Usage))?;
        let mut c = Client::new(&ctx.url, &Trust::of(ctx)?, &token)?;
        if c.release_key.is_none() {
            c.release_key = ctx.release_key.clone();
        }
        Ok(c)
    }

    fn handle(r: reqwest::Result<reqwest::blocking::Response>) -> Result<serde_json::Value, CallError> {
        let r = r.map_err(|e| {
            let mut msg = e.to_string();
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src {
                msg = format!("{msg} : {s}");
                src = s.source();
            }
            CallError(format!("serveur injoignable : {msg}"), Exit::Unreachable)
        })?;
        let status = r.status();
        let body: serde_json::Value = r.json().unwrap_or(serde_json::Value::Null);
        if status.is_success() {
            return Ok(body);
        }
        let code = body["error"]["code"].as_str().unwrap_or("error").to_string();
        let msg = body["error"]["message"].as_str().unwrap_or(status.as_str()).to_string();
        let exit = match code.as_str() {
            "denied" => Exit::Denied,
            "unreachable" => Exit::Unreachable,
            "timeout" => Exit::Timeout,
            "refused" => Exit::Refused,
            "unauthenticated" | "self_approval" | "apply_off" | "native_disabled" => Exit::Denied,
            _ => Exit::Error,
        };
        Err(CallError(format!("{code} : {msg}"), exit))
    }

    /// GET.
    pub fn get(&self, path: &str) -> Result<serde_json::Value, CallError> {
        Self::handle(self.http.get(format!("{}{path}", self.url)).bearer_auth(&self.token).send())
    }

    /// POST JSON.
    pub fn post(&self, path: &str, body: &serde_json::Value) -> Result<serde_json::Value, CallError> {
        Self::handle(self.http.post(format!("{}{path}", self.url)).bearer_auth(&self.token).json(body).send())
    }

    /// GET brut (fichiers de `/updates`, non authentifiés : leur contenu est signé).
    pub fn get_bytes(&self, path: &str) -> Result<Vec<u8>, CallError> {
        let r = self.http.get(format!("{}{path}", self.url)).send().map_err(|e| CallError(e.to_string(), Exit::Unreachable))?;
        if !r.status().is_success() {
            return Err(CallError(format!("{path} : HTTP {}", r.status()), Exit::Error));
        }
        r.bytes().map(|b| b.to_vec()).map_err(|e| CallError(e.to_string(), Exit::Error))
    }

    /// PUT d'octets bruts.
    pub fn put_bytes(&self, path: &str, body: Vec<u8>) -> Result<serde_json::Value, CallError> {
        Self::handle(self.http.put(format!("{}{path}", self.url)).bearer_auth(&self.token).body(body).send())
    }

    /// DELETE.
    pub fn delete(&self, path: &str) -> Result<serde_json::Value, CallError> {
        Self::handle(self.http.delete(format!("{}{path}", self.url)).bearer_auth(&self.token).send())
    }

    /// PUT JSON.
    pub fn put(&self, path: &str, body: &serde_json::Value) -> Result<serde_json::Value, CallError> {
        Self::handle(self.http.put(format!("{}{path}", self.url)).bearer_auth(&self.token).json(body).send())
    }

    /// POST brut vers /mcp (pont stdio) ; renvoie le corps (vide pour une notification).
    pub fn mcp(&self, line: &str) -> Result<String, CallError> {
        let r = self
            .http
            .post(format!("{}/mcp", self.url))
            .bearer_auth(&self.token)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(line.to_string())
            .send()
            .map_err(|e| CallError(e.to_string(), Exit::Unreachable))?;
        r.text().map_err(|e| CallError(e.to_string(), Exit::Error))
    }
}

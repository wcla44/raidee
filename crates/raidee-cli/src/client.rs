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
    /// Empreinte épinglée du certificat.
    pub fingerprint: String,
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
    /// Client pour une URL et une empreinte données.
    pub fn new(url: &str, fingerprint: &str, token: &str) -> Result<Client, CallError> {
        let tls = raidee_trust::tls::pinned_client_config(fingerprint);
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
        let mut c = Client::new(&ctx.url, &ctx.fingerprint, &token)?;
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

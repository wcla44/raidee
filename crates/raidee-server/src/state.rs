//! État partagé du serveur : configuration, clés, stockage, raidlets connectés.

use crate::store::Store;
use raidee_proto::{Hello, MissionResult, ToRaidlet};
use raidee_trust::Keypair;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};

/// `server.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Section `[server]`.
    pub server: ServerSection,
}

/// Section `[server]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSection {
    /// URL publique (celle que joignent raidlets et clients).
    pub url: String,
    /// Adresse d'écoute.
    pub listen: String,
    /// Données : base, clés, certificat.
    pub data_dir: PathBuf,
    /// Durée de vie maximale d'une mission.
    #[serde(default = "default_ttl")]
    pub max_mission_ttl_s: u64,
    /// Clé PUBLIQUE de release (ADR 0016) : seules les releases qu'elle signe sont publiées.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_key: Option<String>,
}

fn default_ttl() -> u64 {
    600
}

/// Réponse attendue d'un raidlet pour une mission.
pub type Reply = Result<MissionResult, (String, String)>;

/// Un raidlet connecté.
pub struct Conn {
    /// Vers le raidlet.
    pub tx: mpsc::UnboundedSender<ToRaidlet>,
    /// Ce qu'il a annoncé.
    pub hello: Hello,
    /// Missions en attente de réponse.
    pub pending: HashMap<String, oneshot::Sender<Reply>>,
    /// Identifiant de session (pour ne pas confondre une reconnexion avec l'ancienne).
    pub session: u64,
}

/// L'état du serveur.
pub struct App {
    /// Configuration.
    pub cfg: ServerConfig,
    /// Clé de signature des missions.
    pub key: Keypair,
    /// Empreinte du certificat TLS.
    pub fingerprint: String,
    /// Stockage.
    pub store: Store,
    /// Raidlets connectés, par nom.
    pub conns: Mutex<HashMap<String, Conn>>,
    /// Bus d'événements en direct (connexions, missions) pour la web UI (`/api/v1/events`).
    pub events: tokio::sync::broadcast::Sender<serde_json::Value>,
}

/// Partagé.
pub type Shared = Arc<App>;

impl App {
    /// Verrou sur les connexions.
    pub fn conns(&self) -> std::sync::MutexGuard<'_, HashMap<String, Conn>> {
        self.conns.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Publie un événement (sans effet s'il n'y a personne à l'écoute). Jamais de sortie de
    /// mission dans un événement : seulement des métadonnées (qui, quoi, où, code, durée).
    pub fn emit(&self, kind: &str, mut data: serde_json::Value) {
        data["type"] = kind.into();
        data["ts"] = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0).into();
        let _ = self.events.send(data);
    }

    /// Quel raidlet sert cette cible ?
    pub fn route(&self, target: &str) -> Option<String> {
        self.conns().iter().find(|(_, c)| c.hello.targets.iter().any(|t| t.id.0 == target)).map(|(n, _)| n.clone())
    }
}

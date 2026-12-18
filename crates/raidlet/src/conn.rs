//! Connexion sortante au serveur : TLS épinglé, WebSocket, défi signé, puis missions.

use crate::config::Config;
use crate::mission::SharedExecutor;
use futures_util::{SinkExt, StreamExt};
use raidee_proto::{FromRaidlet, Hello, PROTOCOL_VERSION, RaidletId, TargetId, TargetInfo, ToRaidlet, ToolSummary};
use raidee_trust::{Keypair, sign_auth, tls::pinned_client_config};
use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio_tungstenite::tungstenite::Message;

type Ws = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

/// Issue d'une poignée de main.
#[derive(Debug)]
pub enum Outcome {
    /// Accepté ; le nonce du défi identifie la session.
    Accepted(String),
    /// Refusé par le serveur (code, message).
    Refused(String, String),
}

fn host_port(url: &str) -> Result<(String, u16), String> {
    let rest = url.strip_prefix("https://").ok_or_else(|| format!("URL https:// attendue : {url}"))?;
    let hp = rest.split('/').next().unwrap_or(rest);
    match hp.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
            Ok((h.trim_matches(['[', ']']).to_string(), p.parse().map_err(|_| format!("port invalide : {url}"))?))
        }
        _ => Ok((hp.to_string(), 443)),
    }
}

/// Ouvre la connexion WebSocket TLS, en vérifiant l'empreinte du serveur.
pub async fn connect(cfg: &Config) -> Result<Ws, String> {
    let (host, port) = host_port(&cfg.raidlet.server_url)?;
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "délai de connexion dépassé".to_string())?
        .map_err(|e| format!("{host}:{port} : {e}"))?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(pinned_client_config(&cfg.raidlet.server_cert_fp)));
    let name = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
    let stream = tls.connect(name, tcp).await.map_err(|e| format!("TLS : {e}"))?;
    let url = format!("wss://{host}:{port}/raidlet");
    let (ws, _) = tokio_tungstenite::client_async(url, stream).await.map_err(|e| format!("WebSocket : {e}"))?;
    Ok(ws)
}

async fn send(ws: &mut Ws, m: &FromRaidlet) -> Result<(), String> {
    let s = serde_json::to_string(m).map_err(|e| e.to_string())?;
    ws.send(Message::text(s)).await.map_err(|e| e.to_string())
}

async fn recv(ws: &mut Ws) -> Result<ToRaidlet, String> {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), ws.next()).await {
            Err(_) => return Err("le serveur ne répond pas".into()),
            Ok(None) => return Err("connexion fermée".into()),
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(Some(Ok(Message::Text(t)))) => return serde_json::from_str(&t).map_err(|e| format!("message invalide : {e}")),
            Ok(Some(Ok(Message::Close(_)))) => return Err("connexion fermée par le serveur".into()),
            Ok(Some(Ok(_))) => continue,
        }
    }
}

/// Poignée de main : `Connect` → `Challenge` → `Proof` → `Accepted`. Accepté : renvoie aussi
/// le nonce du défi, qui identifie la session (les missions doivent le porter, ADR 0027).
pub async fn handshake(ws: &mut Ws, cfg: &Config, key: &Keypair, join_secret: Option<String>) -> Result<Outcome, String> {
    send(
        ws,
        &FromRaidlet::Connect {
            raidlet: RaidletId(cfg.raidlet.name.clone()),
            pubkey: key.public_b64(),
            join_secret,
            version: env!("CARGO_PKG_VERSION").into(),
        },
    )
    .await?;
    let nonce = match recv(ws).await? {
        ToRaidlet::Challenge { nonce } => nonce,
        ToRaidlet::Error { code, message } => return Ok(Outcome::Refused(code, message)),
        other => return Err(format!("réponse inattendue : {other:?}")),
    };
    let signature = sign_auth(key, &nonce, &cfg.raidlet.name, &cfg.raidlet.server_cert_fp);
    send(ws, &FromRaidlet::Proof { signature }).await?;
    match recv(ws).await? {
        ToRaidlet::Accepted => Ok(Outcome::Accepted(nonce)),
        ToRaidlet::Error { code, message } => Ok(Outcome::Refused(code, message)),
        other => Err(format!("réponse inattendue : {other:?}")),
    }
}

fn hello(cfg: &Config, exec: &SharedExecutor) -> Hello {
    let targets = exec
        .targets()
        .iter()
        .map(|(id, t)| TargetInfo {
            id: TargetId(id.clone()),
            kind: t.cfg.kind.clone(),
            caps: t.cfg.caps.clone(),
            tools: t
                .sandbox
                .tools()
                .iter()
                .map(|x| ToolSummary { name: x.spec().name.into(), summary: x.spec().summary.into(), effect: x.spec().effect })
                .collect(),
            rings: t.cfg.rings.clone(),
        })
        .collect();
    let mut degraded: Vec<String> = exec.critical.iter().map(|c| format!("CRITIQUE : {c}")).collect();
    degraded.extend(exec.degraded.iter().cloned());
    Hello {
        protocol: PROTOCOL_VERSION,
        raidlet: RaidletId(cfg.raidlet.name.clone()),
        version: env!("CARGO_PKG_VERSION").into(),
        targets,
        degraded,
    }
}

/// Une session : connexion, authentification, puis traitement des missions jusqu'à la coupure.
pub async fn session(cfg: &Config, key: &Keypair, exec: SharedExecutor) -> Result<(), String> {
    let mut ws = connect(cfg).await?;
    let secret_path = cfg.raidlet.state_dir.join("join.secret");
    let secret = std::fs::read_to_string(&secret_path)
        .ok()
        .map(|s| s.trim().to_string())
        .or_else(|| crate::config::join_from_env().filter(|t| t.name == cfg.raidlet.name).map(|t| t.secret));
    let session: Arc<str> = match handshake(&mut ws, cfg, key, secret).await? {
        Outcome::Accepted(nonce) => {
            let _ = std::fs::remove_file(&secret_path);
            nonce.into()
        }
        Outcome::Refused(code, msg) => return Err(format!("refusé par le serveur ({code}) : {msg}")),
    };
    send(&mut ws, &FromRaidlet::Hello(hello(cfg, &exec))).await?;
    eprintln!("raidlet {} : connecté à {} ({} cible(s))", cfg.raidlet.name, cfg.raidlet.server_url, exec.targets().len());

    let (mut sink, mut stream) = ws.split();
    let (tx, mut rx) = mpsc::channel::<FromRaidlet>(64);
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            let Ok(s) = serde_json::to_string(&m) else { continue };
            if sink.send(Message::text(s)).await.is_err() {
                break;
            }
        }
    });
    let slots = Arc::new(Semaphore::new(cfg.raidlet.max_in_flight.max(1)));
    let result = loop {
        let msg = match tokio::time::timeout(Duration::from_secs(90), stream.next()).await {
            Err(_) => break Err("aucun signe de vie du serveur depuis 90 s".to_string()),
            Ok(None) => break Err("connexion fermée".into()),
            Ok(Some(Err(e))) => break Err(e.to_string()),
            Ok(Some(Ok(Message::Text(t)))) => t,
            Ok(Some(Ok(Message::Close(_)))) => break Err("fermée par le serveur".into()),
            Ok(Some(Ok(_))) => continue,
        };
        let parsed: ToRaidlet = match serde_json::from_str(&msg) {
            Ok(m) => m,
            Err(e) => {
                let _ = tx.send(FromRaidlet::Error { id: None, code: "bad_message".into(), message: e.to_string() }).await;
                continue;
            }
        };
        match parsed {
            ToRaidlet::Mission(m) => {
                let (exec, tx, slots, session) = (exec.clone(), tx.clone(), slots.clone(), session.clone());
                tokio::spawn(async move {
                    let Ok(_permit) = slots.acquire_owned().await else { return };
                    let reply = tokio::task::spawn_blocking(move || exec.handle(*m, &session)).await;
                    if let Ok(r) = reply {
                        let _ = tx.send(r).await;
                    }
                });
            }
            ToRaidlet::ServerKey { key, proof } => match exec.adopt_server_key(&key, &proof, &session) {
                Ok(true) => eprintln!("raidlet {} : clé hybride du serveur adoptée (Ed25519 + ML-DSA-87)", cfg.raidlet.name),
                Ok(false) => {}
                Err(e) => break Err(e),
            },
            ToRaidlet::Ping => {
                let _ = tx.send(FromRaidlet::Pong).await;
            }
            ToRaidlet::Snapshot { .. } => {
                let _ = tx
                    .send(FromRaidlet::Error { id: None, code: "unsupported".into(), message: "snapshot : pas encore disponible".into() })
                    .await;
            }
            ToRaidlet::Error { code, message } => break Err(format!("{code} : {message}")),
            ToRaidlet::Challenge { .. } | ToRaidlet::Accepted => {}
        }
    };
    writer.abort();
    result
}

/// Boucle de service : reconnexion avec attente croissante.
pub async fn serve(cfg: Config, key: Keypair, exec: SharedExecutor) {
    let mut backoff = 1u64;
    loop {
        let started = std::time::Instant::now();
        if let Err(e) = session(&cfg, &key, exec.clone()).await {
            eprintln!("raidlet {} : {e}", cfg.raidlet.name);
        }
        if started.elapsed() > Duration::from_secs(60) {
            backoff = 1;
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(30);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_urls() {
        assert_eq!(super::host_port("https://raidee.example:8443").ok(), Some(("raidee.example".into(), 8443)));
        assert_eq!(super::host_port("https://10.0.0.1:8443/").ok(), Some(("10.0.0.1".into(), 8443)));
        assert_eq!(super::host_port("https://raidee.example").ok(), Some(("raidee.example".into(), 443)));
        assert!(super::host_port("http://x").is_err());
    }
}

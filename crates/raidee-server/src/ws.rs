//! Point d'entrée des raidlets : `GET /raidlet` (WebSocket sur TLS).
//!
//! `Connect` → (enrôlement par jeton la première fois) → `Challenge` → `Proof` → `Accepted` →
//! `Hello`, puis missions et résultats. Chaque résultat est vérifié avec la clé du raidlet.

use crate::state::{Conn, Shared};
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use raidee_proto::{FromRaidlet, ToRaidlet};
use raidee_trust::{random_b64, verify_auth, verify_result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

static SESSIONS: AtomicU64 = AtomicU64::new(1);

/// `GET /raidlet`.
pub async fn upgrade(State(app): State<Shared>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(16 << 20).on_upgrade(move |s| async move {
        if let Err(e) = session(app, s).await {
            eprintln!("raidlet : {e}");
        }
    })
}

async fn send(ws: &mut WebSocket, m: &ToRaidlet) -> Result<(), String> {
    let s = serde_json::to_string(m).map_err(|e| e.to_string())?;
    ws.send(Message::Text(s.into())).await.map_err(|e| e.to_string())
}

async fn recv(ws: &mut WebSocket) -> Result<FromRaidlet, String> {
    loop {
        match tokio::time::timeout(Duration::from_secs(20), ws.recv()).await {
            Err(_) => return Err("délai dépassé pendant l'authentification".into()),
            Ok(None) => return Err("fermé".into()),
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(Some(Ok(Message::Text(t)))) => return serde_json::from_str(&t).map_err(|e| format!("message invalide : {e}")),
            Ok(Some(Ok(Message::Close(_)))) => return Err("fermé".into()),
            Ok(Some(Ok(_))) => continue,
        }
    }
}

async fn refuse(ws: &mut WebSocket, code: &str, message: &str) -> Result<(), String> {
    let _ = send(ws, &ToRaidlet::Error { code: code.into(), message: message.into() }).await;
    let _ = ws.send(Message::Close(None)).await;
    Err(format!("{code} : {message}"))
}

/// `new` est-elle la version hybride de la clé historique `old` ? (jamais l'inverse : une clé
/// enregistrée hybride ne redescend pas vers Ed25519 seule)
fn key_upgrade(old: &str, new: &str) -> bool {
    !raidee_trust::is_hybrid_public(old) && raidee_trust::is_hybrid_public(new) && raidee_trust::same_ed25519(old, new)
}

async fn session(app: Shared, mut ws: WebSocket) -> Result<(), String> {
    // 1. identité annoncée
    let (name, pubkey, join_secret) = match recv(&mut ws).await? {
        FromRaidlet::Connect { raidlet, pubkey, join_secret, .. } => (raidlet.0, pubkey, join_secret),
        _ => return refuse(&mut ws, "protocol", "Connect attendu").await,
    };
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return refuse(&mut ws, "bad_name", "nom de raidlet invalide").await;
    }
    // 2. défi : la preuve doit venir AVANT toute écriture en base
    let nonce = random_b64(32);
    send(&mut ws, &ToRaidlet::Challenge { nonce: nonce.clone() }).await?;
    let sig = match recv(&mut ws).await? {
        FromRaidlet::Proof { signature } => signature,
        _ => return refuse(&mut ws, "protocol", "Proof attendu").await,
    };
    if verify_auth(&pubkey, &nonce, &name, &app.fingerprint, &sig).is_err() {
        return refuse(&mut ws, "bad_proof", "preuve d'identité invalide").await;
    }
    // 3. enrôlement (jeton) ou identité connue
    let existing = app.store.raidlet(&name)?;
    // un pod qui redémarre présente encore son jeton (variable d'environnement) : si la même clé
    // est déjà enregistrée, le jeton est ignoré (et non « consommé deux fois »)
    let join_secret = join_secret.filter(|_| !existing.as_ref().is_some_and(|r| r.pubkey == pubkey || key_upgrade(&r.pubkey, &pubkey)));
    if let Some(secret) = join_secret {
        let (status, group) = match app.store.enroll(&name, &secret, &pubkey) {
            Ok(x) => x,
            // pas d'audit des refus : n'importe qui (clé jetable, faux secret) pourrait le remplir
            Err(e) => return refuse(&mut ws, "bad_token", &e).await,
        };
        app.store.audit(
            &format!("raidlet:{name}"),
            "raidlet.enrolled",
            serde_json::json!({"status": status, "group": group, "pubkey": pubkey}),
        )?;
        app.emit("raidlet.enrolled", serde_json::json!({"raidlet": name, "status": status, "group": group}));
        if status != "approved" {
            return refuse(&mut ws, "pending_approval", &format!("enrôlement enregistré ; à approuver : raidee raidlet approve {name}"))
                .await;
        }
    } else {
        let mut existing = existing;
        // clé historique (Ed25519) → sa version hybride : même identité Ed25519, et la preuve
        // ci-dessus a été vérifiée avec les DEUX moitiés de la nouvelle clé (ADR 0029). Un raidlet
        // révoqué reste révoqué (contrôlé juste après, sans rien écrire).
        if let Some(r) = existing.as_mut().filter(|r| r.status != "revoked" && r.pubkey != pubkey && key_upgrade(&r.pubkey, &pubkey)) {
            if !app.store.raidlet_key_upgrade(&name, &r.pubkey, &pubkey)? {
                return refuse(&mut ws, "bad_key", "clé modifiée entre-temps").await;
            }
            app.store.audit(&format!("raidlet:{name}"), "raidlet.key_upgraded", serde_json::json!({"pubkey": pubkey}))?;
            app.emit("raidlet.key_upgraded", serde_json::json!({"raidlet": name}));
            r.pubkey = pubkey.clone();
        }
        match existing {
            None => return refuse(&mut ws, "unknown", "raidlet inconnu : s'enrôler avec un jeton").await,
            Some(r) if r.pubkey != pubkey => return refuse(&mut ws, "bad_key", "clé différente de celle enregistrée").await,
            Some(r) if r.status == "revoked" => return refuse(&mut ws, "revoked", "raidlet révoqué").await,
            Some(r) if r.status == "pending" => {
                return refuse(&mut ws, "pending_approval", &format!("à approuver : raidee raidlet approve {name}")).await;
            }
            Some(_) => {}
        }
    }
    send(&mut ws, &ToRaidlet::Accepted).await?;
    // 4. annonce
    let hello = match recv(&mut ws).await? {
        FromRaidlet::Hello(h) if h.raidlet.0 == name => h,
        _ => return refuse(&mut ws, "protocol", "Hello attendu").await,
    };
    // clé hybride du serveur, AVANT toute mission (ADR 0029) : le raidlet qui n'en épingle que la
    // moitié Ed25519 l'adopte ; celui qui l'épingle déjà vérifie qu'elle n'a pas changé
    if hello.protocol >= 3 && app.key.is_hybrid() {
        let proof = raidee_trust::sign_server_key(&app.key, &name, &nonce);
        send(&mut ws, &ToRaidlet::ServerKey { key: app.key.public_b64(), proof }).await?;
    }
    let conflict = {
        let conns = app.conns();
        hello.targets.iter().find_map(|t| {
            conns
                .iter()
                .find(|(n, c)| **n != name && c.hello.targets.iter().any(|x| x.id == t.id))
                .map(|(other, _)| format!("la cible {} est déjà servie par {other}", t.id.0))
        })
    };
    if let Some(msg) = conflict {
        return refuse(&mut ws, "duplicate_target", &msg).await;
    }
    app.store.raidlet_seen(&name)?;
    app.store.audit(&format!("raidlet:{name}"), "raidlet.connected", serde_json::json!({"version": hello.version, "targets": hello.targets.iter().map(|t| &t.id.0).collect::<Vec<_>>(), "degraded": hello.degraded}))?;
    let (tx, mut rx) = mpsc::unbounded_channel::<ToRaidlet>();
    let sid = SESSIONS.fetch_add(1, Ordering::SeqCst);
    app.conns().insert(name.clone(), Conn { tx: tx.clone(), hello, pending: HashMap::new(), session: sid, challenge: nonce.clone() });
    eprintln!("raidlet {name} connecté");
    app.emit("raidlet.connected", serde_json::json!({"raidlet": name}));

    let (mut sink, mut stream) = ws.split();
    let pinger = {
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if tx.send(ToRaidlet::Ping).is_err() {
                    break;
                }
            }
        })
    };
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            let closing = matches!(m, ToRaidlet::Error { .. });
            let Ok(s) = serde_json::to_string(&m) else { continue };
            if sink.send(Message::Text(s.into())).await.is_err() || closing {
                let _ = sink.send(Message::Close(None)).await;
                break;
            }
        }
    });
    let end = loop {
        let msg = match tokio::time::timeout(Duration::from_secs(90), stream.next()).await {
            Err(_) => break "silence depuis 90 s".to_string(),
            Ok(None) | Ok(Some(Ok(Message::Close(_)))) => break "fermé".to_string(),
            Ok(Some(Err(e))) => break e.to_string(),
            Ok(Some(Ok(Message::Text(t)))) => t,
            Ok(Some(Ok(_))) => continue,
        };
        let Ok(m) = serde_json::from_str::<FromRaidlet>(&msg) else { continue };
        match m {
            FromRaidlet::Result(r) => {
                let reply = if r.raidlet.0 != name || verify_result(&pubkey, &r).is_err() {
                    Err(("bad_result_signature".to_string(), "résultat non signé par le raidlet attendu".to_string()))
                } else {
                    Ok(r.clone())
                };
                if let Some(c) = app.conns().get_mut(&name) {
                    if let Some(w) = c.pending.remove(&r.id) {
                        let _ = w.send(reply);
                    }
                }
            }
            FromRaidlet::Error { id: Some(id), code, message } => {
                if let Some(c) = app.conns().get_mut(&name) {
                    if let Some(w) = c.pending.remove(&id) {
                        let _ = w.send(Err((code, message)));
                    }
                }
            }
            FromRaidlet::Pong | FromRaidlet::Finding(_) | FromRaidlet::Error { id: None, .. } => {}
            FromRaidlet::Hello(_) | FromRaidlet::Connect { .. } | FromRaidlet::Proof { .. } => {}
        }
    };
    pinger.abort();
    writer.abort();
    let mut conns = app.conns();
    if conns.get(&name).map(|c| c.session) == Some(sid) {
        if let Some(c) = conns.remove(&name) {
            for (_, w) in c.pending {
                let _ = w.send(Err(("unreachable".into(), "raidlet déconnecté".into())));
            }
        }
    }
    drop(conns);
    eprintln!("raidlet {name} déconnecté : {end}");
    app.store.audit(&format!("raidlet:{name}"), "raidlet.disconnected", serde_json::json!({"reason": end}))?;
    app.emit("raidlet.disconnected", serde_json::json!({"raidlet": name, "reason": end}));
    Ok(())
}

//! Distribution des mises à jour (ADR 0016).
//!
//! Le serveur RELAIE des releases signées par la clé de release ; il ne les signe pas et ne peut
//! pas en fabriquer (il n'a pas cette clé). Les raidlets et la CLI vérifient eux-mêmes la
//! signature avec la clé de release qu'ils ont épinglée. Le serveur refuse quand même de publier
//! un manifeste invalide ou incomplet, pour ne jamais servir une release à moitié publiée.

use crate::api::{ApiError, auth, need};
use crate::state::Shared;
use crate::store::Role;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use raidee_trust::release::{Manifest, is_newer, verify_manifest};
use std::path::PathBuf;

/// Taille maximale d'un fichier publié.
pub const MAX_ARTIFACT: usize = 128 << 20;

fn dir(app: &Shared) -> PathBuf {
    app.cfg.server.data_dir.join("updates")
}

/// Noms de fichiers acceptés : simples, sans chemin.
fn valid_file(f: &str) -> bool {
    !f.is_empty() && f.len() <= 96 && !f.starts_with('.') && f.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// Le manifeste publié (vérifié avec la clé de release du serveur si elle est configurée).
pub fn current(app: &Shared) -> Option<Manifest> {
    let m: Manifest = serde_json::from_slice(&std::fs::read(dir(app).join("manifest.json")).ok()?).ok()?;
    match &app.cfg.server.release_key {
        Some(k) if verify_manifest(k, &m).is_err() => None,
        _ => Some(m),
    }
}

/// `GET /updates/{file}` : manifeste et binaires, sans authentification (leur contenu est signé ;
/// chaque client vérifie avec SA clé de release épinglée).
pub async fn file(State(app): State<Shared>, Path(f): Path<String>) -> Response {
    if !valid_file(&f) {
        return StatusCode::NOT_FOUND.into_response();
    }
    match std::fs::read(dir(&app).join(&f)) {
        Ok(b) => {
            let ct = if f.ends_with(".json") { "application/json" } else { "application/octet-stream" };
            ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, "no-store")], b).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `PUT /api/v1/updates/{file}` (admin) : publier un fichier de release. Les binaires attendent
/// en préparation ; le manifeste, envoyé EN DERNIER, n'est accepté que s'il est signé par la clé
/// de release configurée et que tous ses fichiers sont là, intacts. Alors seulement la release
/// remplace la précédente.
pub async fn publish(
    State(app): State<Shared>,
    h: HeaderMap,
    Path(f): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "updates::publish", Role::Admin)?;
    let bad = |m: String| ApiError(StatusCode::BAD_REQUEST, "bad_request", m);
    if !valid_file(&f) {
        return Err(bad(format!("nom de fichier invalide : {f}")));
    }
    let key = app.cfg.server.release_key.clone().ok_or_else(|| {
        ApiError(StatusCode::CONFLICT, "no_release_key", "aucune clé de release dans server.toml ([server] release_key)".into())
    })?;
    let d = dir(&app);
    let staging = d.join(".staging");
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    if f != "manifest.json" {
        std::fs::write(staging.join(&f), &body).map_err(|e| e.to_string())?;
        return Ok(Json(serde_json::json!({"staged": f, "size": body.len()})));
    }
    let m: Manifest = serde_json::from_slice(&body).map_err(|e| bad(format!("manifeste illisible : {e}")))?;
    verify_manifest(&key, &m)
        .map_err(|_| ApiError(StatusCode::FORBIDDEN, "bad_signature", "manifeste non signé par la clé de release".into()))?;
    if let Some(cur) = current(&app) {
        if !is_newer(&m.version, &cur.version) && m.version != cur.version {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "downgrade",
                format!("version {} plus ancienne que la publiée ({})", m.version, cur.version),
            ));
        }
    }
    for name in m.artifacts.keys() {
        let b = std::fs::read(staging.join(name))
            .or_else(|_| std::fs::read(d.join(name)))
            .map_err(|_| bad(format!("fichier manquant : {name}")))?;
        raidee_trust::release::check_artifact(&m, name, &b).map_err(bad)?;
    }
    for name in m.artifacts.keys() {
        if staging.join(name).exists() {
            std::fs::rename(staging.join(name), d.join(name)).map_err(|e| e.to_string())?;
        }
    }
    std::fs::write(d.join("manifest.json"), &body).map_err(|e| e.to_string())?;
    // ménage : ce que la release ne liste plus
    for e in std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if n != "manifest.json" && !n.starts_with('.') && !m.artifacts.contains_key(&n) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let _ = std::fs::remove_dir_all(&staging);
    app.store.audit(&p.name, "release.published", serde_json::json!({"version": m.version, "artifacts": m.artifacts}))?;
    app.emit("release.published", serde_json::json!({"version": m.version, "by": p.name}));
    Ok(Json(serde_json::json!({"published": m.version, "artifacts": m.artifacts.keys().collect::<Vec<_>>()})))
}

/// `GET /api/v1/updates` : la release disponible et l'état de la flotte.
pub async fn status(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "updates::status", Role::Viewer)?;
    let m = current(&app);
    let avail = m.as_ref().map(|m| m.version.clone());
    let outdated = |v: &str| avail.as_deref().is_some_and(|a| is_newer(a, v));
    let server_v = env!("CARGO_PKG_VERSION");
    let rows = app.store.raidlets()?;
    let conns = app.conns();
    let raidlets: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let c = conns.get(&r.name);
            let v = c.map(|c| c.hello.version.clone());
            let in_cluster = c.is_some_and(|c| c.hello.targets.iter().any(|t| t.kind == "k8s"));
            serde_json::json!({"name": r.name, "group": r.group, "connected": c.is_some(), "version": v,
                "in_cluster": in_cluster, "outdated": v.as_deref().is_some_and(outdated)})
        })
        .collect();
    Ok(Json(serde_json::json!({
        "available": avail,
        "artifacts": m.as_ref().map(|m| m.artifacts.keys().cloned().collect::<Vec<_>>()).unwrap_or_default(),
        "release_key": app.cfg.server.release_key,
        "server": {"version": server_v, "outdated": outdated(server_v)},
        "raidlets": raidlets,
    })))
}

/// `raidee server upgrade` (local, root) : installe la release publiée sur ce serveur.
pub fn upgrade_local(app: &Shared, check: bool, yes: bool, restart: bool) -> Result<(), String> {
    let key = app.cfg.server.release_key.clone().ok_or("aucune clé de release dans server.toml ([server] release_key)")?;
    let raw = std::fs::read(dir(app).join("manifest.json")).map_err(|_| "aucune release publiée sur ce serveur".to_string())?;
    let m: Manifest = serde_json::from_slice(&raw).map_err(|e| format!("manifeste illisible : {e}"))?;
    verify_manifest(&key, &m).map_err(|_| "manifeste non signé par la clé de release : refus".to_string())?;
    let cur = env!("CARGO_PKG_VERSION");
    if !is_newer(&m.version, cur) {
        println!("✓ raidee server {cur} est à jour (release publiée : {})", m.version);
        return Ok(());
    }
    println!("↑ raidee server {cur} → {}", m.version);
    if check {
        return Ok(());
    }
    if !yes && !crate::confirm(&format!("Installer raidee {} (server) et redémarrer le service ?", m.version)) {
        return Err("annulé".into());
    }
    // le serveur est livré dans le binaire `raidee` (ADR 0020)
    let name = raidee_trust::release::artifact_name("raidee");
    let b = std::fs::read(dir(app).join(&name)).map_err(|_| format!("fichier absent : {name}"))?;
    raidee_trust::release::check_artifact(&m, &name, &b)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    raidee_trust::release::replace_binary(&exe, &b, &m.version)?;
    println!("✓ {} remplacé (ancien : {}.previous)", exe.display(), exe.display());
    if restart {
        let ok = std::process::Command::new("systemctl").args(["restart", "raidee-server.service"]).status().is_ok_and(|s| s.success());
        println!("{}", if ok { "✓ service redémarré" } else { "! redémarrez le service vous-même : systemctl restart raidee-server" });
    }
    Ok(())
}

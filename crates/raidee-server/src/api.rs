//! `/api/v1` : la seule API du serveur. Le MCP (`/mcp`) appelle les mêmes fonctions
//! (mêmes droits, même policy, même audit) — ADR 0010.

use crate::state::Shared;
use crate::store::Role;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use raidee_proto::{Limits, Mission, MissionResult, RaidletId, Ring, TargetId, ToRaidlet};
use raidee_trust::{JoinToken, random_b64, sign_mission};
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::oneshot;

/// Erreur d'API : un statut HTTP, un code stable, un message.
#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub &'static str, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": {"code": self.1, "message": self.2}}))).into_response()
    }
}

impl From<String> for ApiError {
    fn from(e: String) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal", e)
    }
}

/// Qui appelle.
#[derive(Debug, Clone)]
pub struct Principal {
    /// Nom.
    pub name: String,
    /// Rôle.
    pub role: Role,
    /// Id du jeton présenté (`tk-…`) : la rotation porte sur lui.
    pub token_id: String,
}

/// Authentifie par jeton porteur.
pub fn auth(app: &Shared, headers: &HeaderMap) -> Result<Principal, ApiError> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unauthenticated", "jeton manquant (Authorization: Bearer …)".into()))?;
    let (name, role, token_id) = app
        .store
        .user_by_token(token.trim())?
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unauthenticated", "jeton inconnu ou révoqué".into()))?;
    Ok(Principal { name, role, token_id })
}

/// Exige un rôle. Un refus est audité (ADR 0019) : qui a tenté quoi, avec quel rôle. Seuls les
/// appelants authentifiés arrivent ici ; les jetons inconnus ne laissent pas de trace dans
/// l'audit, sans quoi n'importe qui pourrait le remplir.
pub(crate) fn need(app: &Shared, p: &Principal, action: &str, role: Role) -> Result<(), ApiError> {
    if p.role >= role {
        return Ok(());
    }
    app.store.audit(
        &p.name,
        "access.denied",
        serde_json::json!({"action": action, "required": role.as_str(), "role": p.role.as_str(), "token": p.token_id}),
    )?;
    Err(ApiError(StatusCode::FORBIDDEN, "denied", format!("rôle {} requis (vous : {})", role.as_str(), p.role.as_str())))
}

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `GET /api/v1/whoami`
pub async fn whoami(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    Ok(Json(
        serde_json::json!({"name": p.name, "role": p.role.as_str(), "server": app.cfg.server.url, "version": env!("CARGO_PKG_VERSION")}),
    ))
}

/// Les cibles visibles (fonction partagée avec le MCP).
pub fn targets_json(app: &Shared) -> serde_json::Value {
    let conns = app.conns();
    let mut v: Vec<serde_json::Value> = conns
        .iter()
        .flat_map(|(rn, c)| {
            c.hello.targets.iter().map(move |t| {
                serde_json::json!({"target": t.id.0, "raidlet": rn, "kind": t.kind, "caps": t.caps, "rings": t.rings,
                    "tools": t.tools.iter().map(|x| serde_json::json!({"name": x.name, "summary": x.summary})).collect::<Vec<_>>(),
                    "degraded": c.hello.degraded})
            })
        })
        .collect();
    drop(conns);
    for x in v.iter_mut() {
        let rn = x["raidlet"].as_str().unwrap_or_default().to_string();
        x["group"] = serde_json::json!(app.store.raidlet_group(&rn).unwrap_or_else(|_| "default".into()));
        let native = x["rings"].as_array().is_some_and(|r| r.iter().any(|r| r == "native"));
        // ce que l'agent doit savoir : peut-il proposer une écriture ici, et qui l'appliquera ?
        x["apply"] = serde_json::json!(if native { app.store.apply_mode(&rn).map(|(m, _)| m.as_str()).unwrap_or("off") } else { "off" });
    }
    v.sort_by(|a, b| a["target"].as_str().cmp(&b["target"].as_str()));
    serde_json::Value::Array(v)
}

/// `GET /api/v1/targets`
pub async fn targets(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "targets", Role::Viewer)?;
    Ok(Json(targets_json(&app)))
}

/// Corps de `POST /api/v1/run`.
#[derive(Debug, Deserialize)]
pub struct RunReq {
    /// Cible.
    pub target: String,
    /// Script.
    pub script: String,
    /// Délai (défaut 30 s).
    pub timeout_s: Option<u32>,
    /// Sortie maximale (défaut 1 Mio).
    pub max_output_bytes: Option<u32>,
    /// Anneau (seul `sandbox` en J1).
    pub ring: Option<String>,
}

/// Envoie une mission et attend le résultat (fonction partagée avec le MCP). Anneau sandbox
/// SEULEMENT : l'anneau native ne passe que par l'inbox (`inbox::execute`), après validation.
pub async fn run_mission(app: &Shared, p: &Principal, req: RunReq) -> Result<MissionResult, ApiError> {
    need(app, p, "run_mission", Role::Operator)?;
    if req.ring.as_deref().is_some_and(|r| r != "sandbox") {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "denied",
            "anneau native : passer par une proposition (POST /api/v1/proposals), validée selon la politique".into(),
        ));
    }
    let raidlet = app
        .route(&req.target)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "unreachable", format!("cible inconnue ou raidlet déconnecté : {}", req.target)))?;
    let limits = Limits {
        timeout_s: req.timeout_s.unwrap_or(30).clamp(1, 300),
        max_output_bytes: req.max_output_bytes.unwrap_or(1 << 20).clamp(1024, 4 << 20),
    };
    dispatch(app, &p.name, &raidlet, &req.target, &req.script, Ring::Sandbox, None, limits).await
}

/// Signe, envoie et attend une mission ; audite et publie les événements. Ne vérifie PAS les
/// droits : c'est aux appelants (`run_mission`, `inbox::execute`) de le faire avant.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch(
    app: &Shared,
    by: &str,
    raidlet: &str,
    target: &str,
    script: &str,
    ring: Ring,
    approval: Option<raidee_proto::Approval>,
    limits: Limits,
) -> Result<MissionResult, ApiError> {
    if script.len() > 64 << 10 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "script trop long (64 Kio max)".into()));
    }
    let raidlet = raidlet.to_string();
    let timeout_s = limits.timeout_s;
    // la mission est liée à la connexion en cours (protocole ≥ 2) : rejouée sur une autre
    // connexion, elle est refusée par le raidlet (ADR 0027). Un raidlet v1 ne connaît pas ce champ
    // (il casserait la signature) : il ne le reçoit pas, et garde la protection d'avant.
    let (sid, session, protocol) = {
        let conns = app.conns();
        let c = conns.get(&raidlet).ok_or_else(|| ApiError(StatusCode::BAD_GATEWAY, "unreachable", "raidlet déconnecté".into()))?;
        (c.session, (c.hello.protocol >= 2).then(|| c.challenge.clone()), c.hello.protocol)
    };
    let issued = now();
    let ttl = (u64::from(timeout_s) + 60).min(app.cfg.server.max_mission_ttl_s);
    let ring_s = if ring == Ring::Native { "native" } else { "sandbox" };
    let mut m = Mission {
        id: format!("m-{}", random_b64(9)),
        raidlet: RaidletId(raidlet.clone()),
        target: TargetId(target.to_string()),
        script: script.to_string(),
        ring,
        limits,
        issued_at: issued,
        expires_at: issued + ttl,
        nonce: random_b64(18),
        on_behalf_of: by.to_string(),
        approval: approval.clone(),
        session,
        signature: None,
    };
    // un raidlet d'avant l'ADR 0029 ne lit pas la signature hybride : moitié Ed25519 seule
    if protocol >= 3 {
        sign_mission(&app.key, &mut m);
    } else {
        raidee_trust::sign_mission_classic(&app.key, &mut m);
    }
    app.store.audit(
        by,
        "mission.sent",
        serde_json::json!({"mission": m.id, "raidlet": raidlet, "target": target, "script": script, "ring": ring_s,
            "proposal": approval.as_ref().map(|a| a.proposal.clone()), "approved_by": approval.as_ref().map(|a| a.approved_by.clone())}),
    )?;
    app.emit(
        "mission.sent",
        serde_json::json!({"mission": m.id, "raidlet": raidlet, "target": target, "principal": by, "ring": ring_s, "script": script.chars().take(200).collect::<String>()}),
    );
    let (tx, rx) = oneshot::channel();
    {
        let mut conns = app.conns();
        let c = conns.get_mut(&raidlet).ok_or_else(|| ApiError(StatusCode::BAD_GATEWAY, "unreachable", "raidlet déconnecté".into()))?;
        // reconnecté entre-temps : la mission est liée à l'ancienne session, elle serait refusée
        if c.session != sid {
            return Err(ApiError(StatusCode::BAD_GATEWAY, "unreachable", "raidlet reconnecté pendant l'envoi, réessayez".into()));
        }
        c.pending.insert(m.id.clone(), tx);
        if c.tx.send(ToRaidlet::Mission(Box::new(m.clone()))).is_err() {
            return Err(ApiError(StatusCode::BAD_GATEWAY, "unreachable", "raidlet déconnecté".into()));
        }
    }
    let reply = tokio::time::timeout(Duration::from_secs(u64::from(timeout_s) + 15), rx).await;
    let out = match reply {
        Err(_) => {
            if let Some(c) = app.conns().get_mut(&raidlet) {
                c.pending.remove(&m.id);
            }
            Err(ApiError(StatusCode::GATEWAY_TIMEOUT, "timeout", "pas de réponse du raidlet dans le délai".into()))
        }
        Ok(Err(_)) => Err(ApiError(StatusCode::BAD_GATEWAY, "unreachable", "raidlet déconnecté pendant la mission".into())),
        Ok(Ok(Err((code, msg)))) => {
            Err(ApiError(StatusCode::BAD_GATEWAY, if code == "unreachable" { "unreachable" } else { "refused" }, format!("{code} : {msg}")))
        }
        Ok(Ok(Ok(r))) => Ok(r),
    };
    match &out {
        Ok(r) => app.emit(
            "mission.result",
            serde_json::json!({"mission": m.id, "raidlet": raidlet, "target": target, "principal": by, "ring": ring_s, "exit": r.exit, "duration_ms": r.duration_ms, "redactions": r.redactions}),
        ),
        Err(e) => app.emit("mission.failed", serde_json::json!({"mission": m.id, "raidlet": raidlet, "target": target, "principal": by, "ring": ring_s, "code": e.1})),
    }
    match &out {
        Ok(r) => {
            // la sortie d'abord : si elle ne peut pas être gardée, la mission échoue côté API
            // plutôt que de laisser un résultat sans trace (fail-closed)
            app.store.mission_output_put(&crate::store::MissionOutput {
                mission: m.id.clone(),
                principal: by.to_string(),
                target: target.to_string(),
                raidlet: raidlet.clone(),
                exit: r.exit,
                stdout: r.stdout.clone(),
                stderr: r.stderr.clone(),
                truncated: r.truncated,
                redactions: r.redactions,
                duration_ms: r.duration_ms,
                raidlet_audit: r.audit_hash.clone(),
                created: 0,
            })?;
            app.store.audit(
                by,
                "mission.result",
                serde_json::json!({"mission": m.id, "raidlet": raidlet, "target": target, "ring": ring_s, "exit": r.exit,
                    "duration_ms": r.duration_ms, "redactions": r.redactions, "truncated": r.truncated, "raidlet_audit": r.audit_hash,
                    "stdout_sha256": raidee_trust::sha256_hex(r.stdout.as_bytes()), "stderr_sha256": raidee_trust::sha256_hex(r.stderr.as_bytes())}),
            )?
        }
        Err(e) => app.store.audit(
            by,
            "mission.failed",
            serde_json::json!({"mission": m.id, "raidlet": raidlet, "target": target, "ring": ring_s, "code": e.1, "message": e.2}),
        )?,
    };
    out
}

/// `POST /api/v1/run`
pub async fn run(State(app): State<Shared>, h: HeaderMap, Json(req): Json<RunReq>) -> Result<Json<MissionResult>, ApiError> {
    let p = auth(&app, &h)?;
    Ok(Json(run_mission(&app, &p, req).await?))
}

/// Corps de `POST /api/v1/join-tokens`.
#[derive(Debug, Deserialize)]
pub struct JoinReq {
    /// Nom attendu du raidlet.
    pub name: String,
    /// Validité (défaut 1 h).
    pub ttl_s: Option<i64>,
    /// Approuver automatiquement.
    #[serde(default)]
    pub auto_approve: bool,
    /// Groupe d'arrivée (doit exister) ; absent : placement déclaré, sinon `default`.
    #[serde(default)]
    pub group: Option<String>,
}

/// Crée un jeton d'enrôlement (partagé avec l'admin locale).
pub fn make_join_token(app: &Shared, by: &str, req: &JoinReq) -> Result<String, ApiError> {
    if req.name.is_empty() || req.name.len() > 64 || !req.name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "nom invalide".into()));
    }
    if let Some(g) = &req.group {
        if !crate::store::valid_name(g) || !app.store.group_exists(g)? {
            return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", format!("groupe inconnu : {g} (raidee group create {g})")));
        }
        // le placement déclaré l'emporterait sur le jeton : refus dès maintenant plutôt qu'à l'enrôlement
        let placed = app.store.raidlet_group(&req.name)?;
        if placed != "default" && &placed != g {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "conflict",
                format!("l'inventaire place {} dans « {placed} », pas dans « {g} »", req.name),
            ));
        }
    }
    let ttl = req.ttl_s.unwrap_or(3600).clamp(60, 7 * 86400);
    let (secret, exp) = app.store.join_create(&req.name, ttl, req.auto_approve, req.group.as_deref(), by)?;
    app.store.audit(
        by,
        "join_token.created",
        serde_json::json!({"name": req.name, "ttl_s": ttl, "auto_approve": req.auto_approve, "group": req.group}),
    )?;
    Ok(JoinToken {
        v: 1,
        // les raidlets joignent l'écoute TLS épinglée, pas forcément l'URL publique (proxy)
        url: app.cfg.server.raidlet_url.clone().unwrap_or_else(|| app.cfg.server.url.clone()),
        fp: app.fingerprint.clone(),
        sk: app.key.public_b64(),
        name: req.name.clone(),
        secret,
        exp: exp as u64,
    }
    .encode())
}

/// `POST /api/v1/join-tokens`
pub async fn join_token(State(app): State<Shared>, h: HeaderMap, Json(req): Json<JoinReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "join_token", Role::Admin)?;
    Ok(Json(serde_json::json!({"name": req.name, "token": make_join_token(&app, &p.name, &req)?})))
}

/// `GET /api/v1/raidlets`
pub async fn raidlets(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "raidlets", Role::Viewer)?;
    let rows = app.store.raidlets()?;
    let modes: Vec<(String, String)> =
        rows.iter().map(|r| app.store.apply_mode(&r.name).map(|(m, f)| (m.as_str().to_string(), f))).collect::<Result<_, _>>()?;
    let conns = app.conns();
    Ok(Json(serde_json::Value::Array(
        rows.into_iter()
            .zip(modes)
            .map(|(r, (apply, apply_from))| {
                let c = conns.get(&r.name);
                serde_json::json!({"name": r.name, "status": r.status, "group": r.group,
                    // type de clé (jamais la clé) : suivre la migration hybride (ADR 0029)
                    "key": if raidee_trust::is_hybrid_public(&r.pubkey) { "hybrid" } else { "ed25519" }, "apply": apply, "apply_from": apply_from, "connected": c.is_some(), "last_seen": r.last_seen,
                    "version": c.map(|c| c.hello.version.clone()),
                    "targets": c.map(|c| c.hello.targets.iter().map(|t| t.id.0.clone()).collect::<Vec<_>>()).unwrap_or_default(),
                    "degraded": c.map(|c| c.hello.degraded.clone()).unwrap_or_default()})
            })
            .collect(),
    )))
}

/// `POST /api/v1/raidlets/{name}/{action}` (approve, revoke)
pub async fn raidlet_action(
    State(app): State<Shared>,
    h: HeaderMap,
    Path((name, action)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "raidlet_action", Role::Admin)?;
    let status = match action.as_str() {
        "approve" => "approved",
        "revoke" => "revoked",
        _ => return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("action inconnue : {action}"))),
    };
    if !app.store.raidlet_status(&name, status)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("raidlet inconnu : {name}")));
    }
    if status == "revoked" {
        if let Some(c) = app.conns().remove(&name) {
            let _ = c.tx.send(ToRaidlet::Error { code: "revoked".into(), message: "raidlet révoqué".into() });
        }
    }
    app.store.audit(&p.name, &format!("raidlet.{action}"), serde_json::json!({"name": name}))?;
    Ok(Json(serde_json::json!({"name": name, "status": status})))
}

/// Corps de `POST /api/v1/users`.
#[derive(Debug, Deserialize)]
pub struct UserReq {
    /// Nom.
    pub name: String,
    /// Rôle.
    pub role: String,
}

/// `POST /api/v1/users`
pub async fn user_add(State(app): State<Shared>, h: HeaderMap, Json(req): Json<UserReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "user_add", Role::Admin)?;
    let role = Role::parse(&req.role)
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "bad_request", "rôle : viewer, operator, approver, admin".into()))?;
    let token = app.store.user_add(&req.name, role).map_err(|e| ApiError(StatusCode::CONFLICT, "conflict", e))?;
    app.store.audit(&p.name, "user.added", serde_json::json!({"name": req.name, "role": req.role}))?;
    Ok(Json(serde_json::json!({"name": req.name, "role": req.role, "token": token})))
}

/// `GET /api/v1/users`
pub async fn users(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "users", Role::Admin)?;
    Ok(Json(serde_json::json!(app.store.users()?.into_iter().map(|(n, r)| serde_json::json!({"name": n, "role": r})).collect::<Vec<_>>())))
}

// ── traçabilité (ADR 0019) ──────────────────────────────────────────────────────────────────────

/// Événements d'audit rejouables dans le fil « Activité ». Liste FERMÉE : ce sont les types déjà
/// diffusés en direct à tout utilisateur authentifié ; tout autre événement (utilisateurs, jetons,
/// refus…) reste réservé à `GET /api/v1/audit` (admin).
const FEED_KINDS: &[&str] = &[
    "mission.sent",
    "mission.result",
    "mission.failed",
    "raidlet.connected",
    "raidlet.disconnected",
    "proposal.created",
    "proposal.approved",
    "proposal.rejected",
    "proposal.done",
    "proposal.failed",
    "release.published",
    "policy.set",
    "group.created",
    "group.updated",
    "group.deleted",
    "raidlet.group",
    "raidlet.enrolled",
    "inventory.applied",
];

/// Longueur maximale d'un script dans le fil (comme le flux en direct).
const FEED_SCRIPT_MAX: usize = 200;

/// Paramètres de `GET /api/v1/events/history`.
#[derive(Debug, Deserialize)]
pub struct HistoryQ {
    /// Nombre d'événements (défaut 200, max 1000).
    pub limit: Option<i64>,
}

/// `GET /api/v1/events/history` : les derniers événements du fil, relus depuis l'audit, au format
/// du flux en direct (scripts tronqués), du plus ancien au plus récent.
pub async fn events_history(
    State(app): State<Shared>,
    h: HeaderMap,
    Query(q): Query<HistoryQ>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "events_history", Role::Viewer)?;
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let rows = app.store.audit_feed(FEED_KINDS, limit)?;
    let evs: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            let mut ev = match r.detail {
                serde_json::Value::Object(m) => serde_json::Value::Object(m),
                _ => serde_json::json!({}),
            };
            if let Some(sc) = ev.get("script").and_then(|v| v.as_str()) {
                ev["script"] = sc.chars().take(FEED_SCRIPT_MAX).collect::<String>().into();
            }
            if ev.get("principal").is_none() {
                ev["principal"] = r.principal.clone().into();
            }
            if let (None, Some(name)) = (ev.get("raidlet"), r.principal.strip_prefix("raidlet:")) {
                ev["raidlet"] = name.into();
            }
            if r.event == "proposal.approved" || r.event == "proposal.rejected" {
                ev["by"] = r.principal.clone().into();
            }
            ev["type"] = r.event.into();
            ev["ts"] = (r.ts * 1000).into();
            ev["audit_seq"] = r.seq.into();
            ev["audit_hash"] = r.hash.into();
            ev["history"] = true.into();
            ev
        })
        .collect();
    Ok(Json(serde_json::json!(evs)))
}

/// `GET /api/v1/missions/{id}` : la sortie enregistrée d'une mission. Admin, ou l'auteur de la
/// mission (un agent relit ce qu'il a lancé, pas ce qu'ont lancé les autres).
pub async fn mission_output(State(app): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    let o =
        app.store.mission_output(&id)?.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not_found", format!("mission inconnue : {id}")))?;
    if o.principal != p.name {
        need(&app, &p, "mission_output", Role::Admin)?;
    }
    app.store.audit(&p.name, "mission.output_read", serde_json::json!({"mission": id}))?;
    Ok(Json(serde_json::to_value(&o).unwrap_or_default()))
}

// ── jetons de l'appelant (ADR 0018) ─────────────────────────────────────────────────────────────
// Tout utilisateur authentifié gère SES jetons, et seulement les siens : chaque requête de la base
// est filtrée par `p.name`, jamais par un nom venu de la requête.

/// `GET /api/v1/me/tokens`
pub async fn my_tokens(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    let list = app.store.tokens(&p.name)?;
    Ok(Json(serde_json::json!(
        list.into_iter()
            .map(|(id, label, created)| serde_json::json!({"id": id, "label": label, "created": created, "current": id == p.token_id}))
            .collect::<Vec<_>>()
    )))
}

/// Corps de `POST /api/v1/me/tokens`.
#[derive(Debug, Deserialize)]
pub struct TokenReq {
    /// Étiquette (poste, usage) ; `default` si absente.
    #[serde(default)]
    pub label: Option<String>,
}

/// `POST /api/v1/me/tokens` : un jeton de plus ; sa valeur n'est renvoyée qu'ici.
pub async fn my_token_create(
    State(app): State<Shared>,
    h: HeaderMap,
    Json(req): Json<TokenReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    let label = req.label.unwrap_or_else(|| "default".into());
    let (id, token) = app.store.token_create(&p.name, &label).map_err(|e| ApiError(StatusCode::BAD_REQUEST, "bad_request", e))?;
    app.store.audit(&p.name, "token.created", serde_json::json!({"id": id, "label": label, "by_token": p.token_id}))?;
    Ok(Json(serde_json::json!({"id": id, "label": label, "token": token})))
}

/// `POST /api/v1/me/tokens/rotate` : remplace le jeton présenté par un nouveau.
pub async fn my_token_rotate(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    let (id, token) = app.store.token_rotate(&p.name, &p.token_id).map_err(|e| ApiError(StatusCode::CONFLICT, "conflict", e))?;
    app.store.audit(&p.name, "token.rotated", serde_json::json!({"old": p.token_id, "new": id}))?;
    Ok(Json(serde_json::json!({"id": id, "replaced": p.token_id, "token": token})))
}

/// `POST /api/v1/me/tokens/{id}/revoke`
pub async fn my_token_revoke(State(app): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    if !app.store.token_revoke(&p.name, &id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("jeton inconnu : {id}")));
    }
    app.store.audit(&p.name, "token.revoked", serde_json::json!({"id": id, "by_token": p.token_id}))?;
    Ok(Json(serde_json::json!({"id": id, "revoked": true, "was_current": id == p.token_id})))
}

/// Paramètres de `GET /api/v1/audit`.
#[derive(Debug, Deserialize)]
pub struct AuditQ {
    /// Nombre d'entrées.
    pub limit: Option<i64>,
    /// Vérifier la chaîne.
    pub verify: Option<bool>,
}

/// `GET /api/v1/audit`
pub async fn audit(State(app): State<Shared>, h: HeaderMap, Query(q): Query<AuditQ>) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "audit", Role::Admin)?;
    if q.verify.unwrap_or(false) {
        return match app.store.audit_verify() {
            Ok(n) => Ok(Json(serde_json::json!({"ok": true, "entries": n}))),
            Err(e) => Ok(Json(serde_json::json!({"ok": false, "error": e}))),
        };
    }
    Ok(Json(serde_json::json!(app.store.audit_list(q.limit.unwrap_or(50).clamp(1, 1000))?)))
}

// ─── inbox des propositions (anneau native) ─────────────────────────────────────────────────

/// `POST /api/v1/proposals`
pub async fn propose(
    State(app): State<Shared>,
    h: HeaderMap,
    Json(req): Json<crate::inbox::ProposeReq>,
) -> Result<Json<crate::store::Proposal>, ApiError> {
    let p = auth(&app, &h)?;
    Ok(Json(crate::inbox::propose(&app, &p, req).await?))
}

/// Paramètres de `GET /api/v1/proposals`.
#[derive(Debug, Deserialize)]
pub struct ProposalsQ {
    /// Filtre d'état (`pending`, `done`…).
    pub status: Option<String>,
    /// Nombre maximal.
    pub limit: Option<i64>,
}

/// `GET /api/v1/proposals` (lecture : viewer ; tout le monde voit l'inbox, c'est voulu)
pub async fn proposals(State(app): State<Shared>, h: HeaderMap, Query(q): Query<ProposalsQ>) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "proposals", Role::Viewer)?;
    Ok(Json(serde_json::json!(app.store.proposals(q.status.as_deref(), q.limit.unwrap_or(100).clamp(1, 1000))?)))
}

/// Paramètres de `GET /api/v1/proposals/{id}`.
#[derive(Debug, Deserialize)]
pub struct ProposalQ {
    /// Attendre un état définitif, au plus ce nombre de secondes (long-poll).
    pub wait: Option<u64>,
}

/// `GET /api/v1/proposals/{id}[?wait=s]`
pub async fn proposal(
    State(app): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<ProposalQ>,
) -> Result<Json<crate::store::Proposal>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "proposal", Role::Viewer)?;
    Ok(Json(crate::inbox::wait(&app, &id, q.wait.unwrap_or(0)).await?))
}

/// Corps de `POST /api/v1/proposals/{id}/{approve|reject}`.
#[derive(Debug, Default, Deserialize)]
pub struct DecideReq {
    /// Note (motif du refus…).
    pub note: Option<String>,
}

/// `POST /api/v1/proposals/{id}/{approve|reject}`
pub async fn proposal_decide(
    State(app): State<Shared>,
    h: HeaderMap,
    Path((id, action)): Path<(String, String)>,
    body: Option<Json<DecideReq>>,
) -> Result<Json<crate::store::Proposal>, ApiError> {
    let p = auth(&app, &h)?;
    let approve = match action.as_str() {
        "approve" => true,
        "reject" => false,
        _ => return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("action inconnue : {action}"))),
    };
    let note = body.and_then(|b| b.0.note);
    Ok(Json(crate::inbox::decide(&app, &p, &id, approve, note).await?))
}

/// `GET /api/v1/policies` : politiques explicites et groupes des raidlets.
pub async fn policies(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "policies", Role::Viewer)?;
    let pol: Vec<serde_json::Value> = app
        .store
        .policies()?
        .into_iter()
        .map(|(scope, apply, by, at)| serde_json::json!({"scope": scope, "apply": apply, "updated_by": by, "updated": at}))
        .collect();
    let groups: Vec<serde_json::Value> =
        app.store.raidlets()?.into_iter().map(|r| serde_json::json!({"raidlet": r.name, "group": r.group})).collect();
    Ok(Json(serde_json::json!({"default": "human", "policies": pol, "raidlets": groups})))
}

/// Corps de `PUT /api/v1/policies`.
#[derive(Debug, Deserialize)]
pub struct PolicyReq {
    /// `group:<g>` ou `raidlet:<r>`.
    pub scope: String,
    /// `off`, `human`, `danger` ; absent : effacer (retour à l'héritage).
    pub apply: Option<String>,
}

/// `PUT /api/v1/policies` (admin) : qui peut appliquer les écritures d'une portée.
pub async fn policy_set(State(app): State<Shared>, h: HeaderMap, Json(req): Json<PolicyReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "policy_set", Role::Admin)?;
    let ok_scope = req.scope.split_once(':').is_some_and(|(k, v)| (k == "group" || k == "raidlet") && crate::store::valid_name(v));
    if !ok_scope {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "portée : group:<nom> ou raidlet:<nom>".into()));
    }
    let mode = match req.apply.as_deref() {
        None => None,
        Some(m) => Some(
            crate::store::ApplyMode::parse(m)
                .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "bad_request", "apply : off, human ou danger".into()))?,
        ),
    };
    if let (Some(("group", g)), Some(_)) = (req.scope.split_once(':'), mode) {
        if !app.store.group_exists(g)? {
            return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("groupe inconnu : {g} (raidee group create {g})")));
        }
    }
    app.store.policy_set(&req.scope, mode, &p.name)?;
    app.store.audit(&p.name, "policy.set", serde_json::json!({"scope": req.scope, "apply": req.apply}))?;
    app.emit("policy.set", serde_json::json!({"scope": req.scope, "apply": req.apply, "by": p.name}));
    Ok(Json(serde_json::json!({"scope": req.scope, "apply": req.apply})))
}

/// Corps de `PUT /api/v1/raidlets/{name}/group`.
#[derive(Debug, Deserialize)]
pub struct GroupReq {
    /// Groupe (environnement).
    pub group: String,
}

/// `PUT /api/v1/raidlets/{name}/group` (admin)
pub async fn raidlet_group(
    State(app): State<Shared>,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<GroupReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "raidlet_group", Role::Admin)?;
    if !crate::store::valid_name(&req.group) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "groupe : 1 à 64 caractères [A-Za-z0-9._-]".into()));
    }
    if !crate::store::valid_name(&name) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "nom de raidlet invalide".into()));
    }
    // un raidlet pas encore enrôlé peut être placé d'avance : il atterrira là à son enrôlement
    let from = app.store.raidlet_group(&name)?;
    if !app.store.raidlet_group_set(&name, &req.group, &p.name)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("groupe inconnu : {} (raidee group create)", req.group)));
    }
    let enrolled = app.store.raidlet(&name)?.is_some();
    app.store.audit(&p.name, "raidlet.group", serde_json::json!({"name": name, "from": from, "group": req.group, "enrolled": enrolled}))?;
    app.emit("raidlet.group", serde_json::json!({"raidlet": name, "from": from, "group": req.group, "by": p.name}));
    Ok(Json(serde_json::json!({"name": name, "group": req.group, "enrolled": enrolled})))
}

/// Une description de groupe : courte, sans caractères de contrôle (affichée telle quelle).
fn check_description(d: &str) -> Result<(), ApiError> {
    if d.chars().count() > 200 || d.chars().any(char::is_control) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "description : 200 caractères au plus, sans contrôle".into()));
    }
    Ok(())
}

/// `GET /api/v1/groups` : groupes, politique explicite et effective, membres.
pub async fn groups(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "groups", Role::Viewer)?;
    let list: Vec<serde_json::Value> = app
        .store
        .groups()?
        .into_iter()
        .map(|g| {
            // une valeur illisible vaut `off` (comme `apply_mode`)
            let effective = match &g.apply {
                None => "human",
                Some(m) => crate::store::ApplyMode::parse(m).map(|m| m.as_str()).unwrap_or("off"),
            };
            serde_json::json!({"name": g.name, "description": g.description, "apply": g.apply, "effective": effective,
                "members": g.members, "created_by": g.created_by, "created": g.created})
        })
        .collect();
    Ok(Json(serde_json::json!({"default": "human", "groups": list})))
}

/// Corps de `POST /api/v1/groups`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupCreateReq {
    /// Nom.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Politique initiale (`off`, `human`, `danger`) ; absente : défaut.
    #[serde(default)]
    pub apply: Option<String>,
}

/// `POST /api/v1/groups` (admin)
pub async fn group_create(
    State(app): State<Shared>,
    h: HeaderMap,
    Json(req): Json<GroupCreateReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "group_create", Role::Admin)?;
    if !crate::store::valid_name(&req.name) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "groupe : 1 à 64 caractères [A-Za-z0-9._-]".into()));
    }
    check_description(&req.description)?;
    let mode = match req.apply.as_deref() {
        None => None,
        Some(m) => Some(
            crate::store::ApplyMode::parse(m)
                .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "bad_request", "apply : off, human ou danger".into()))?,
        ),
    };
    if !app.store.group_create(&req.name, &req.description, &p.name)? {
        return Err(ApiError(StatusCode::CONFLICT, "conflict", format!("le groupe {} existe déjà", req.name)));
    }
    if mode.is_some() {
        app.store.policy_set(&format!("group:{}", req.name), mode, &p.name)?;
    }
    app.store.audit(&p.name, "group.created", serde_json::json!({"name": req.name, "description": req.description, "apply": req.apply}))?;
    app.emit("group.created", serde_json::json!({"name": req.name, "apply": req.apply, "by": p.name}));
    Ok(Json(serde_json::json!({"name": req.name, "description": req.description, "apply": req.apply})))
}

/// Corps de `PUT /api/v1/groups/{name}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupUpdateReq {
    /// Nouvelle description.
    pub description: String,
}

/// `PUT /api/v1/groups/{name}` (admin) : la description. La politique passe par `/policies`.
pub async fn group_update(
    State(app): State<Shared>,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<GroupUpdateReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "group_update", Role::Admin)?;
    check_description(&req.description)?;
    if !app.store.group_describe(&name, &req.description)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("groupe inconnu : {name}")));
    }
    app.store.audit(&p.name, "group.updated", serde_json::json!({"name": name, "description": req.description}))?;
    app.emit("group.updated", serde_json::json!({"name": name, "by": p.name}));
    Ok(Json(serde_json::json!({"name": name, "description": req.description})))
}

/// `DELETE /api/v1/groups/{name}` (admin) : un groupe vide, jamais `default`.
pub async fn group_delete(State(app): State<Shared>, h: HeaderMap, Path(name): Path<String>) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "group_delete", Role::Admin)?;
    use crate::store::GroupDelete as D;
    match app.store.group_delete(&name)? {
        D::Deleted => {}
        D::NotFound => return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("groupe inconnu : {name}"))),
        D::Protected => return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "le groupe default ne se supprime pas".into())),
        D::NotEmpty(n) => {
            return Err(ApiError(StatusCode::CONFLICT, "conflict", format!("{name} a encore {n} membre(s) : les déplacer d'abord")));
        }
    }
    app.store.audit(&p.name, "group.deleted", serde_json::json!({"name": name}))?;
    app.emit("group.deleted", serde_json::json!({"name": name, "by": p.name}));
    Ok(Json(serde_json::json!({"name": name, "deleted": true})))
}

/// `GET /api/v1/inventory` : l'état actuel sous forme d'inventaire (ADR 0021).
pub async fn inventory_get(State(app): State<Shared>, h: HeaderMap) -> Result<Json<crate::inventory::Inventory>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "inventory", Role::Viewer)?;
    let inv = app.store.inventory_export()?;
    Ok(Json(inv))
}

/// Paramètres de `POST /api/v1/inventory`.
#[derive(Debug, Deserialize)]
pub struct InventoryQ {
    /// Simuler seulement.
    #[serde(default)]
    pub dry_run: bool,
    /// Le fichier décrit tout : retirer ce qu'il ne déclare pas.
    #[serde(default)]
    pub prune: bool,
}

/// `POST /api/v1/inventory` (admin) : applique un inventaire, tout ou rien. Même pouvoir que
/// `PUT /policies` et `PUT /raidlets/{r}/group`, donc même rôle.
pub async fn inventory_apply(
    State(app): State<Shared>,
    h: HeaderMap,
    Query(q): Query<InventoryQ>,
    Json(inv): Json<crate::inventory::Inventory>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&app, &p, "inventory_apply", Role::Admin)?;
    let changes =
        app.store.inventory_apply(&inv, q.prune, q.dry_run, &p.name).map_err(|m| ApiError(StatusCode::BAD_REQUEST, "bad_request", m))?;
    if !q.dry_run && !changes.is_empty() {
        app.emit("inventory.applied", serde_json::json!({"changes": changes.len(), "prune": q.prune, "by": p.name}));
    }
    Ok(Json(serde_json::json!({"dry_run": q.dry_run, "prune": q.prune, "changes": changes})))
}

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
}

/// Authentifie par jeton porteur.
pub fn auth(app: &Shared, headers: &HeaderMap) -> Result<Principal, ApiError> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unauthenticated", "jeton manquant (Authorization: Bearer …)".into()))?;
    let (name, role) = app
        .store
        .user_by_token(token.trim())?
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unauthenticated", "jeton inconnu ou révoqué".into()))?;
    Ok(Principal { name, role })
}

pub(crate) fn need(p: &Principal, role: Role) -> Result<(), ApiError> {
    if p.role >= role {
        Ok(())
    } else {
        Err(ApiError(StatusCode::FORBIDDEN, "denied", format!("rôle {} requis (vous : {})", role.as_str(), p.role.as_str())))
    }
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
    need(&p, Role::Viewer)?;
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
    need(p, Role::Operator)?;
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
        signature: None,
    };
    sign_mission(&app.key, &mut m);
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
        Ok(r) => app.store.audit(by, "mission.result", serde_json::json!({"mission": m.id, "exit": r.exit, "duration_ms": r.duration_ms, "redactions": r.redactions, "raidlet_audit": r.audit_hash, "stdout_sha256": raidee_trust::sha256_hex(r.stdout.as_bytes())}))?,
        Err(e) => app.store.audit(by, "mission.failed", serde_json::json!({"mission": m.id, "code": e.1, "message": e.2}))?,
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
}

/// Crée un jeton d'enrôlement (partagé avec l'admin locale).
pub fn make_join_token(app: &Shared, by: &str, req: &JoinReq) -> Result<String, ApiError> {
    if req.name.is_empty() || req.name.len() > 64 || !req.name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "nom invalide".into()));
    }
    let ttl = req.ttl_s.unwrap_or(3600).clamp(60, 7 * 86400);
    let (secret, exp) = app.store.join_create(&req.name, ttl, req.auto_approve, by)?;
    app.store.audit(by, "join_token.created", serde_json::json!({"name": req.name, "ttl_s": ttl, "auto_approve": req.auto_approve}))?;
    Ok(JoinToken {
        v: 1,
        url: app.cfg.server.url.clone(),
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
    need(&p, Role::Admin)?;
    Ok(Json(serde_json::json!({"name": req.name, "token": make_join_token(&app, &p.name, &req)?})))
}

/// `GET /api/v1/raidlets`
pub async fn raidlets(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&p, Role::Viewer)?;
    let rows = app.store.raidlets()?;
    let modes: Vec<(String, String)> =
        rows.iter().map(|r| app.store.apply_mode(&r.name).map(|(m, f)| (m.as_str().to_string(), f))).collect::<Result<_, _>>()?;
    let conns = app.conns();
    Ok(Json(serde_json::Value::Array(
        rows.into_iter()
            .zip(modes)
            .map(|(r, (apply, apply_from))| {
                let c = conns.get(&r.name);
                serde_json::json!({"name": r.name, "status": r.status, "group": r.group, "apply": apply, "apply_from": apply_from, "connected": c.is_some(), "last_seen": r.last_seen,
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
    need(&p, Role::Admin)?;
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
    need(&p, Role::Admin)?;
    let role = Role::parse(&req.role)
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "bad_request", "rôle : viewer, operator, approver, admin".into()))?;
    let token = app.store.user_add(&req.name, role).map_err(|e| ApiError(StatusCode::CONFLICT, "conflict", e))?;
    app.store.audit(&p.name, "user.added", serde_json::json!({"name": req.name, "role": req.role}))?;
    Ok(Json(serde_json::json!({"name": req.name, "role": req.role, "token": token})))
}

/// `GET /api/v1/users`
pub async fn users(State(app): State<Shared>, h: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let p = auth(&app, &h)?;
    need(&p, Role::Admin)?;
    Ok(Json(serde_json::json!(app.store.users()?.into_iter().map(|(n, r)| serde_json::json!({"name": n, "role": r})).collect::<Vec<_>>())))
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
    need(&p, Role::Admin)?;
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
    need(&p, Role::Viewer)?;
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
    need(&p, Role::Viewer)?;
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
    need(&p, Role::Viewer)?;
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
    need(&p, Role::Admin)?;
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
    need(&p, Role::Admin)?;
    if !crate::store::valid_name(&req.group) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_request", "groupe : 1 à 64 caractères [A-Za-z0-9._-]".into()));
    }
    if !app.store.raidlet_group_set(&name, &req.group)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found", format!("raidlet inconnu : {name}")));
    }
    app.store.audit(&p.name, "raidlet.group", serde_json::json!({"name": name, "group": req.group}))?;
    Ok(Json(serde_json::json!({"name": name, "group": req.group})))
}

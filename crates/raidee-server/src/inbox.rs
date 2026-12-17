//! Inbox des propositions : les actions en ÉCRITURE (anneau native) qu'un agent suggère, et leur
//! validation (ADR 0015).
//!
//! **Code de sécurité.** Ce module empêche :
//! - qu'un agent exécute une écriture sans la validation exigée par la politique de son raidlet
//!   (`human` par défaut ; `danger` seulement si un admin l'a réglé ; `off` : jamais) ;
//! - qu'un proposant valide sa propre proposition (quatre yeux) ;
//! - qu'un script soit modifié entre l'approbation et l'exécution (le hash du script est lié à
//!   l'approbation signée ; le raidlet et l'exécuteur privilégié le revérifient) ;
//! - qu'une proposition soit exécutée deux fois (transitions d'état atomiques en base) ;
//! - qu'une proposition approuvée parte vers un autre raidlet que celui qui portait la cible.
//!
//! Le serveur n'exécute rien : il signe une mission et la confie au raidlet (I2).

use crate::api::{ApiError, Principal, dispatch, need, now};
use crate::state::Shared;
use crate::store::{ApplyMode, PROPOSAL_FINAL, Proposal, Role};
use axum::http::StatusCode;
use raidee_proto::{Approval, Limits, Ring};
use raidee_trust::{random_b64, sha256_hex};
use serde::Deserialize;
use std::time::Duration;

/// Préfixe des décisions prises par une politique (et non par un humain). Un nom d'utilisateur ne
/// peut pas contenir `:`, donc ne peut pas usurper une décision de politique.
pub const POLICY_PREFIX: &str = "policy:";

/// Corps de `POST /api/v1/proposals`.
#[derive(Debug, Deserialize)]
pub struct ProposeReq {
    /// Cible.
    pub target: String,
    /// Script exact (sh, exécuté en root sur la cible après validation).
    pub script: String,
    /// Pourquoi : le diagnostic qui motive l'action.
    pub reason: String,
    /// Risque estimé.
    #[serde(default)]
    pub risk: String,
    /// Retour arrière.
    #[serde(default)]
    pub rollback: String,
    /// Délai d'exécution (défaut 60 s, max 300).
    pub timeout_s: Option<u32>,
    /// Durée de validité de la proposition si personne ne décide (défaut 24 h, max 7 j).
    pub ttl_s: Option<i64>,
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "bad_request", msg.into())
}

/// Crée une proposition. Selon la politique effective du raidlet : refus (`off`), attente d'un
/// humain (`human`), ou application immédiate (`danger`).
pub async fn propose(app: &Shared, p: &Principal, req: ProposeReq) -> Result<Proposal, ApiError> {
    need(app, p, "inbox::propose", Role::Operator)?;
    if req.script.trim().is_empty() || req.script.len() > 16 << 10 {
        return Err(bad("script vide ou trop long (16 Kio max)"));
    }
    if req.reason.trim().is_empty() || req.reason.len() > 8 << 10 || req.risk.len() > 4 << 10 || req.rollback.len() > 4 << 10 {
        return Err(bad("motif obligatoire ; motif ≤ 8 Kio, risque et retour arrière ≤ 4 Kio"));
    }
    let raidlet = app
        .route(&req.target)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "unreachable", format!("cible inconnue ou raidlet déconnecté : {}", req.target)))?;
    // plafond LOCAL : la cible doit annoncer l'anneau native (le raidlet le revérifie de toute façon)
    if !target_has_native(app, &req.target) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "native_disabled",
            format!(
                "la cible {} n'accepte pas d'action en écriture (anneau native non activé dans la configuration de son raidlet)",
                req.target
            ),
        ));
    }
    let (mode, from) = app.store.apply_mode(&raidlet)?;
    if mode == ApplyMode::Off {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "apply_off",
            format!("actions en écriture désactivées pour {raidlet} (politique {from})"),
        ));
    }
    let now_ = now() as i64;
    let prop = Proposal {
        id: format!("p-{}", random_b64(9)),
        target: req.target.clone(),
        raidlet: raidlet.clone(),
        script_sha256: sha256_hex(req.script.as_bytes()),
        script: req.script,
        reason: req.reason,
        risk: req.risk,
        rollback: req.rollback,
        timeout_s: req.timeout_s.unwrap_or(60).clamp(1, 300),
        proposed_by: p.name.clone(),
        created: now_,
        expires: now_ + req.ttl_s.unwrap_or(86400).clamp(60, 7 * 86400),
        status: "pending".into(),
        decided_by: None,
        decided_at: None,
        note: None,
        result: None,
    };
    app.store.proposal_add(&prop)?;
    app.store.audit(
        &p.name,
        "proposal.created",
        serde_json::json!({"proposal": prop.id, "target": prop.target, "raidlet": raidlet, "script_sha256": prop.script_sha256,
            "script": prop.script, "reason": prop.reason, "apply": mode.as_str(), "policy": from}),
    )?;
    app.emit(
        "proposal.created",
        serde_json::json!({"proposal": prop.id, "target": prop.target, "raidlet": raidlet, "principal": p.name, "apply": mode.as_str()}),
    );
    if mode == ApplyMode::Danger {
        let by = format!("{POLICY_PREFIX}danger");
        if app.store.proposal_transition(&prop.id, "pending", "approved", Some(&by), Some(&format!("politique danger ({from})")))? {
            app.store.audit(&by, "proposal.approved", serde_json::json!({"proposal": prop.id, "policy": from}))?;
            app.emit("proposal.approved", serde_json::json!({"proposal": prop.id, "by": by}));
            spawn_execute(app, prop.id.clone());
        }
    }
    get(app, &prop.id)
}

/// La cible annonce-t-elle l'anneau native ?
fn target_has_native(app: &Shared, target: &str) -> bool {
    app.conns()
        .values()
        .flat_map(|c| c.hello.targets.iter().filter(|t| t.id.0 == target).map(|t| t.rings.clone()))
        .any(|r| r.iter().any(|x| x == "native"))
}

/// Une proposition.
pub fn get(app: &Shared, id: &str) -> Result<Proposal, ApiError> {
    app.store.proposal(id)?.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not_found", format!("proposition inconnue : {id}")))
}

/// Attend qu'une proposition atteigne un état définitif (au plus `wait_s` secondes).
pub async fn wait(app: &Shared, id: &str, wait_s: u64) -> Result<Proposal, ApiError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_s.min(300));
    loop {
        let p = get(app, id)?;
        if PROPOSAL_FINAL.contains(&p.status.as_str()) || tokio::time::Instant::now() >= deadline {
            return Ok(p);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Décision humaine : approuver (puis exécuter) ou refuser.
pub async fn decide(app: &Shared, p: &Principal, id: &str, approve: bool, note: Option<String>) -> Result<Proposal, ApiError> {
    need(app, p, "inbox::decide", Role::Approver)?;
    let prop = get(app, id)?;
    if prop.status != "pending" {
        return Err(ApiError(StatusCode::CONFLICT, "not_pending", format!("proposition {id} : état {}", prop.status)));
    }
    // quatre yeux : on ne valide pas sa propre proposition (même admin)
    if approve && prop.proposed_by == p.name {
        return Err(ApiError(StatusCode::FORBIDDEN, "self_approval", "on ne peut pas approuver sa propre proposition".into()));
    }
    let note = note.map(|n| n.chars().take(2000).collect::<String>());
    if approve {
        // la politique est relue AU MOMENT de la décision : un passage à `off` entre-temps l'emporte
        let (mode, from) = app.store.apply_mode(&prop.raidlet)?;
        if mode == ApplyMode::Off {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "apply_off",
                format!("actions en écriture désactivées pour {} (politique {from})", prop.raidlet),
            ));
        }
        if !app.store.proposal_transition(id, "pending", "approved", Some(&p.name), note.as_deref())? {
            return Err(ApiError(StatusCode::CONFLICT, "not_pending", format!("proposition {id} : déjà décidée ou expirée")));
        }
        app.store.audit(
            &p.name,
            "proposal.approved",
            serde_json::json!({"proposal": id, "script_sha256": prop.script_sha256, "note": note}),
        )?;
        app.emit("proposal.approved", serde_json::json!({"proposal": id, "by": p.name}));
        spawn_execute(app, id.to_string());
    } else {
        if !app.store.proposal_transition(id, "pending", "rejected", Some(&p.name), note.as_deref())? {
            return Err(ApiError(StatusCode::CONFLICT, "not_pending", format!("proposition {id} : déjà décidée ou expirée")));
        }
        app.store.audit(&p.name, "proposal.rejected", serde_json::json!({"proposal": id, "note": note}))?;
        app.emit("proposal.rejected", serde_json::json!({"proposal": id, "by": p.name}));
    }
    get(app, id)
}

fn spawn_execute(app: &Shared, id: String) {
    let app = app.clone();
    tokio::spawn(async move {
        if let Err(e) = execute(&app, &id).await {
            let _ = app.store.audit("raidee-server", "proposal.error", serde_json::json!({"proposal": id, "error": e.2}));
        }
    });
}

/// Exécute une proposition approuvée : mission native signée, liée à l'approbation.
async fn execute(app: &Shared, id: &str) -> Result<(), ApiError> {
    if !app.store.proposal_transition(id, "approved", "running", None, None)? {
        return Ok(()); // déjà prise en charge : une seule exécution
    }
    let prop = get(app, id)?;
    let fail = |code: &str, msg: String| serde_json::json!({"error": {"code": code, "message": msg}});
    // la cible doit être portée par LE MÊME raidlet qu'à la proposition
    let res = match app.route(&prop.target) {
        Some(r) if r == prop.raidlet => {
            let approval = Approval {
                proposal: prop.id.clone(),
                proposed_by: prop.proposed_by.clone(),
                approved_by: prop.decided_by.clone().unwrap_or_default(),
                script_sha256: prop.script_sha256.clone(),
                approved_at: prop.decided_at.unwrap_or_default() as u64,
            };
            let limits = Limits { timeout_s: prop.timeout_s, max_output_bytes: 1 << 20 };
            dispatch(app, &prop.proposed_by, &prop.raidlet, &prop.target, &prop.script, Ring::Native, Some(approval), limits).await
        }
        Some(r) => Err(ApiError(StatusCode::CONFLICT, "moved", format!("la cible est maintenant portée par {r}, pas {}", prop.raidlet))),
        None => Err(ApiError(StatusCode::BAD_GATEWAY, "unreachable", "raidlet déconnecté".into())),
    };
    let (status, result) = match res {
        Ok(r) if r.exit == 0 => ("done", serde_json::to_value(&r).unwrap_or_default()),
        Ok(r) => ("failed", serde_json::to_value(&r).unwrap_or_default()),
        Err(e) => ("failed", fail(e.1, e.2)),
    };
    app.store.proposal_finish(id, status, &result)?;
    app.store.audit("raidee-server", &format!("proposal.{status}"), serde_json::json!({"proposal": id, "exit": result.get("exit")}))?;
    app.emit(&format!("proposal.{status}"), serde_json::json!({"proposal": id, "target": prop.target, "exit": result.get("exit")}));
    Ok(())
}

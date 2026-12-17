//! Web UI de raidee-server : fichiers statiques embarqués dans le binaire et flux d'événements.
//!
//! - Aucun framework, aucune dépendance npm : HTML, CSS et JS écrits à la main, embarqués par
//!   `include_str!` (rien à télécharger, rien à mettre à jour en douce).
//! - La page n'a aucun privilège propre : elle appelle `/api/v1` avec le jeton de l'utilisateur,
//!   comme la CLI et le MCP (mêmes droits, même audit).
//! - CSP stricte (aucun script en ligne, aucune origine tierce) ; les sorties de missions (des
//!   logs de prod, donc potentiellement écrits par un attaquant) sont insérées en TEXTE, jamais
//!   en HTML (voir `ui/app.js`).

use crate::api::auth;
use crate::state::Shared;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream::Stream;
use std::convert::Infallible;
use std::time::Duration;

const INDEX: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const APP_CSS: &str = include_str!("../ui/app.css");
// copie de brand/mark-dark.svg : le crate reste autonome (contexte de build nix et Docker)
const LOGO: &str = include_str!("../ui/logo.svg");

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn secure(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert("content-security-policy", HeaderValue::from_static(CSP));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    r
}

/// `GET /`
pub async fn index() -> Response {
    secure(([(header::CONTENT_TYPE, "text/html; charset=utf-8")], INDEX).into_response())
}

/// `GET /ui/{file}`
pub async fn asset(Path(file): Path<String>) -> Response {
    let (ct, body) = match file.as_str() {
        "app.js" => ("text/javascript; charset=utf-8", APP_JS),
        "app.css" => ("text/css; charset=utf-8", APP_CSS),
        "logo.svg" => ("image/svg+xml", LOGO),
        _ => return secure(StatusCode::NOT_FOUND.into_response()),
    };
    secure(([(header::CONTENT_TYPE, ct)], body).into_response())
}

/// `GET /api/v1/events` : événements en direct (Server-Sent Events), authentifiés par le jeton.
/// Le navigateur lit le flux avec `fetch` (EventSource ne sait pas envoyer d'en-tête).
pub async fn events(
    State(app): State<Shared>,
    h: HeaderMap,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, crate::api::ApiError> {
    let _p = auth(&app, &h)?;
    let rx = app.events.subscribe();
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let data = match rx.recv().await {
            Ok(v) => v.to_string(),
            // abonné trop lent : on le dit, l'UI recharge l'état complet
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => serde_json::json!({"type": "lagged", "missed": n}).to_string(),
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
        };
        Some((Ok(Event::default().data(data)), rx))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping")))
}

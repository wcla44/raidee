//! Capacité `k8s-ro` : API Kubernetes en **lecture**.
//!
//! Deux barrières : le RBAC du cluster (rôle `view`, appliqué par le serveur d'API) et, ici, une
//! liste fermée : GET uniquement, chemins `/api/v1…`, `/apis/…`, `/version`, sans segment
//! interdit, sans paramètre hors liste. Même si le compte de service avait trop de droits, ce code
//! ne pourrait ni lire un secret, ni ouvrir un shell (`exec`, `attach`), ni relayer (`proxy`,
//! `portforward`), ni écrire.

use crate::http::Getter;
use raidee_plugin_api::{K8sRo, ToolError};
use std::path::PathBuf;
use std::time::Duration;

/// Segments de chemin interdits, quel que soit le RBAC.
pub const DENY_SEGMENTS: &[&str] = &[
    "secrets",
    "exec",
    "attach",
    "portforward",
    "proxy",
    "ephemeralcontainers",
    "token",
    "tokenreviews",
    "subjectaccessreviews",
    "selfsubjectaccessreviews",
    "localsubjectaccessreviews",
    "selfsubjectrulesreviews",
    "certificatesigningrequests",
    "binding",
    "eviction",
];

/// Paramètres de requête autorisés.
pub const ALLOW_QUERY: &[&str] = &[
    "labelSelector",
    "fieldSelector",
    "limit",
    "continue",
    "tailLines",
    "sinceSeconds",
    "container",
    "previous",
    "timestamps",
    "limitBytes",
];

/// Le chemin et les paramètres sont-ils permis ?
pub fn check(path: &str, query: &[(&str, String)]) -> Result<(), ToolError> {
    let ok_prefix = path == "/version" || path == "/api" || path == "/apis" || path.starts_with("/api/v1") || path.starts_with("/apis/");
    if !ok_prefix || path.contains("..") || path.contains("//") || path.contains('?') || path.contains('%') {
        return Err(ToolError::Denied(format!("chemin d'API non autorisé : {path}")));
    }
    if let Some(s) = path.split('/').find(|s| DENY_SEGMENTS.contains(s)) {
        return Err(ToolError::Denied(format!("« {s} » est interdit en lecture seule (secrets, exec, proxy…)")));
    }
    for (k, v) in query {
        if !ALLOW_QUERY.contains(k) {
            return Err(ToolError::Denied(format!("paramètre non autorisé : {k} (watch interdit)")));
        }
        if v.len() > 1024 {
            return Err(ToolError::BadArg(format!("{k} trop long")));
        }
    }
    Ok(())
}

/// Client de l'API Kubernetes.
#[derive(Debug, Clone)]
pub struct K8sApi {
    /// URL du serveur d'API.
    pub server: String,
    /// Fichier du jeton (relu à chaque requête : les jetons projetés tournent).
    pub token_file: PathBuf,
    getter: Getter,
}

const SA: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

impl K8sApi {
    /// Configuration « dans le cluster » (compte de service du pod).
    pub fn in_cluster() -> Result<K8sApi, String> {
        let host =
            std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| "KUBERNETES_SERVICE_HOST absent : pas dans un pod ?".to_string())?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        K8sApi::new(&format!("https://{host}:{port}"), PathBuf::from(format!("{SA}/token")), PathBuf::from(format!("{SA}/ca.crt")))
    }

    /// Configuration explicite.
    pub fn new(server: &str, token_file: PathBuf, ca_file: PathBuf) -> Result<K8sApi, String> {
        Ok(K8sApi {
            server: server.trim_end_matches('/').to_string(),
            token_file,
            getter: Getter::new(Some(&ca_file), Duration::from_secs(30), 32 << 20)?,
        })
    }
}

impl K8sRo for K8sApi {
    fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Vec<u8>, ToolError> {
        check(path, query)?;
        let token =
            std::fs::read_to_string(&self.token_file).map_err(|e| ToolError::Target(format!("jeton du compte de service : {e}")))?;
        self.getter.get(&format!("{}{path}", self.server), query, Some(token.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::check;

    #[test]
    fn reads_are_allowed() {
        for p in [
            "/api/v1/namespaces/a/pods",
            "/api/v1/namespaces/a/pods/p/log",
            "/apis/apps/v1/deployments",
            "/apis/metrics.k8s.io/v1beta1/nodes",
            "/version",
            "/api/v1/nodes",
        ] {
            assert!(check(p, &[("labelSelector", "app=x".into())]).is_ok(), "{p}");
        }
    }

    #[test]
    fn dangerous_paths_are_denied() {
        for p in [
            "/api/v1/namespaces/a/secrets",
            "/api/v1/secrets",
            "/api/v1/namespaces/a/pods/p/exec",
            "/api/v1/namespaces/a/pods/p/attach",
            "/api/v1/namespaces/a/pods/p/portforward",
            "/api/v1/namespaces/a/services/s/proxy",
            "/api/v1/nodes/n/proxy/configz",
            "/api/v1/namespaces/a/serviceaccounts/sa/token",
            "/api/v1/namespaces/a/../secrets",
            "/api/v1/namespaces/a/%73ecrets",
            "/healthz",
            "/logs/",
            "/api/v1/namespaces/a/pods/p/ephemeralcontainers",
        ] {
            assert!(check(p, &[]).is_err(), "{p}");
        }
    }

    #[test]
    fn watch_and_unknown_params_are_denied() {
        assert!(check("/api/v1/pods", &[("watch", "true".into())]).is_err());
        assert!(check("/api/v1/pods", &[("dryRun", "All".into())]).is_err());
    }
}

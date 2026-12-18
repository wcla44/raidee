//! Lecture des secrets des capacités (jetons, mots de passe, DSN) : **par référence** (I3).
//!
//! Un secret n'est jamais écrit en clair dans `raidlet.toml` : la configuration désigne un
//! fichier (Secret Kubernetes monté, fichier `0600`…) ou une variable d'environnement. Il est relu
//! à chaque usage, ce qui suit la rotation d'un Secret monté sans redémarrer le raidlet.
//!
//! Ce que ce module empêche : qu'un message d'erreur contienne le secret. Les erreurs ne citent
//! que la référence (chemin, nom de variable), jamais le contenu.

use raidee_plugin_api::ToolError;
use std::path::PathBuf;

/// Taille maximale d'un fichier de secret : un secret n'est pas un fichier de données, et un
/// chemin mal configuré (un journal, `/dev/zero`) ne doit pas faire lire des gigaoctets.
const MAX_SECRET_BYTES: u64 = 64 << 10;

/// Une référence à un secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Secret {
    /// Contenu d'un fichier (espaces de début et de fin retirés).
    File(PathBuf),
    /// Valeur d'une variable d'environnement du raidlet.
    Env(String),
}

impl Secret {
    /// Depuis les deux champs de configuration `*_file` / `*_env` : au plus un des deux.
    pub fn from_fields(what: &str, file: Option<&PathBuf>, env: Option<&String>) -> Result<Option<Secret>, String> {
        match (file, env) {
            (Some(_), Some(_)) => Err(format!("{what} : un seul de *_file et *_env")),
            (Some(f), None) => Ok(Some(Secret::File(f.clone()))),
            (None, Some(e)) if e.is_empty() || !e.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => {
                Err(format!("{what} : nom de variable d'environnement invalide"))
            }
            (None, Some(e)) => Ok(Some(Secret::Env(e.clone()))),
            (None, None) => Ok(None),
        }
    }

    /// D'où vient le secret (pour les messages : jamais sa valeur).
    pub fn reference(&self) -> String {
        match self {
            Secret::File(p) => format!("fichier {}", p.display()),
            Secret::Env(v) => format!("variable {v}"),
        }
    }

    /// Lit le secret. Vide : erreur (un secret vide est une erreur de déploiement, pas un « sans
    /// authentification » implicite).
    pub fn read(&self) -> Result<String, ToolError> {
        let raw = match self {
            Secret::File(p) => {
                use std::io::Read;
                let f = std::fs::File::open(p).map_err(|e| ToolError::Target(format!("secret ({}) : {}", self.reference(), e.kind())))?;
                let mut s = String::new();
                f.take(MAX_SECRET_BYTES + 1)
                    .read_to_string(&mut s)
                    .map_err(|e| ToolError::Target(format!("secret ({}) : {}", self.reference(), e.kind())))?;
                if s.len() as u64 > MAX_SECRET_BYTES {
                    return Err(ToolError::Target(format!("secret ({}) : trop volumineux", self.reference())));
                }
                s
            }
            Secret::Env(v) => {
                std::env::var(v).map_err(|_| ToolError::Target(format!("secret ({}) : absente ou non UTF-8", self.reference())))?
            }
        };
        let s = raw.trim().to_string();
        if s.is_empty() {
            return Err(ToolError::Target(format!("secret ({}) : vide", self.reference())));
        }
        Ok(s)
    }
}

/// Retire toute occurrence de `secrets` d'un message (défense en profondeur : une bibliothèque
/// pourrait recopier une valeur dans son erreur).
pub fn scrub(msg: &str, secrets: &[&str]) -> String {
    let mut out = msg.to_string();
    for s in secrets.iter().filter(|s| s.len() >= 3) {
        out = out.replace(s, "[CAVIARDÉ]");
    }
    out
}

/// [`scrub`] appliqué au message d'une erreur d'outil.
pub fn scrub_error(e: ToolError, secrets: &[&str]) -> ToolError {
    match e {
        ToolError::Target(m) => ToolError::Target(scrub(&m, secrets)),
        ToolError::Denied(m) => ToolError::Denied(scrub(&m, secrets)),
        ToolError::BadArg(m) => ToolError::BadArg(scrub(&m, secrets)),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fichier_lu_et_erreurs_sans_contenu() {
        let dir = std::env::temp_dir().join(format!("raidee-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test");
        let f = dir.join("tok");
        std::fs::write(&f, "  s3cr3t-value\n").expect("test");
        assert_eq!(Secret::File(f.clone()).read().expect("test"), "s3cr3t-value");
        std::fs::write(&f, "\n").expect("test");
        let e = Secret::File(f.clone()).read().expect_err("erreur attendue").to_string();
        assert!(e.contains("vide"), "{e}");
        let e = Secret::File(dir.join("absent")).read().expect_err("erreur attendue").to_string();
        assert!(e.contains("absent") && !e.contains("s3cr3t"), "{e}");
        std::fs::remove_dir_all(&dir).expect("test");
    }

    #[test]
    fn fichier_trop_gros_refuse() {
        let dir = std::env::temp_dir().join(format!("raidee-secret-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test");
        let f = dir.join("big");
        std::fs::write(&f, vec![b'a'; (MAX_SECRET_BYTES + 10) as usize]).expect("test");
        assert!(Secret::File(f).read().is_err());
        std::fs::remove_dir_all(&dir).expect("test");
    }

    #[test]
    fn champs_exclusifs_et_nom_de_variable_valide() {
        let f = PathBuf::from("/x");
        let e = "PG_DSN".to_string();
        assert!(Secret::from_fields("t", Some(&f), Some(&e)).is_err());
        assert_eq!(Secret::from_fields("t", None, Some(&e)).expect("test"), Some(Secret::Env(e.clone())));
        assert!(Secret::from_fields("t", None, Some(&"A=B".to_string())).is_err());
        assert_eq!(Secret::from_fields("t", None, None).expect("test"), None);
    }

    #[test]
    fn scrub_retire_les_valeurs() {
        assert_eq!(scrub("échec pour hunter22 sur db", &["hunter22"]), "échec pour [CAVIARDÉ] sur db");
    }
}

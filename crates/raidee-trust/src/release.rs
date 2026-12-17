//! Releases signées : manifeste, vérification, remplacement d'un binaire (ADR 0016).
//!
//! **Code de sécurité.** Une mise à jour remplace un binaire qui tourne avec des droits (lecture de
//! tout l'hôte pour le raidlet, root pour `raidee-executor`). Ce module empêche :
//! - d'installer un binaire non signé par la **clé de release** — une clé DISTINCTE de celle du
//!   serveur, détenue hors de la prod : un serveur compromis ne peut pas pousser de binaire ;
//! - d'installer un fichier dont le contenu ne correspond pas au manifeste (sha256, taille) ;
//! - de revenir à une version plus ancienne (rejeu d'un vieux manifeste signé) ;
//! - de remplacer un binaire par un fichier qui ne s'exécute pas ou n'annonce pas la version
//!   attendue (contrôle `--version` avant l'échange, puis échange atomique par `rename`).

use crate::{Keypair, TrustError, sha256_hex, verify};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const D_RELEASE: &[u8] = b"raidee-release-v1\n";

/// Un fichier d'une release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// SHA-256 (hex).
    pub sha256: String,
    /// Taille en octets.
    pub size: u64,
}

/// Manifeste d'une release, signé par la clé de release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Version (`MAJEUR.MINEUR.CORRECTIF`).
    pub version: String,
    /// Date de création (secondes Unix).
    pub created: u64,
    /// Fichiers : nom (`<composant>-<arch>-linux`) → empreinte.
    pub artifacts: BTreeMap<String, Artifact>,
    /// Signature (base64) de la clé de release sur les champs précédents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

fn manifest_bytes(m: &Manifest) -> Vec<u8> {
    let mut c = m.clone();
    c.signature = None;
    serde_json::to_vec(&c).unwrap_or_default()
}

/// Signe un manifeste (poste du développeur, clé de release).
pub fn sign_manifest(key: &Keypair, m: &mut Manifest) {
    m.signature = None;
    m.signature = Some(key.sign(D_RELEASE, &manifest_bytes(m)));
}

/// Vérifie la signature d'un manifeste avec la clé de release épinglée, et sa version.
pub fn verify_manifest(release_pub_b64: &str, m: &Manifest) -> Result<(), TrustError> {
    let sig = m.signature.as_deref().ok_or(TrustError::BadSignature)?;
    verify(release_pub_b64, D_RELEASE, &manifest_bytes(m), sig)?;
    parse_version(&m.version).ok_or_else(|| TrustError::Encoding(format!("version illisible : {}", m.version)))?;
    Ok(())
}

/// `MAJEUR.MINEUR.CORRECTIF` → triplet comparable.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.trim().trim_start_matches('v').split('.').map(|x| x.parse::<u64>().ok());
    let r = (it.next()??, it.next()??, it.next()??);
    if it.next().is_some() { None } else { Some(r) }
}

/// `available` est-elle strictement plus récente que `current` ? (illisible : non)
pub fn is_newer(available: &str, current: &str) -> bool {
    matches!((parse_version(available), parse_version(current)), (Some(a), Some(c)) if a > c)
}

/// Nom d'artefact d'un composant pour l'architecture courante (`raidlet-x86_64-linux`).
pub fn artifact_name(component: &str) -> String {
    format!("{component}-{}-linux", std::env::consts::ARCH)
}

/// Contrôle un fichier téléchargé contre son entrée du manifeste (déjà vérifié).
pub fn check_artifact(m: &Manifest, name: &str, bytes: &[u8]) -> Result<(), String> {
    let a = m.artifacts.get(name).ok_or_else(|| format!("la release {} ne contient pas {name}", m.version))?;
    if bytes.len() as u64 != a.size || sha256_hex(bytes) != a.sha256 {
        return Err(format!("{name} : contenu différent du manifeste signé (sha256/taille)"));
    }
    Ok(())
}

/// Remplace `target` par `bytes` (déjà contrôlés par `check_artifact`), atomiquement :
/// fichier voisin, exécutable, contrôle `--version` = `version`, puis `rename`. L'ancien binaire
/// est gardé à côté (`<nom>.previous`) pour un retour arrière manuel.
pub fn replace_binary(target: &Path, bytes: &[u8], version: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let dir = target.parent().ok_or("chemin du binaire sans dossier")?;
    let name = target.file_name().and_then(|n| n.to_str()).ok_or("nom de binaire illisible")?;
    let staged = dir.join(format!(".{name}.upgrade"));
    let e = |x: std::io::Error| format!("{} : {x}", staged.display());
    {
        let mut f = std::fs::File::create(&staged).map_err(e)?;
        f.write_all(bytes).map_err(e)?;
        f.sync_all().map_err(e)?;
    }
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).map_err(e)?;
    // le nouveau binaire doit s'exécuter ici et annoncer la version signée
    let out = std::process::Command::new(&staged).arg("--version").output();
    let reported = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    if !reported.split_whitespace().any(|w| w == version) {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("le nouveau binaire n'annonce pas la version {version} (« {} ») : rien n'a été remplacé", reported.trim()));
    }
    if target.exists() {
        let _ = std::fs::copy(target, dir.join(format!("{name}.previous")));
    }
    std::fs::rename(&staged, target).map_err(|x| format!("{} : {x}", target.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(key: &Keypair, version: &str, bin: &[u8]) -> Manifest {
        let mut m = Manifest { version: version.into(), created: 1, artifacts: BTreeMap::new(), signature: None };
        m.artifacts.insert("raidlet-x86_64-linux".into(), Artifact { sha256: sha256_hex(bin), size: bin.len() as u64 });
        sign_manifest(key, &mut m);
        m
    }

    #[test]
    fn versions() {
        assert!(is_newer("0.2.0", "0.1.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("0.1.0", "0.2.0"), "pas de retour en arrière");
        assert!(!is_newer("0.3", "0.2.0"), "version illisible : refus");
        assert!(!is_newer("0.3.0-evil", "0.2.0"));
    }

    #[test]
    fn manifest_attack_cases() {
        let release = Keypair::generate();
        let server = Keypair::generate();
        let m = manifest(&release, "0.2.0", b"binaire");
        assert!(verify_manifest(&release.public_b64(), &m).is_ok());
        // signé par une autre clé (le serveur, par exemple) : refusé
        assert!(verify_manifest(&release.public_b64(), &manifest(&server, "0.2.0", b"binaire")).is_err());
        // manifeste modifié après signature (version ou empreinte) : refusé
        let mut t = m.clone();
        t.version = "9.9.9".into();
        assert!(verify_manifest(&release.public_b64(), &t).is_err());
        let mut t = m.clone();
        if let Some(a) = t.artifacts.get_mut("raidlet-x86_64-linux") {
            a.sha256 = sha256_hex(b"autre");
        }
        assert!(verify_manifest(&release.public_b64(), &t).is_err());
        // non signé : refusé
        let mut t = m.clone();
        t.signature = None;
        assert!(verify_manifest(&release.public_b64(), &t).is_err());
        // contenu substitué : refusé
        assert!(check_artifact(&m, "raidlet-x86_64-linux", b"binaire").is_ok());
        assert!(check_artifact(&m, "raidlet-x86_64-linux", b"binairf").is_err());
        assert!(check_artifact(&m, "raidee-executor-x86_64-linux", b"binaire").is_err());
    }

    #[test]
    fn replace_refuses_a_binary_that_does_not_report_the_version() {
        let dir = std::env::temp_dir().join(format!("raidee-release-test-{}", crate::random_b64(6)));
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("outil");
        std::fs::write(&target, b"#!/bin/sh\necho outil 0.1.0\n").expect("write");
        // le « nouveau » binaire annonce 0.1.0, pas 0.2.0 : l'ancien reste en place
        assert!(replace_binary(&target, b"#!/bin/sh\necho outil 0.1.0\n", "0.2.0").is_err());
        assert_eq!(std::fs::read(&target).expect("read"), b"#!/bin/sh\necho outil 0.1.0\n");
        // le bon : remplacé, l'ancien gardé en .previous
        replace_binary(&target, b"#!/bin/sh\necho outil 0.2.0\n", "0.2.0").expect("replace");
        assert_eq!(std::fs::read(&target).expect("read"), b"#!/bin/sh\necho outil 0.2.0\n");
        assert!(dir.join("outil.previous").exists());
    }
}

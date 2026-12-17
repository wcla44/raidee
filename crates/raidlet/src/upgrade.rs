//! `raidlet upgrade` : mise à jour du raidlet (et de `raidee-executor` s'il est installé) depuis son
//! serveur (ADR 0016). Commande d'ADMINISTRATION, lancée par un humain en root comme `install` ;
//! le démon, lui, n'écrit jamais rien.
//!
//! Sécurité : le manifeste vient du serveur (TLS épinglé), mais n'est cru que s'il est signé par
//! la clé de RELEASE épinglée dans la configuration locale (`[raidlet] release_key`), distincte de
//! la clé du serveur. Un serveur compromis ne peut donc pas installer de binaire.

use crate::config::Config;
use raidee_trust::release::{Manifest, artifact_name, check_artifact, is_newer, replace_binary, verify_manifest};
use std::path::{Path, PathBuf};

fn client(cfg: &Config) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .use_preconfigured_tls(raidee_trust::tls::pinned_client_config(&cfg.raidlet.server_cert_fp))
        .timeout(std::time::Duration::from_secs(300))
        .user_agent(concat!("raidlet/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

fn get(c: &reqwest::blocking::Client, cfg: &Config, file: &str) -> Result<Vec<u8>, String> {
    let url = format!("{}/updates/{file}", cfg.raidlet.server_url.trim_end_matches('/'));
    let r = c.get(&url).send().map_err(|e| format!("{url} : {e}"))?;
    if !r.status().is_success() {
        return Err(format!("{url} : HTTP {}", r.status()));
    }
    r.bytes().map(|b| b.to_vec()).map_err(|e| e.to_string())
}

/// Version annoncée par un binaire installé (`<bin> --version`).
fn installed_version(bin: &Path) -> Option<String> {
    let o = std::process::Command::new(bin).arg("--version").output().ok()?;
    String::from_utf8_lossy(&o.stdout).split_whitespace().last().map(str::to_string)
}

/// Vérifie (et applique si `!check`) la release publiée sur le serveur.
pub fn upgrade(cfg: &Config, native_bin: &Path, check: bool, yes: bool, restart: bool) -> Result<bool, String> {
    let key = cfg
        .raidlet
        .release_key
        .clone()
        .ok_or("aucune clé de release épinglée ([raidlet] release_key dans la configuration) : mise à jour refusée")?;
    let c = client(cfg)?;
    let m: Manifest = serde_json::from_slice(&get(&c, cfg, "manifest.json")?).map_err(|e| format!("manifeste illisible : {e}"))?;
    verify_manifest(&key, &m).map_err(|_| "manifeste NON signé par la clé de release épinglée : refus".to_string())?;
    // (composant, binaire à remplacer, version installée, service à redémarrer)
    let mut todo: Vec<(&str, PathBuf, String, &str)> = Vec::new();
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let cur = env!("CARGO_PKG_VERSION").to_string();
    for (comp, bin, v, unit) in [
        ("raidlet", me, Some(cur), "raidlet.service"),
        ("raidee-executor", native_bin.to_path_buf(), installed_version(native_bin), "raidee-executor.service"),
    ] {
        let Some(v) = v else { continue }; // composant non installé
        if is_newer(&m.version, &v) {
            println!("↑ {comp} {v} → {}", m.version);
            todo.push((comp, bin, v, unit));
        } else {
            println!("✓ {comp} {v} à jour (release publiée : {})", m.version);
        }
    }
    if check || todo.is_empty() {
        return Ok(!todo.is_empty());
    }
    if !yes && !confirm(&format!("Installer la release {} ({} composant(s)) et redémarrer ?", m.version, todo.len())) {
        return Err("annulé".into());
    }
    // tout télécharger et vérifier AVANT de remplacer quoi que ce soit
    let mut files = Vec::new();
    for (comp, bin, _, unit) in &todo {
        let name = artifact_name(comp);
        let b = get(&c, cfg, &name)?;
        check_artifact(&m, &name, &b)?;
        files.push((bin.clone(), b, *unit));
    }
    // l'exécuteur privilégié d'abord : le raidlet redémarre en dernier
    files.sort_by_key(|(_, _, u)| *u == "raidlet.service");
    for (bin, b, unit) in files {
        replace_binary(&bin, &b, &m.version)?;
        println!("✓ {} remplacé (ancien : {}.previous)", bin.display(), bin.display());
        if restart {
            let ok = std::process::Command::new("systemctl").args(["restart", unit]).status().is_ok_and(|s| s.success());
            println!("{}", if ok { format!("✓ {unit} redémarré") } else { format!("! redémarrez {unit} vous-même") });
        }
    }
    Ok(true)
}

fn confirm(q: &str) -> bool {
    use std::io::BufRead;
    eprint!("{q} Tapez « oui » : ");
    let mut l = String::new();
    std::io::stdin().lock().read_line(&mut l).is_ok() && l.trim() == "oui"
}

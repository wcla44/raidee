//! Exécution native **à argv fixe** pour les capacités (journalctl, systemctl).
//!
//! Jamais de shell, environnement vidé, entrée fermée, délai et taille de sortie plafonnés.
//! L'argv est construit par la capacité depuis une requête déjà validée : rien ne vient tel quel
//! de l'agent IA.

use raidee_plugin_api::ToolError;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Lance `binary argv…` et renvoie sa sortie standard.
pub fn run_fixed(binary: &str, argv: &[String], timeout: Duration, max_out: usize) -> Result<String, ToolError> {
    let mut child = Command::new(binary)
        .args(argv)
        .env_clear()
        .env("LANG", "C.UTF-8")
        .env("SYSTEMD_PAGER", "")
        .env("SYSTEMD_COLORS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ToolError::Target(format!("{binary} indisponible : {e}")))?;
    let mut out = child.stdout.take().ok_or_else(|| ToolError::Target("pas de sortie".into()))?;
    let mut err = child.stderr.take().ok_or_else(|| ToolError::Target("pas de sortie".into()))?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut out).take(max_out as u64).read_to_end(&mut buf);
        buf
    });
    let ereader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut err).take(64 << 10).read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ToolError::Target(format!("{binary} : délai dépassé")));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(ToolError::Target(e.to_string())),
        }
    };
    let buf = reader.join().map_err(|_| ToolError::Target("lecture interrompue".into()))?;
    let ebuf = ereader.join().unwrap_or_default();
    if !status.success() && buf.is_empty() {
        return Err(ToolError::Target(format!("{binary} : {}", String::from_utf8_lossy(&ebuf).trim())));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

//! Capacité `journal` : lecture du journal systemd.
//!
//! Lance `journalctl` avec un **argv fixe construit ici** à partir d'une requête déjà validée :
//! jamais de shell, jamais d'argument venant tel quel de l'agent IA, environnement vidé.
//! Les options mutantes de journalctl (`--vacuum-*`, `--rotate`, `--flush`, `--sync`,
//! `--relinquish-var`, `--setup-keys`) ne peuvent donc pas être produites.

use raidee_plugin_api::{Journal, JournalQuery, ToolError};
use std::time::Duration;

/// Implémentation de `journal` par `journalctl`.
#[derive(Debug, Clone)]
pub struct Journalctl {
    /// Chemin du binaire.
    pub binary: String,
    /// Nombre maximal d'entrées, quel que soit la demande.
    pub max_entries: u32,
    /// Délai maximal.
    pub timeout: Duration,
}

impl Default for Journalctl {
    fn default() -> Self {
        Journalctl { binary: "/usr/bin/journalctl".into(), max_entries: 10_000, timeout: Duration::from_secs(20) }
    }
}

fn unit_ok(u: &str) -> bool {
    !u.is_empty() && u.len() <= 128 && !u.starts_with('-') && u.chars().all(|c| c.is_ascii_alphanumeric() || "@._:-".contains(c))
}

impl Journalctl {
    /// L'argv exact qui sera exécuté (testé).
    pub fn argv(&self, q: &JournalQuery) -> Result<Vec<String>, ToolError> {
        let mut a = vec!["--no-pager".to_string(), "--quiet".into(), "-o".into(), "json".into()];
        let n = q.limit.clamp(1, self.max_entries);
        a.push("-n".into());
        a.push(n.to_string());
        if let Some(s) = q.since {
            a.push(format!("--since=@{s}"));
        }
        if let Some(p) = q.priority {
            if p > 7 {
                return Err(ToolError::BadArg("priorité 0..7".into()));
            }
            a.push(format!("--priority={p}"));
        }
        for u in &q.units {
            if !unit_ok(u) {
                return Err(ToolError::BadArg(format!("unité invalide : {u}")));
            }
            a.push(format!("--unit={u}"));
        }
        Ok(a)
    }
}

impl Journal for Journalctl {
    fn query(&self, q: &JournalQuery) -> Result<Vec<String>, ToolError> {
        let out = crate::exec::run_fixed(&self.binary, &self.argv(q)?, self.timeout, 64 << 20)?;
        Ok(out.lines().map(str::to_string).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_is_fixed_and_bounded() {
        let j = Journalctl::default();
        let a = j
            .argv(&JournalQuery { units: vec!["nginx.service".into()], since: Some(10), priority: Some(3), limit: 1_000_000 })
            .expect("argv");
        assert_eq!(a, vec!["--no-pager", "--quiet", "-o", "json", "-n", "10000", "--since=@10", "--priority=3", "--unit=nginx.service"]);
    }

    #[test]
    fn option_injection_through_unit_is_refused() {
        let j = Journalctl::default();
        for evil in ["--vacuum-size=1", "-x", "a b", "x;rm", "--rotate"] {
            assert!(j.argv(&JournalQuery { units: vec![evil.into()], ..Default::default() }).is_err(), "{evil}");
        }
    }
}

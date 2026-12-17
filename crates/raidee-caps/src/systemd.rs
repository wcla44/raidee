//! Capacité `systemd` : état des unités, en lecture.
//!
//! Seules deux sous-commandes de `systemctl` peuvent être produites : `list-units` et `show`,
//! avec un argv fixe construit ici. `start`, `stop`, `restart`, `kill`, `daemon-reload`,
//! `set-property`… ne peuvent pas l'être : aucun chemin de code ne les écrit.

use crate::exec::run_fixed;
use raidee_plugin_api::{ToolError, UnitRow, Units};
use std::time::Duration;

/// Propriétés exposées par `show` (liste fermée).
pub const PROPS: &[&str] = &[
    "Id",
    "Description",
    "LoadState",
    "ActiveState",
    "SubState",
    "Result",
    "UnitFileState",
    "MainPID",
    "ExecMainStatus",
    "ExecMainCode",
    "NRestarts",
    "ActiveEnterTimestamp",
    "InactiveEnterTimestamp",
    "StateChangeTimestamp",
    "MemoryCurrent",
    "CPUUsageNSec",
    "TasksCurrent",
    "FragmentPath",
    "Restart",
    "User",
    "After",
    "Requires",
];

const KINDS: &[&str] = &["service", "timer", "socket", "mount", "target", "path", "all"];

/// Implémentation par `systemctl`.
#[derive(Debug, Clone)]
pub struct Systemctl {
    /// Chemin du binaire.
    pub binary: String,
}

impl Default for Systemctl {
    fn default() -> Self {
        Systemctl { binary: "/usr/bin/systemctl".into() }
    }
}

/// Nom d'unité valide (pas d'option, pas d'espace, pas de joker).
pub fn unit_ok(u: &str) -> bool {
    !u.is_empty() && u.len() <= 256 && !u.starts_with('-') && u.chars().all(|c| c.is_ascii_alphanumeric() || "@._:-\\".contains(c))
}

impl Systemctl {
    /// argv de `list` (testé).
    pub fn list_argv(kind: &str, failed_only: bool) -> Result<Vec<String>, ToolError> {
        if !KINDS.contains(&kind) {
            return Err(ToolError::BadArg(format!("type : {}", KINDS.join(", "))));
        }
        let mut a: Vec<String> =
            ["list-units", "--all", "--plain", "--no-legend", "--no-pager", "--full"].iter().map(|s| s.to_string()).collect();
        if kind != "all" {
            a.push(format!("--type={kind}"));
        }
        if failed_only {
            a.push("--state=failed".into());
        }
        Ok(a)
    }
    /// argv de `show` (testé).
    pub fn show_argv(unit: &str) -> Result<Vec<String>, ToolError> {
        if !unit_ok(unit) {
            return Err(ToolError::BadArg(format!("unité invalide : {unit}")));
        }
        Ok(vec!["show".into(), "--no-pager".into(), format!("--property={}", PROPS.join(",")), "--".into(), unit.into()])
    }
}

impl Units for Systemctl {
    fn list(&self, kind: &str, failed_only: bool) -> Result<Vec<UnitRow>, ToolError> {
        let out = run_fixed(&self.binary, &Self::list_argv(kind, failed_only)?, Duration::from_secs(15), 4 << 20)?;
        Ok(out
            .lines()
            .filter_map(|l| {
                let l = l.trim_start_matches(['●', '*', ' ']);
                let mut it = l.split_whitespace();
                let name = it.next()?.to_string();
                let load = it.next()?.to_string();
                let active = it.next()?.to_string();
                let sub = it.next()?.to_string();
                let description = it.collect::<Vec<_>>().join(" ");
                Some(UnitRow { name, load, active, sub, description })
            })
            .collect())
    }

    fn show(&self, unit: &str) -> Result<Vec<(String, String)>, ToolError> {
        let out = run_fixed(&self.binary, &Self::show_argv(unit)?, Duration::from_secs(10), 1 << 20)?;
        Ok(out.lines().filter_map(|l| l.split_once('=').map(|(k, v)| (k.to_string(), v.to_string()))).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_read_subcommands_can_be_built() {
        assert_eq!(Systemctl::list_argv("service", true).expect("argv")[0], "list-units");
        assert_eq!(Systemctl::show_argv("nginx.service").expect("argv")[0], "show");
        assert!(Systemctl::list_argv("stop", false).is_err());
    }

    #[test]
    fn unit_names_cannot_inject_options_or_commands() {
        for evil in ["--now", "-x", "a b", "x;reboot", "*", "nginx.service stop"] {
            assert!(Systemctl::show_argv(evil).is_err(), "{evil}");
        }
        // le `--` protège même un nom inattendu
        assert_eq!(Systemctl::show_argv("a.service").expect("argv")[3], "--");
    }
}

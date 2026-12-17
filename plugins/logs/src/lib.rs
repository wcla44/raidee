//! Plugin `logs` : lecture des journaux de la cible (journal systemd, fichiers de log).
//!
//! N'utilise que les capacités `journal` et `vfs` : aucune I/O directe (voir `plugins/clippy.toml`).

use raidee_plugin_api::{
    ArgKind, ArgSpec, CapSet, Effect, Invocation, JournalQuery, Output, OutputKind, Plugin, Tool, ToolError, ToolSpec, parse_duration,
};
use std::time::Duration;

/// Le plugin.
pub struct Logs;

impl Plugin for Logs {
    fn name(&self) -> &'static str {
        "logs"
    }
    fn tools(&self) -> Vec<Box<dyn Tool>> {
        vec![Box::new(Journal)]
    }
}

/// `logs` : entrées du journal systemd, filtrées par unité, ancienneté et priorité.
pub struct Journal;

static JOURNAL_SPEC: ToolSpec = ToolSpec {
    name: "logs",
    summary: "entrées du journal systemd (lecture seule)",
    args: &[
        ArgSpec {
            short: None,
            name: "unit",
            kind: ArgKind::Str { pattern: r"[A-Za-z0-9@._:-]{1,128}" },
            required: false,
            help: "unité systemd (répétable)",
        },
        ArgSpec {
            short: None,
            name: "since",
            kind: ArgKind::Duration { max: Duration::from_secs(7 * 86400) },
            required: false,
            help: "ancienneté maximale, ex. 1h",
        },
        ArgSpec {
            short: None,
            name: "priority",
            kind: ArgKind::Enum(&["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]),
            required: false,
            help: "priorité maximale",
        },
        ArgSpec {
            short: None,
            name: "lines",
            kind: ArgKind::Int { min: 1, max: 100_000 },
            required: false,
            help: "nombre maximal d'entrées (défaut 1000)",
        },
        ArgSpec { short: None, name: "json", kind: ArgKind::Flag, required: false, help: "une entrée JSON brute par ligne (pour jq)" },
    ],
    caps: &["journal"],
    effect: Effect::Read,
    output: OutputKind::JsonLines,
};

impl Tool for Journal {
    fn spec(&self) -> &ToolSpec {
        &JOURNAL_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let journal = caps.journal()?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let since = inv.get("since").and_then(parse_duration).map(|d| now.saturating_sub(d.as_secs()));
        let priority = inv
            .get("priority")
            .and_then(|p| ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"].iter().position(|x| *x == p))
            .map(|i| i as u8);
        let limit = inv.get("lines").and_then(|n| n.parse().ok()).unwrap_or(1000);
        let units = inv.all("unit").into_iter().map(str::to_string).collect();
        let entries = journal.query(&JournalQuery { units, since, priority, limit })?;
        if inv.flag("json") {
            return Ok(Output::text(entries.join("\n") + "\n"));
        }
        let mut out = String::new();
        for e in entries {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&e) else { continue };
            let ts = v["__REALTIME_TIMESTAMP"].as_str().and_then(|t| t.parse::<u64>().ok()).map(|us| us / 1_000_000).unwrap_or(0);
            let unit = v["_SYSTEMD_UNIT"].as_str().or(v["SYSLOG_IDENTIFIER"].as_str()).unwrap_or("-");
            let msg = match &v["MESSAGE"] {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Array(b) => {
                    String::from_utf8_lossy(&b.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect::<Vec<u8>>()).into_owned()
                }
                _ => String::new(),
            };
            out.push_str(&format!("{} {unit}: {msg}\n", iso(ts)));
        }
        Ok(Output::text(out))
    }
}

/// Secondes Unix → `AAAA-MM-JJTHH:MM:SSZ` (UTC), sans dépendance.
fn iso(t: u64) -> String {
    let (days, rem) = (t / 86400, t % 86400);
    let (h, m, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // algorithme de Howard Hinnant (civil_from_days)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    #[test]
    fn iso_dates() {
        assert_eq!(super::iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(super::iso(1_797_426_332), "2026-12-16T13:05:32Z");
    }
}

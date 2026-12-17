//! Plugin `net` : sondes réseau bornées (dns, tcp, tls) et `http-get`.
//!
//! Construit sur les capacités `net-probe` et `http`, qui appliquent la liste de destinations
//! autorisées de la cible. Effet `Probe` : émet du trafic, ne modifie rien.

use raidee_plugin_api::{ArgKind, ArgSpec, CapSet, Effect, Invocation, Output, OutputKind, Plugin, Tool, ToolError, ToolSpec};
use std::time::Duration;

/// Le plugin.
pub struct Net;

impl Plugin for Net {
    fn name(&self) -> &'static str {
        "net"
    }
    fn tools(&self) -> Vec<Box<dyn Tool>> {
        vec![Box::new(Probe)]
    }
}

/// `probe` : `probe dns <nom>`, `probe tcp <hôte> <port>`, `probe tls <hôte> <port>`.
pub struct Probe;

static PROBE_SPEC: ToolSpec = ToolSpec {
    name: "probe",
    summary: "sondes dns / tcp / tls vers des destinations autorisées",
    args: &[
        ArgSpec { short: None, name: "kind", kind: ArgKind::Enum(&["dns", "tcp", "tls"]), required: true, help: "type de sonde" },
        ArgSpec {
            short: None,
            name: "host",
            kind: ArgKind::Str { pattern: r"[A-Za-z0-9.:-]{1,253}" },
            required: true,
            help: "hôte ou nom",
        },
        ArgSpec { short: None, name: "port", kind: ArgKind::Int { min: 1, max: 65535 }, required: false, help: "port (tcp, tls)" },
    ],
    caps: &["net-probe"],
    effect: Effect::Probe,
    output: OutputKind::Text,
};

impl Tool for Probe {
    fn spec(&self) -> &ToolSpec {
        &PROBE_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let net = caps.net()?;
        let host = inv.get("host").unwrap_or_default();
        match inv.get("kind").unwrap_or_default() {
            "dns" => Ok(Output::text(net.dns(host, "A")?.join("\n") + "\n")),
            "tcp" => {
                let port: u16 =
                    inv.get("port").and_then(|p| p.parse().ok()).ok_or_else(|| ToolError::BadArg("port requis pour tcp".into()))?;
                let d = net.tcp(host, port, Duration::from_secs(5))?;
                Ok(Output::text(format!("{host}:{port} ouvert ({:.1} ms)\n", d.as_secs_f64() * 1000.0)))
            }
            "tls" => {
                let port: u16 = inv.get("port").and_then(|p| p.parse().ok()).unwrap_or(443);
                Ok(Output::text(net.tls(host, port, None)? + "\n"))
            }
            k => Err(ToolError::BadArg(format!("sonde inconnue : {k}"))),
        }
    }
}

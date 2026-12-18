//! `hello` : exemple de plugin hors arbre (ADR 0024).
//!
//! Quatre outils, pour montrer les trois cas :
//! - `hello-greet` : sans capacité (calcul pur) ;
//! - `hello-os` : `vfs` (lit `/etc/os-release` à travers la politique de la cible) ;
//! - `hello-tcp` : `net-probe` (connexion TCP vers une destination autorisée) ;
//! - `hello-http-status` : `http` (GET vers une URL autorisée).
//!
//! Le module n'a aucune E/S propre : `std::fs` ou `std::net` n'existent pas sur
//! `wasm32-unknown-unknown`, et l'hôte refuserait tout import autre que les siens.

use raidee_plugin_guest::{Arg, Effect, Error, Invocation, Manifest, Output, Plugin, Result, ToolDef, caps, export_plugin};

struct Hello;

impl Plugin for Hello {
    fn manifest() -> Manifest {
        Manifest::new("hello", env!("CARGO_PKG_VERSION"))
            .tool(
                ToolDef::new("hello-greet", "Greets someone (pure computation, no capability)", Effect::Read)
                    .arg(Arg::str("name", "[a-z][a-z0-9-]{0,31}").required().help("who to greet")),
            )
            .tool(ToolDef::new("hello-os", "Target distribution, from /etc/os-release", Effect::Read).cap("vfs"))
            .tool(
                ToolDef::new("hello-tcp", "Is a TCP port open? (allowed destinations only)", Effect::Probe)
                    .cap("net-probe")
                    .arg(Arg::str("host", "[A-Za-z0-9.-]{1,253}").required().help("host name or IP address"))
                    .arg(Arg::int("port", 1, 65535).required().help("TCP port")),
            )
            .tool(
                ToolDef::new("hello-http-status", "HTTP status of an allowed URL", Effect::Probe)
                    .cap("http")
                    .arg(Arg::str("url", "https?://[A-Za-z0-9.:/_-]{1,200}").required().help("URL")),
            )
    }

    fn run(inv: &Invocation) -> Result<Output> {
        match inv.tool.as_str() {
            "hello-greet" => Ok(Output::text(format!("hello, {}! (from a WASM plugin)\n", inv.get("name").unwrap_or("world")))),
            "hello-os" => {
                let text = caps::vfs_read("/etc/os-release", 64 << 10)?;
                let pretty = text
                    .lines()
                    .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                    .map(|v| v.trim_matches('"').to_string())
                    .unwrap_or_else(|| "unknown".into());
                Ok(Output::text(format!("{pretty}\n")))
            }
            "hello-tcp" => {
                let host = inv.get("host").ok_or_else(|| Error::BadArg("host".into()))?;
                let port: u16 = inv.get("port").and_then(|p| p.parse().ok()).ok_or_else(|| Error::BadArg("port".into()))?;
                let ms = caps::tcp(host, port, 3000)?;
                Ok(Output::text(format!("{host}:{port} open ({ms:.1} ms)\n")))
            }
            "hello-http-status" => {
                let url = inv.get("url").ok_or_else(|| Error::BadArg("url".into()))?;
                let (status, _) = caps::http_get(url, 4096)?;
                Ok(Output::text(format!("{status}\n")))
            }
            other => Err(Error::BadArg(format!("unknown tool: {other}"))),
        }
    }
}

export_plugin!(Hello);

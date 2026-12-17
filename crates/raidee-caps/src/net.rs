//! Capacité `net-probe` : sondes réseau bornées vers des destinations autorisées.
//!
//! - `dns` : résolution par le résolveur du système ;
//! - `tcp` : ouverture puis fermeture immédiate d'une connexion (aucun octet envoyé).
//!
//! Liste d'autorisation, par cible : `dns`, `*:*`, `<cidr>:<port|*>`, `<hôte ou *.domaine>:<port|*>`.
//! La destination est résolue **avant** la décision, et chaque adresse résolue doit être autorisée
//! (un nom autorisé ne peut pas pointer en douce vers une adresse interdite).

use raidee_plugin_api::{NetProbe, ToolError};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Une règle de la liste d'autorisation.
#[derive(Debug, Clone, PartialEq)]
pub enum Allow {
    /// Résolutions DNS.
    Dns,
    /// Réseau CIDR et port (None = tous).
    Cidr(IpAddr, u8, Option<u16>),
    /// Nom d'hôte (`*.exemple` autorisé) et port.
    Host(String, Option<u16>),
}

impl Allow {
    /// Analyse une règle textuelle.
    pub fn parse(s: &str) -> Result<Allow, String> {
        let s = s.trim();
        if s == "dns" {
            return Ok(Allow::Dns);
        }
        let (host, port) = s.rsplit_once(':').ok_or_else(|| format!("règle sans port : {s}"))?;
        let port = if port == "*" { None } else { Some(port.parse::<u16>().map_err(|_| format!("port invalide : {s}"))?) };
        if host == "*" {
            return Ok(Allow::Cidr(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0, port));
        }
        if let Some((ip, len)) = host.split_once('/') {
            let ip: IpAddr = ip.parse().map_err(|_| format!("adresse invalide : {s}"))?;
            let len: u8 = len.parse().map_err(|_| format!("préfixe invalide : {s}"))?;
            return Ok(Allow::Cidr(ip, len, port));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Allow::Cidr(ip, if ip.is_ipv4() { 32 } else { 128 }, port));
        }
        Ok(Allow::Host(host.to_ascii_lowercase(), port))
    }
}

fn in_cidr(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if len == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if len == 0 {
                return true;
            }
            let mask = u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        // « * » (0.0.0.0/0) couvre aussi l'IPv6
        (IpAddr::V6(_), IpAddr::V4(b)) => len == 0 && b.is_unspecified(),
        _ => false,
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(dom) => host.ends_with(&format!(".{dom}")),
        None => pattern == host,
    }
}

/// Implémentation de `net-probe`.
#[derive(Debug, Clone)]
pub struct Prober {
    /// Liste d'autorisation.
    pub allow: Vec<Allow>,
}

impl Prober {
    /// Le couple (nom demandé, adresse résolue, port) est-il autorisé ?
    pub fn allowed(&self, name: &str, ip: IpAddr, port: u16) -> bool {
        let name = name.to_ascii_lowercase();
        self.allow.iter().any(|a| match a {
            Allow::Dns => false,
            Allow::Cidr(net, len, p) => p.is_none_or(|p| p == port) && in_cidr(ip, *net, *len),
            Allow::Host(h, p) => p.is_none_or(|p| p == port) && host_matches(h, &name),
        })
    }
}

fn host_ok(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))
}

impl NetProbe for Prober {
    fn dns(&self, name: &str, _rtype: &str) -> Result<Vec<String>, ToolError> {
        if !self.allow.contains(&Allow::Dns) {
            return Err(ToolError::Denied("résolutions DNS non autorisées pour cette cible".into()));
        }
        if !host_ok(name) {
            return Err(ToolError::BadArg(format!("nom invalide : {name}")));
        }
        let addrs = (name, 0).to_socket_addrs().map_err(|e| ToolError::Target(format!("{name} : {e}")))?;
        let mut v: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
        v.sort();
        v.dedup();
        Ok(v)
    }

    fn tcp(&self, host: &str, port: u16, timeout: Duration) -> Result<Duration, ToolError> {
        if !host_ok(host) {
            return Err(ToolError::BadArg(format!("hôte invalide : {host}")));
        }
        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|e| ToolError::Target(format!("{host} : {e}")))?.collect();
        let first = addrs.first().ok_or_else(|| ToolError::Target(format!("{host} : aucune adresse")))?;
        if let Some(bad) = addrs.iter().find(|a| !self.allowed(host, a.ip(), port)) {
            return Err(ToolError::Denied(format!("{host}:{port} ({}) : destination non autorisée pour cette cible", bad.ip())));
        }
        let start = Instant::now();
        let s = TcpStream::connect_timeout(first, timeout.min(Duration::from_secs(10)))
            .map_err(|e| ToolError::Target(format!("{host}:{port} : {e}")))?;
        drop(s);
        Ok(start.elapsed())
    }

    fn tls(&self, host: &str, port: u16, sni: Option<&str>) -> Result<String, ToolError> {
        if !host_ok(host) {
            return Err(ToolError::BadArg(format!("hôte invalide : {host}")));
        }
        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|e| ToolError::Target(format!("{host} : {e}")))?.collect();
        let first = *addrs.first().ok_or_else(|| ToolError::Target(format!("{host} : aucune adresse")))?;
        if let Some(bad) = addrs.iter().find(|a| !self.allowed(host, a.ip(), port)) {
            return Err(ToolError::Denied(format!("{host}:{port} ({}) : destination non autorisée pour cette cible", bad.ip())));
        }
        crate::tlsprobe::probe(first, sni.unwrap_or(host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(rules: &[&str]) -> Prober {
        Prober { allow: rules.iter().map(|r| Allow::parse(r).expect("règle")).collect() }
    }

    #[test]
    fn cidr_and_port_rules() {
        let pr = p(&["10.0.0.0/8:*", "192.168.1.5:22"]);
        assert!(pr.allowed("x", "10.1.2.3".parse().expect("ip"), 443));
        assert!(pr.allowed("x", "192.168.1.5".parse().expect("ip"), 22));
        assert!(!pr.allowed("x", "192.168.1.5".parse().expect("ip"), 80));
        assert!(!pr.allowed("x", "8.8.8.8".parse().expect("ip"), 53));
    }

    #[test]
    fn host_rules_match_names_not_suffix_tricks() {
        let pr = p(&["*.svc.cluster.local:*"]);
        assert!(pr.allowed("db.payments.svc.cluster.local", "10.0.0.1".parse().expect("ip"), 5432));
        assert!(!pr.allowed("evilsvc.cluster.local", "10.0.0.1".parse().expect("ip"), 5432));
    }

    #[test]
    fn star_allows_everything() {
        let pr = p(&["*:*"]);
        assert!(pr.allowed("x", "1.2.3.4".parse().expect("ip"), 1));
        assert!(pr.allowed("x", "::1".parse().expect("ip"), 1));
    }

    #[test]
    fn dns_needs_explicit_rule() {
        assert!(p(&["*:*"]).dns("localhost", "A").is_err());
    }
}

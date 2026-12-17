//! Plugin `sys` : état du système (processus, sockets, disques, unités).
//!
//! Construit sur la capacité `vfs` (lecture de `/proc`, `/sys`) : aucune I/O directe.

use raidee_plugin_api::{ArgKind, ArgSpec, CapSet, Effect, Invocation, Output, OutputKind, Plugin, Tool, ToolError, ToolSpec};

/// Le plugin.
pub struct Sys;

impl Plugin for Sys {
    fn name(&self) -> &'static str {
        "sys"
    }
    fn tools(&self) -> Vec<Box<dyn Tool>> {
        vec![Box::new(Sockets), Box::new(SysInfo), Box::new(Disks), Box::new(Units), Box::new(Ps)]
    }
}

/// `sockets` : sockets TCP/UDP en écoute et établies, d'après `/proc/net/*`.
pub struct Sockets;

static SOCKETS_SPEC: ToolSpec = ToolSpec {
    name: "sockets",
    summary: "sockets tcp/udp (équivalent lecture seule de `ss -tuna`)",
    args: &[ArgSpec {
        short: None,
        name: "state",
        kind: ArgKind::Enum(&["listen", "established", "all"]),
        required: false,
        help: "filtre d'état (défaut all)",
    }],
    caps: &["vfs"],
    effect: Effect::Read,
    output: OutputKind::Text,
};

impl Tool for Sockets {
    fn spec(&self) -> &ToolSpec {
        &SOCKETS_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let vfs = caps.vfs()?;
        let want = inv.get("state").unwrap_or("all");
        let users = vfs.read("/etc/passwd", 1 << 20, false).map(|b| passwd(&String::from_utf8_lossy(&b))).unwrap_or_default();
        let mut readable = 0;
        let mut rows = vec![format!("{:<5} {:<12} {:<40} {:<40} {}", "proto", "state", "local", "remote", "user")];
        for (proto, file) in [("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"), ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6")] {
            let Ok(raw) = vfs.read(file, 8 << 20, false) else { continue };
            readable += 1;
            for line in String::from_utf8_lossy(&raw).lines().skip(1) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 8 {
                    continue;
                }
                let st = state(proto, f[3]);
                let keep = match want {
                    "listen" => st == "LISTEN" || (proto.starts_with("udp") && st == "UNCONN"),
                    "established" => st == "ESTABLISHED",
                    _ => true,
                };
                if !keep {
                    continue;
                }
                let user = users.iter().find(|(u, _)| u == f[7]).map(|(_, n)| n.clone()).unwrap_or_else(|| f[7].to_string());
                rows.push(format!("{:<5} {:<12} {:<40} {:<40} {}", proto, st, addr(f[1]), addr(f[2]), user));
            }
        }
        if readable == 0 {
            return Err(ToolError::Target("lecture de /proc/net/* refusée (noyau durci, ex. grsecurity, qui la réserve à root ?)".into()));
        }
        Ok(Output::text(rows.join("\n") + "\n"))
    }
}

/// `sysinfo` : l'essentiel de l'hôte (pas celui de la sandbox) : uptime, charge, mémoire, CPU, noyau.
pub struct SysInfo;

static SYSINFO_SPEC: ToolSpec = ToolSpec {
    name: "sysinfo",
    summary: "uptime, charge, mémoire, CPU et noyau de l'HÔTE",
    args: &[],
    caps: &["vfs"],
    effect: Effect::Read,
    output: OutputKind::Text,
};

impl Tool for SysInfo {
    fn spec(&self) -> &ToolSpec {
        &SYSINFO_SPEC
    }
    fn run(&self, _inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let vfs = caps.vfs()?;
        let read = |p: &str| vfs.read(p, 1 << 20, false).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let up: f64 = read("/proc/uptime").split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0.0);
        let (d, h, m) = ((up / 86400.0) as u64, (up % 86400.0 / 3600.0) as u64, (up % 3600.0 / 60.0) as u64);
        let load = read("/proc/loadavg");
        let mem = read("/proc/meminfo");
        let kb = |k: &str| {
            mem.lines()
                .find(|l| l.starts_with(k))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let cpus = read("/proc/cpuinfo").lines().filter(|l| l.starts_with("processor")).count();
        let kernel = read("/proc/version");
        let host = read("/etc/hostname");
        Ok(Output::text(format!(
            "hôte       {}\nnoyau      {}\nuptime     {d}j {h}h {m}min\ncharge     {}\ncpu        {cpus}\nmémoire    {} Mio total · {} Mio disponible · swap {} / {} Mio libre\n",
            host.trim(),
            kernel.split_whitespace().take(3).collect::<Vec<_>>().join(" "),
            load.split_whitespace().take(3).collect::<Vec<_>>().join(" "),
            kb("MemTotal:") / 1024,
            kb("MemAvailable:") / 1024,
            kb("SwapFree:") / 1024,
            kb("SwapTotal:") / 1024,
        )))
    }
}

fn passwd(s: &str) -> Vec<(String, String)> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((f.get(2)?.to_string(), f.first()?.to_string()))
        })
        .collect()
}

fn state(proto: &str, hex: &str) -> &'static str {
    match (proto.starts_with("udp"), hex) {
        (true, "07") => "UNCONN",
        (true, "01") => "ESTABLISHED",
        (_, "01") => "ESTABLISHED",
        (_, "02") => "SYN_SENT",
        (_, "03") => "SYN_RECV",
        (_, "04") => "FIN_WAIT1",
        (_, "05") => "FIN_WAIT2",
        (_, "06") => "TIME_WAIT",
        (_, "07") => "CLOSE",
        (_, "08") => "CLOSE_WAIT",
        (_, "09") => "LAST_ACK",
        (_, "0A") => "LISTEN",
        (_, "0B") => "CLOSING",
        _ => "?",
    }
}

/// `0100007F:0016` → `127.0.0.1:22` ; IPv6 sur 32 chiffres hexadécimaux (mots de 32 bits en ordre hôte).
fn addr(s: &str) -> String {
    let Some((ip, port)) = s.split_once(':') else { return s.to_string() };
    let port = u16::from_str_radix(port, 16).unwrap_or(0);
    let bytes: Vec<u8> = (0..ip.len() / 2).filter_map(|i| u8::from_str_radix(ip.get(2 * i..2 * i + 2)?, 16).ok()).collect();
    match bytes.len() {
        4 => format!("{}.{}.{}.{}:{port}", bytes[3], bytes[2], bytes[1], bytes[0]),
        16 => {
            let mut b = [0u8; 16];
            for w in 0..4 {
                for k in 0..4 {
                    b[w * 4 + k] = bytes[w * 4 + 3 - k];
                }
            }
            format!("[{}]:{port}", std::net::Ipv6Addr::from(b))
        }
        _ => s.to_string(),
    }
}

fn human(b: u64) -> String {
    let u = ["o", "K", "M", "G", "T", "P"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < u.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b}") } else { format!("{v:.1}{}", u[i]) }
}

/// `disks` : systèmes de fichiers montés, occupation et inodes.
pub struct Disks;

static DISKS_SPEC: ToolSpec = ToolSpec {
    name: "disks",
    summary: "systèmes de fichiers montés de l'hôte : taille, utilisé, libre, inodes (df -h -i)",
    args: &[ArgSpec {
        short: None,
        name: "all",
        kind: ArgKind::Flag,
        required: false,
        help: "inclure les pseudo-systèmes (proc, sysfs, cgroup, overlay…)",
    }],
    caps: &["vfs"],
    effect: Effect::Read,
    output: OutputKind::Text,
};

const PSEUDO: &[&str] = &[
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "mqueue",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "fusectl",
    "hugetlbfs",
    "autofs",
    "binfmt_misc",
    "nsfs",
    "efivarfs",
    "devtmpfs",
    "rpc_pipefs",
    "selinuxfs",
];

impl Tool for Disks {
    fn spec(&self) -> &ToolSpec {
        &DISKS_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let all = inv.flag("all");
        let mounts = caps.vfs()?.mounts()?;
        // vue de secours (montages du raidlet) : on dédoublonne par système de fichiers et on
        // ignore « ro », qui vient du durcissement du raidlet et non de l'hôte
        let fallback = mounts.iter().any(|m| m.target == "/var/lib/raidlet" || m.target.starts_with("/run/credentials"));
        let mut rows = vec![format!(
            "{:<28} {:<8} {:>8} {:>8} {:>8} {:>5} {:>6}  {}",
            "source", "type", "taille", "utilisé", "libre", "use%", "inode%", "monté sur"
        )];
        let mut seen = std::collections::HashSet::new();
        let mut mounts = mounts;
        mounts.sort_by_key(|m| m.target.len());
        for m in mounts {
            if !all && PSEUDO.contains(&m.fstype.as_str()) {
                continue;
            }
            let key = if fallback { format!("{}|{}|{:?}", m.source, m.fstype, m.bytes.map(|b| b.0)) } else { m.target.clone() };
            if !seen.insert(key) {
                continue;
            }
            let (size, used, avail, pct) = match m.bytes {
                Some((t, u, a)) if t > 0 => (human(t), human(u), human(a), format!("{}%", (u * 100).div_ceil((u + a).max(1)))),
                _ => ("-".into(), "-".into(), "-".into(), "-".into()),
            };
            let ipct = match m.inodes {
                Some((t, f)) if t > 0 => format!("{}%", (t - f) * 100 / t),
                _ => "-".into(),
            };
            let ro = if !fallback && m.options.split(',').any(|o| o == "ro") { " (ro)" } else { "" };
            rows.push(format!(
                "{:<28} {:<8} {:>8} {:>8} {:>8} {:>5} {:>6}  {}{ro}",
                m.source, m.fstype, size, used, avail, pct, ipct, m.target
            ));
        }
        if fallback {
            rows.push("(montages de l'hôte illisibles : vue du raidlet, dédoublonnée par système de fichiers)".into());
        }
        Ok(Output::text(rows.join("\n") + "\n"))
    }
}

/// `units` : unités systemd (sans passer par la sandbox, ni écrire quoi que ce soit).
pub struct Units;

static UNITS_SPEC: ToolSpec = ToolSpec {
    name: "units",
    summary: "unités systemd : liste, échecs, ou détail d'une unité (lecture seule)",
    args: &[
        ArgSpec {
            short: None,
            name: "unit",
            kind: ArgKind::Str { pattern: r"[A-Za-z0-9@._:\\-]{1,256}" },
            required: false,
            help: "détail de cette unité",
        },
        ArgSpec { short: None, name: "failed", kind: ArgKind::Flag, required: false, help: "seulement les unités en échec" },
        ArgSpec {
            short: None,
            name: "type",
            kind: ArgKind::Enum(&["service", "timer", "socket", "mount", "target", "path", "all"]),
            required: false,
            help: "type (défaut service)",
        },
    ],
    caps: &["systemd"],
    effect: Effect::Read,
    output: OutputKind::Text,
};

impl Tool for Units {
    fn spec(&self) -> &ToolSpec {
        &UNITS_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let u = caps.units()?;
        if let Some(unit) = inv.get("unit") {
            let props = u.show(unit)?;
            return Ok(Output::text(props.into_iter().map(|(k, v)| format!("{k:<24} {v}")).collect::<Vec<_>>().join("\n") + "\n"));
        }
        let rows = u.list(inv.get("type").unwrap_or("service"), inv.flag("failed"))?;
        let mut out = vec![format!("{:<48} {:<10} {:<10} {:<10} {}", "unité", "chargée", "active", "état", "description")];
        for r in rows {
            out.push(format!("{:<48} {:<10} {:<10} {:<10} {}", r.name, r.load, r.active, r.sub, r.description));
        }
        Ok(Output::text(out.join("\n") + "\n"))
    }
}

/// `procs` : processus de l'HÔTE (pas de la sandbox), avec CPU instantané et mémoire.
pub struct Ps;

static PS_SPEC: ToolSpec = ToolSpec {
    name: "procs",
    summary: "processus de l'HÔTE : pid, ppid, utilisateur, état, %CPU (sur 0,5 s), RSS, commande",
    args: &[
        ArgSpec { short: None, name: "sort", kind: ArgKind::Enum(&["cpu", "mem", "pid"]), required: false, help: "tri (défaut cpu)" },
        ArgSpec {
            short: None,
            name: "limit",
            kind: ArgKind::Int { min: 1, max: 5000 },
            required: false,
            help: "nombre de lignes (défaut 40)",
        },
        ArgSpec {
            short: None,
            name: "user",
            kind: ArgKind::Str { pattern: r"[A-Za-z0-9._-]{1,64}" },
            required: false,
            help: "seulement cet utilisateur",
        },
        ArgSpec {
            short: None,
            name: "match",
            kind: ArgKind::Str { pattern: r"[^\x00]{1,128}" },
            required: false,
            help: "sous-chaîne de la commande",
        },
        ArgSpec { short: None, name: "tree", kind: ArgKind::Flag, required: false, help: "arborescence (parents → enfants)" },
    ],
    caps: &["vfs"],
    effect: Effect::Read,
    output: OutputKind::Text,
};

struct Proc {
    pid: u32,
    ppid: u32,
    state: String,
    ticks: u64,
    rss_kb: u64,
    uid: String,
    cmd: String,
}

fn snapshot(vfs: &dyn raidee_plugin_api::VfsRo) -> Result<(u64, Vec<Proc>), ToolError> {
    let rd = |p: &str| vfs.read(p, 1 << 16, false).map(|b| String::from_utf8_lossy(&b).into_owned());
    let total: u64 = rd("/proc/stat")?.lines().next().unwrap_or("").split_whitespace().skip(1).filter_map(|x| x.parse::<u64>().ok()).sum();
    let mut v = Vec::new();
    for e in vfs.list("/proc")? {
        let Ok(pid) = e.name.parse::<u32>() else { continue };
        let Ok(stat) = rd(&format!("/proc/{pid}/stat")) else { continue };
        // le nom (champ 2) peut contenir des espaces et des parenthèses : on coupe après la dernière ')'
        let Some(close) = stat.rfind(')') else { continue };
        let name = stat.get(stat.find('(').map(|i| i + 1).unwrap_or(0)..close).unwrap_or("").to_string();
        let f: Vec<&str> = stat.get(close + 2..).unwrap_or("").split_whitespace().collect();
        if f.len() < 13 {
            continue;
        }
        let status = rd(&format!("/proc/{pid}/status")).unwrap_or_default();
        let field = |k: &str| status.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).unwrap_or("").to_string();
        let cmdline = vfs
            .read(&format!("/proc/{pid}/cmdline"), 4096, false)
            .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
            .unwrap_or_default();
        v.push(Proc {
            pid,
            ppid: f[1].parse().unwrap_or(0),
            state: f[0].to_string(),
            ticks: f[11].parse::<u64>().unwrap_or(0) + f[12].parse::<u64>().unwrap_or(0),
            rss_kb: field("VmRSS:").parse().unwrap_or(0),
            uid: field("Uid:"),
            cmd: if cmdline.is_empty() { format!("[{name}]") } else { cmdline },
        });
    }
    Ok((total, v))
}

impl Tool for Ps {
    fn spec(&self) -> &ToolSpec {
        &PS_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let vfs = caps.vfs()?;
        let users = vfs.read("/etc/passwd", 1 << 20, false).map(|b| passwd(&String::from_utf8_lossy(&b))).unwrap_or_default();
        let (t0, p0) = snapshot(vfs)?;
        std::thread::sleep(std::time::Duration::from_millis(500));
        let (t1, mut procs) = snapshot(vfs)?;
        let ncpu = vfs
            .read("/proc/cpuinfo", 4 << 20, false)
            .map(|b| String::from_utf8_lossy(&b).lines().filter(|l| l.starts_with("processor")).count())
            .unwrap_or(1)
            .max(1) as f64;
        let before: std::collections::HashMap<u32, u64> = p0.iter().map(|p| (p.pid, p.ticks)).collect();
        let dt = t1.saturating_sub(t0).max(1) as f64;
        let cpu = |p: &Proc| (p.ticks.saturating_sub(*before.get(&p.pid).unwrap_or(&p.ticks)) as f64) / dt * 100.0 * ncpu;
        let uname = |uid: &str| users.iter().find(|(u, _)| u == uid).map(|(_, n)| n.clone()).unwrap_or_else(|| uid.to_string());
        if let Some(u) = inv.get("user") {
            procs.retain(|p| uname(&p.uid) == u);
        }
        if let Some(m) = inv.get("match") {
            procs.retain(|p| p.cmd.contains(m));
        }
        match inv.get("sort").unwrap_or("cpu") {
            "mem" => procs.sort_by_key(|p| std::cmp::Reverse(p.rss_kb)),
            "pid" => procs.sort_by_key(|p| p.pid),
            _ => procs.sort_by(|a, b| cpu(b).partial_cmp(&cpu(a)).unwrap_or(std::cmp::Ordering::Equal)),
        }
        let limit = inv.get("limit").and_then(|l| l.parse().ok()).unwrap_or(40usize);
        let line = |p: &Proc, indent: usize| {
            format!(
                "{:>7} {:>7} {:<10} {:<2} {:>6.1} {:>8}  {}{}",
                p.pid,
                p.ppid,
                uname(&p.uid),
                p.state,
                cpu(p),
                human(p.rss_kb * 1024),
                "  ".repeat(indent),
                p.cmd.chars().take(160).collect::<String>()
            )
        };
        let mut out = vec![format!("{:>7} {:>7} {:<10} {:<2} {:>6} {:>8}  {}", "pid", "ppid", "user", "st", "%cpu", "rss", "commande")];
        if inv.flag("tree") {
            fn walk(
                out: &mut Vec<String>,
                procs: &[Proc],
                pid: u32,
                depth: usize,
                line: &dyn Fn(&Proc, usize) -> String,
                n: &mut usize,
                limit: usize,
            ) {
                for p in procs.iter().filter(|p| p.ppid == pid) {
                    if *n >= limit || depth > 32 {
                        return;
                    }
                    out.push(line(p, depth));
                    *n += 1;
                    walk(out, procs, p.pid, depth + 1, line, n, limit);
                }
            }
            procs.sort_by_key(|p| p.pid);
            let pids: std::collections::HashSet<u32> = procs.iter().map(|p| p.pid).collect();
            let roots: Vec<u32> = procs.iter().filter(|p| !pids.contains(&p.ppid)).map(|p| p.pid).collect();
            let mut n = 0;
            for r in roots {
                if let Some(p) = procs.iter().find(|p| p.pid == r) {
                    out.push(line(p, 0));
                    n += 1;
                    walk(&mut out, &procs, r, 1, &line, &mut n, limit);
                }
            }
        } else {
            out.extend(procs.iter().take(limit).map(|p| line(p, 0)));
        }
        if procs.len() <= 3 {
            out.push("(peu de processus visibles : le noyau peut cacher ceux des autres utilisateurs, ex. grsecurity)".into());
        }
        Ok(Output::text(out.join("\n") + "\n"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn human_sizes() {
        assert_eq!(super::human(512), "512");
        assert_eq!(super::human(1536), "1.5K");
    }

    #[test]
    fn decodes_addresses() {
        assert_eq!(super::addr("0100007F:0016"), "127.0.0.1:22");
        assert_eq!(super::addr("00000000000000000000000001000000:1F90"), "[::1]:8080");
    }
}

//! Plugin `files` : lire, chercher et lister des fichiers (logs en fichiers, configurations…),
//! **nativement** : `tail` lit la fin d'un journal de plusieurs Go par un `seek`, là où la colle
//! WASM devrait tout parcourir. Construit sur la capacité `vfs` : mêmes arborescences, mêmes
//! masques, mêmes refus (fichiers spéciaux, lectures destructives).

use raidee_plugin_api::{ArgKind, ArgSpec, CapSet, Effect, Invocation, Output, OutputKind, Plugin, Tool, ToolError, ToolSpec};
use std::io::{BufRead, BufReader};

/// Le plugin.
pub struct Files;

impl Plugin for Files {
    fn name(&self) -> &'static str {
        "files"
    }
    fn tools(&self) -> Vec<Box<dyn Tool>> {
        vec![Box::new(FilesTool)]
    }
}

/// `files tail|head|grep|ls|stat <chemin> …`
pub struct FilesTool;

const MAX_LINES: i64 = 100_000;

static FILES_SPEC: ToolSpec = ToolSpec {
    name: "files",
    summary: "fichiers de l'hôte : tail, head, grep (regex, natif), ls (tailles, dates), stat",
    args: &[
        ArgSpec {
            short: None,
            name: "action",
            kind: ArgKind::Enum(&["tail", "head", "grep", "ls", "stat"]),
            required: true,
            help: "action",
        },
        ArgSpec { short: None, name: "path", kind: ArgKind::Str { pattern: r"/[^\x00]{0,4095}" }, required: true, help: "chemin absolu" },
        ArgSpec { short: None, name: "pattern", kind: ArgKind::Str { pattern: r"[^\x00]{1,512}" }, required: false, help: "regex (grep)" },
        ArgSpec {
            short: None,
            name: "lines",
            kind: ArgKind::Int { min: 1, max: MAX_LINES },
            required: false,
            help: "nombre de lignes (défaut 100)",
        },
        ArgSpec { short: None, name: "ignore-case", kind: ArgKind::Flag, required: false, help: "grep insensible à la casse" },
    ],
    caps: &["vfs"],
    effect: Effect::Read,
    output: OutputKind::Text,
};

fn ts(t: i64) -> String {
    let (days, rem) = (t.div_euclid(86400), t.rem_euclid(86400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02} {:02}:{:02}", rem / 3600, rem % 3600 / 60)
}

impl Tool for FilesTool {
    fn spec(&self) -> &ToolSpec {
        &FILES_SPEC
    }
    fn run(&self, inv: &Invocation, caps: &CapSet<'_>) -> Result<Output, ToolError> {
        let vfs = caps.vfs()?;
        let path = inv.get("path").unwrap_or("/");
        let n = inv.get("lines").and_then(|v| v.parse::<usize>().ok()).unwrap_or(100);
        match inv.get("action").unwrap_or("") {
            "tail" => {
                // lit au plus 64 Kio par ligne demandée, depuis la fin
                let max = (n as u64).saturating_mul(1024).clamp(64 << 10, 64 << 20);
                let buf = vfs.read(path, max, true)?;
                let text = String::from_utf8_lossy(&buf);
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(n);
                Ok(Output::text(lines[start..].join("\n") + "\n"))
            }
            "head" => {
                let f = vfs.open(path)?;
                let out: Vec<String> = BufReader::new(f).lines().take(n).map_while(Result::ok).collect();
                Ok(Output::text(out.join("\n") + "\n"))
            }
            "grep" => {
                let pat = inv.get("pattern").ok_or_else(|| ToolError::BadArg("--pattern requis pour grep".into()))?;
                let re = regex::RegexBuilder::new(pat)
                    .case_insensitive(inv.flag("ignore-case"))
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|e| ToolError::BadArg(format!("regex : {e}")))?;
                let f = vfs.open(path)?;
                let mut out = Vec::new();
                let mut buf = Vec::new();
                let mut r = BufReader::new(f);
                let mut lineno = 0u64;
                loop {
                    buf.clear();
                    match r.read_until(b'\n', &mut buf) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) => return Err(ToolError::Target(e.to_string())),
                    }
                    lineno += 1;
                    let line = String::from_utf8_lossy(&buf);
                    if re.is_match(&line) {
                        out.push(format!("{lineno}:{}", line.trim_end()));
                        if out.len() >= n {
                            out.push(format!("… arrêté après {n} correspondances (--lines)"));
                            break;
                        }
                    }
                }
                Ok(Output { stdout: (out.join("\n") + "\n").into_bytes(), stderr: Vec::new(), exit: if out.is_empty() { 1 } else { 0 } })
            }
            "ls" => {
                let mut entries = vfs.list(path)?;
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                let mut out = Vec::new();
                for e in entries.into_iter().take(n.max(1000)) {
                    let full = format!("{}/{}", path.trim_end_matches('/'), e.name);
                    let (mtime, mode) = vfs.stat(&full).map(|m| (ts(m.mtime), format!("{:o}", m.mode))).unwrap_or(("-".into(), "-".into()));
                    out.push(format!(
                        "{} {:>5} {:>12} {mtime}  {}{}",
                        if e.is_dir { "d" } else { "-" },
                        mode,
                        e.size,
                        e.name,
                        if e.is_dir { "/" } else { "" }
                    ));
                }
                Ok(Output::text(out.join("\n") + "\n"))
            }
            "stat" => {
                let m = vfs.stat(path)?;
                Ok(Output::text(format!(
                    "chemin   {path}\ntype     {}\ntaille   {}\nmode     {:o}\nmodifié  {} UTC\n",
                    if m.is_dir { "répertoire" } else { "fichier" },
                    m.size,
                    m.mode,
                    ts(m.mtime)
                )))
            }
            a => Err(ToolError::BadArg(format!("action inconnue : {a}"))),
        }
    }
}

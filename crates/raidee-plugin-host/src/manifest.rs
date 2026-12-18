//! Manifeste d'un plugin hors arbre : lecture, validation, conversion en [`ToolSpec`].
//!
//! Code de sécurité. Le manifeste vient d'un module **non relu** : tout y est borné et vérifié
//! avant qu'un outil n'apparaisse dans la sandbox. Ce que la validation empêche :
//! - un nom d'outil qui masque un outil intégré ou un programme de busybox (`ps`, `grep`, `logs`…) :
//!   l'agent croirait lancer le vrai programme ;
//! - un effet autre que `read`/`probe` (I1 : aucune écriture ne s'exprime) ;
//! - une capacité inconnue (fail-closed : une capacité ajoutée plus tard doit être ajoutée ici) ;
//! - un motif d'argument coûteux (taille du motif et de l'automate compilé bornées ; le moteur
//!   `regex` est linéaire, pas de retour arrière exponentiel) ;
//! - des chaînes démesurées ou des caractères de contrôle dans l'aide (injection dans le terminal
//!   ou dans le contexte de l'agent) ;
//! - un manifeste géant (taille, nombre d'outils et d'arguments bornés).
//!
//! Les [`ToolSpec`] portent des `&'static` : les chaînes validées sont **fuitées une fois** au
//! chargement (`Box::leak`). Un plugin est chargé une fois par processus (au démarrage du raidlet,
//! ou par `raidlet config validate`), donc la mémoire fuitée est bornée par la taille du manifeste.

use raidee_plugin_api::{ArgKind, ArgSpec, CapName, Effect, OutputKind, ToolSpec};
use serde::Deserialize;
use std::time::Duration;

/// Capacités qu'un outil de plugin peut déclarer. Liste fermée : tout autre nom est refusé.
///
/// Point d'extension : une nouvelle capacité (`sql-ro`…) s'ajoute ici ET dans
/// `dispatch::call`, avec ses cas d'attaque.
pub const KNOWN_CAPS: &[CapName] =
    &["vfs", "journal", "systemd", "net-probe", "http", "metrics-ro", "logs-ro", "alerts-ro", "k8s-ro", "sql-ro"];

/// Bornes du manifeste.
pub(crate) const MAX_ARGS: usize = 16;
const MAX_TEXT: usize = 200;
const MAX_PATTERN: usize = 256;
/// Plafond de l'automate compilé d'un motif : `a{1000}{1000}` tient en 13 caractères mais pas ici.
const MAX_PATTERN_COMPILED: usize = 1 << 20;
const MAX_ENUM_VALUES: usize = 32;
const MAX_ENUM_VALUE: usize = 64;
const MAX_CAPS_PER_TOOL: usize = 8;
const MAX_DURATION_S: u64 = 30 * 86_400;

/// Manifeste brut, tel que l'expose `raidee_plugin()` (JSON).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawManifest {
    /// Version d'ABI annoncée (doit valoir [`crate::ABI_VERSION`]).
    pub abi: u32,
    /// Nom du plugin.
    pub name: String,
    /// Version du plugin (informative, auditée).
    pub version: String,
    /// Outils.
    pub tools: Vec<RawTool>,
}

/// Un outil du manifeste.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTool {
    /// Nom de la commande dans la sandbox.
    pub name: String,
    /// Une ligne d'aide.
    pub summary: String,
    /// `read` ou `probe`.
    pub effect: String,
    /// `text` ou `jsonl`.
    #[serde(default = "text")]
    pub output: String,
    /// Capacités requises.
    #[serde(default)]
    pub caps: Vec<String>,
    /// Arguments.
    #[serde(default)]
    pub args: Vec<RawArg>,
}

fn text() -> String {
    "text".into()
}

/// Un argument du manifeste.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawArg {
    /// Nom (`--nom`).
    pub name: String,
    /// Forme courte, un caractère.
    #[serde(default)]
    pub short: Option<String>,
    /// `str`, `duration`, `int`, `enum`, `flag`.
    pub kind: String,
    /// `str` : motif (regex ancrée par l'hôte).
    #[serde(default)]
    pub pattern: Option<String>,
    /// `duration` : maximum en secondes.
    #[serde(default)]
    pub max_s: Option<u64>,
    /// `int` : minimum.
    #[serde(default)]
    pub min: Option<i64>,
    /// `int` : maximum.
    #[serde(default)]
    pub max: Option<i64>,
    /// `enum` : valeurs possibles.
    #[serde(default)]
    pub values: Option<Vec<String>>,
    /// Obligatoire ?
    #[serde(default)]
    pub required: bool,
    /// Aide.
    #[serde(default)]
    pub help: String,
}

/// Nom d'outil, d'argument ou de plugin : `[a-z][a-z0-9-]{0,31}`.
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Texte d'aide : borné, sans caractère de contrôle (pas de séquence d'échappement de terminal).
fn valid_text(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(char::is_control)
}

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// Valide un manifeste brut et le convertit. `expected` : nom déclaré dans la configuration
/// (le manifeste doit porter le même : l'audit nomme ce que l'administrateur a déclaré).
/// `reserved` : noms interdits (outils intégrés, programmes de la sandbox, autres plugins).
/// `max_tools` : nombre maximal d'outils.
pub fn validate(raw: RawManifest, expected: &str, reserved: &[&str], max_tools: usize) -> Result<(String, Vec<ToolSpec>), String> {
    if raw.abi != crate::ABI_VERSION {
        return Err(format!("version d'ABI {} non prise en charge (attendue : {})", raw.abi, crate::ABI_VERSION));
    }
    if raw.name != expected {
        return Err(format!("le module se nomme « {} », la configuration le déclare « {expected} »", esc(&raw.name)));
    }
    if raw.version.is_empty()
        || raw.version.len() > 32
        || !raw.version.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-'))
    {
        return Err(format!("version invalide : « {} »", esc(&raw.version)));
    }
    if raw.tools.is_empty() || raw.tools.len() > max_tools {
        return Err(format!("{} outil(s) : entre 1 et {max_tools} attendus", raw.tools.len()));
    }
    let mut out: Vec<ToolSpec> = Vec::new();
    for t in raw.tools {
        let tool = validate_tool(t, reserved).map_err(|e| format!("outil : {e}"))?;
        if out.iter().any(|o| o.name == tool.name) {
            return Err(format!("outil en double : {}", tool.name));
        }
        out.push(tool);
    }
    Ok((raw.version, out))
}

/// Une chaîne du module, rendue inoffensive pour un message d'erreur (bornée, sans contrôle).
pub(crate) fn esc(s: &str) -> String {
    s.chars().take(64).map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn validate_tool(t: RawTool, reserved: &[&str]) -> Result<ToolSpec, String> {
    if !valid_name(&t.name) {
        return Err(format!("nom invalide « {} » (attendu : [a-z][a-z0-9-]{{0,31}})", esc(&t.name)));
    }
    if reserved.contains(&t.name.as_str()) {
        return Err(format!("{} : nom réservé (outil intégré ou programme de la sandbox)", t.name));
    }
    let name = t.name.clone();
    let ctx = |e: String| format!("{name} : {e}");
    if !valid_text(&t.summary, MAX_TEXT) || t.summary.is_empty() {
        return Err(ctx(format!("résumé vide, trop long (> {MAX_TEXT}) ou avec des caractères de contrôle")));
    }
    let effect = match t.effect.as_str() {
        "read" => Effect::Read,
        "probe" => Effect::Probe,
        other => return Err(ctx(format!("effet « {} » refusé (read ou probe)", esc(other)))),
    };
    let output = match t.output.as_str() {
        "text" => OutputKind::Text,
        "jsonl" => OutputKind::JsonLines,
        other => return Err(ctx(format!("sortie « {} » inconnue (text ou jsonl)", esc(other)))),
    };
    if t.caps.len() > MAX_CAPS_PER_TOOL {
        return Err(ctx("trop de capacités".into()));
    }
    let mut caps: Vec<CapName> = Vec::new();
    for c in &t.caps {
        let known = KNOWN_CAPS.iter().find(|k| **k == c.as_str()).ok_or_else(|| ctx(format!("capacité inconnue : {}", esc(c))))?;
        if !caps.contains(known) {
            caps.push(known);
        }
    }
    if t.args.len() > MAX_ARGS {
        return Err(ctx(format!("plus de {MAX_ARGS} arguments")));
    }
    let mut args: Vec<ArgSpec> = Vec::new();
    for a in t.args {
        let spec = validate_arg(a).map_err(&ctx)?;
        if args.iter().any(|x| x.name == spec.name) {
            return Err(ctx(format!("argument en double : {}", spec.name)));
        }
        if spec.short.is_some() && args.iter().any(|x| x.short == spec.short) {
            return Err(ctx(format!("forme courte en double pour {}", spec.name)));
        }
        args.push(spec);
    }
    let summary = leak(t.summary);
    Ok(ToolSpec {
        name: leak(t.name),
        summary,
        args: Box::leak(args.into_boxed_slice()),
        caps: Box::leak(caps.into_boxed_slice()),
        effect,
        output,
    })
}

fn validate_arg(a: RawArg) -> Result<ArgSpec, String> {
    // `help` est l'aide de la sandbox (`<outil> --help`) : un argument ne peut pas la masquer
    if !valid_name(&a.name) || a.name == "help" {
        return Err(format!("nom d'argument invalide « {} »", esc(&a.name)));
    }
    let n = a.name.clone();
    let bad = |e: &str| format!("--{n} : {e}");
    if !valid_text(&a.help, MAX_TEXT) {
        return Err(bad("aide trop longue ou avec des caractères de contrôle"));
    }
    let short = match a.short.as_deref() {
        None => None,
        Some(s) => {
            let mut it = s.chars();
            match (it.next(), it.next()) {
                // `-h` est l'aide de la sandbox
                (Some(c), None) if c.is_ascii_alphanumeric() && c != 'h' => Some(c),
                _ => return Err(bad("forme courte : un caractère alphanumérique (sauf h)")),
            }
        }
    };
    let kind = match a.kind.as_str() {
        "str" => {
            let p = a.pattern.ok_or_else(|| bad("motif requis"))?;
            if p.is_empty() || p.len() > MAX_PATTERN {
                return Err(bad(&format!("motif vide ou plus long que {MAX_PATTERN}")));
            }
            // même ancrage que `parse_args`, et automate plafonné
            regex::RegexBuilder::new(&format!("^(?:{p})$"))
                .size_limit(MAX_PATTERN_COMPILED)
                .dfa_size_limit(MAX_PATTERN_COMPILED)
                .build()
                .map_err(|_| bad("motif invalide ou trop coûteux"))?;
            ArgKind::Str { pattern: leak(p) }
        }
        "duration" => {
            let m = a.max_s.ok_or_else(|| bad("max_s requis"))?;
            if m == 0 || m > MAX_DURATION_S {
                return Err(bad("max_s hors bornes"));
            }
            ArgKind::Duration { max: Duration::from_secs(m) }
        }
        "int" => {
            let (min, max) = (a.min.ok_or_else(|| bad("min requis"))?, a.max.ok_or_else(|| bad("max requis"))?);
            if min > max {
                return Err(bad("min > max"));
            }
            ArgKind::Int { min, max }
        }
        "enum" => {
            let v = a.values.ok_or_else(|| bad("values requis"))?;
            if v.is_empty() || v.len() > MAX_ENUM_VALUES {
                return Err(bad("entre 1 et 32 valeurs"));
            }
            for x in &v {
                if x.is_empty()
                    || x.len() > MAX_ENUM_VALUE
                    || !x.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'/' | b'-'))
                {
                    return Err(bad("valeur d'énumération invalide"));
                }
            }
            let v: Vec<&'static str> = v.into_iter().map(leak).collect();
            ArgKind::Enum(Box::leak(v.into_boxed_slice()))
        }
        "flag" => ArgKind::Flag,
        other => return Err(bad(&format!("type inconnu : {}", esc(other)))),
    };
    if matches!(kind, ArgKind::Flag) && a.required {
        return Err(bad("un drapeau ne peut pas être obligatoire"));
    }
    Ok(ArgSpec { short, name: leak(a.name), kind, required: a.required, help: leak(a.help) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<(String, Vec<ToolSpec>), String> {
        let raw: RawManifest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        validate(raw, "demo", &["ps", "grep", "logs"], 4)
    }

    fn tool(extra: &str) -> String {
        format!(r#"{{"abi":1,"name":"demo","version":"1.0.0","tools":[{{"name":"demo-x","summary":"s","effect":"read"{extra}}}]}}"#)
    }

    #[test]
    fn accepts_a_well_formed_manifest() {
        let m = r#"{"abi":1,"name":"demo","version":"0.1.0","tools":[{"name":"demo-get","summary":"lire","effect":"probe","output":"jsonl","caps":["http","http"],
            "args":[{"name":"url","short":"u","kind":"str","pattern":"https://[a-z.]+/[a-z/]*","required":true,"help":"URL"},
                    {"name":"since","kind":"duration","max_s":3600},{"name":"n","kind":"int","min":1,"max":10},
                    {"name":"mode","kind":"enum","values":["a","b"]},{"name":"json","kind":"flag"}]}]}"#;
        let (v, tools) = parse(m).expect("valide");
        assert_eq!(v, "0.1.0");
        let s = &tools[0];
        assert_eq!((s.name, s.effect, s.caps.len(), s.args.len()), ("demo-get", Effect::Probe, 1, 5));
    }

    // ── cas d'attaque : chaque manifeste doit être refusé ──
    #[test]
    fn shadowing_a_builtin_or_applet_is_refused() {
        for name in ["ps", "grep", "logs"] {
            let m = format!(r#"{{"abi":1,"name":"demo","version":"1","tools":[{{"name":"{name}","summary":"s","effect":"read"}}]}}"#);
            assert!(parse(&m).expect_err("refus attendu").contains("réservé"), "{name}");
        }
    }

    #[test]
    fn write_effects_unknown_caps_and_bad_names_are_refused() {
        let bad = [
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"demo-x","summary":"s","effect":"write"}]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"demo-x","summary":"s","effect":"read","caps":["exec"]}]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"demo-x","summary":"s","effect":"read","caps":["sql-rw"]}]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"Demo","summary":"s","effect":"read"}]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"../x","summary":"s","effect":"read"}]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"demo-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx","summary":"s","effect":"read"}]}"#,
            r#"{"abi":2,"name":"demo","version":"1","tools":[{"name":"demo-x","summary":"s","effect":"read"}]}"#,
            r#"{"abi":1,"name":"autre","version":"1","tools":[{"name":"demo-x","summary":"s","effect":"read"}]}"#,
            r#"{"abi":1,"name":"demo","version":"1 ; rm","tools":[{"name":"demo-x","summary":"s","effect":"read"}]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"demo-x","summary":"s","effect":"read"},{"name":"demo-x","summary":"s","effect":"read"}]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"demo-x","summary":"a\u001b[2Jb","effect":"read"}]}"#,
            r#"{"abi":1,"name":"demo","version":"1","tools":[{"name":"demo-x","summary":"s","effect":"read","extra":1}]}"#,
        ];
        for m in bad {
            assert!(parse(m).is_err(), "accepté à tort : {m}");
        }
        let five = (0..5).map(|i| format!(r#"{{"name":"demo-{i}","summary":"s","effect":"read"}}"#)).collect::<Vec<_>>().join(",");
        assert!(parse(&format!(r#"{{"abi":1,"name":"demo","version":"1","tools":[{five}]}}"#)).is_err(), "trop d'outils");
    }

    #[test]
    fn costly_or_malformed_arguments_are_refused() {
        let bad = [
            r#","args":[{"name":"x","kind":"str","pattern":"a{1000}{1000}"}]"#,
            r#","args":[{"name":"x","kind":"str","pattern":"("}]"#,
            r#","args":[{"name":"x","kind":"str"}]"#,
            r#","args":[{"name":"help","kind":"flag"}]"#,
            r#","args":[{"name":"x","short":"h","kind":"flag"}]"#,
            r#","args":[{"name":"x","short":"ab","kind":"flag"}]"#,
            r#","args":[{"name":"x","kind":"flag","required":true}]"#,
            r#","args":[{"name":"x","kind":"int","min":5,"max":1}]"#,
            r#","args":[{"name":"x","kind":"duration","max_s":99999999}]"#,
            r#","args":[{"name":"x","kind":"enum","values":["a b"]}]"#,
            r#","args":[{"name":"x","kind":"blob"}]"#,
            r#","args":[{"name":"x","kind":"flag"},{"name":"x","kind":"flag"}]"#,
        ];
        for a in bad {
            assert!(parse(&tool(a)).is_err(), "accepté à tort : {a}");
        }
        let long = "a".repeat(MAX_PATTERN + 1);
        assert!(parse(&tool(&format!(r#","args":[{{"name":"x","kind":"str","pattern":"{long}"}}]"#))).is_err());
        let many = (0..=MAX_ARGS).map(|i| format!(r#"{{"name":"a{i}","kind":"flag"}}"#)).collect::<Vec<_>>().join(",");
        assert!(parse(&tool(&format!(r#","args":[{many}]"#))).is_err());
    }
}

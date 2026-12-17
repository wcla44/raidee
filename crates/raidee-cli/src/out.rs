//! Sorties : tableaux pour les humains, JSON pour les machines, messages sur stderr.

use raidee_cli_kit::{ColorWhen, Output, style};
use std::io::IsTerminal;

/// Applique `--color` (anstream gère `NO_COLOR`, `CLICOLOR_FORCE` et les non-terminaux).
pub fn set_color(c: ColorWhen) {
    match c {
        ColorWhen::Always => anstream::ColorChoice::Always.write_global(),
        ColorWhen::Never => anstream::ColorChoice::Never.write_global(),
        ColorWhen::Auto => {}
    }
}

/// Format effectif.
#[derive(Clone, Copy)]
pub enum Fmt {
    /// Tableau.
    Table,
    /// JSON.
    Json,
}

impl From<Output> for Fmt {
    fn from(o: Output) -> Fmt {
        match o {
            Output::Auto if std::io::stdout().is_terminal() => Fmt::Table,
            Output::Table => Fmt::Table,
            _ => Fmt::Json,
        }
    }
}

impl Fmt {
    /// JSON ?
    pub fn is_json(self) -> bool {
        matches!(self, Fmt::Json)
    }
}

/// Texte en couleur de marque.
pub fn brand(s: &str) -> String {
    format!("{}{s}{}", style::BRAND.render(), style::BRAND.render_reset())
}

/// Succès (stderr).
pub fn ok(msg: &str) {
    anstream::eprintln!("{}✓{} {msg}", style::OK.render(), style::OK.render_reset());
}

/// Erreur (stderr).
pub fn err(msg: &str) {
    anstream::eprintln!("{}✗{} {msg}", style::ERR.render(), style::ERR.render_reset());
}

/// Pied de résultat d'une mission (stderr).
pub fn footer(exit: i64, ms: u64, raidlet: &str, truncated: bool, redactions: u64) {
    let (st, sym) = if exit == 0 { (style::OK, "✓") } else { (style::WARN, "!") };
    let mut extra = String::new();
    if truncated {
        extra.push_str(" · sortie tronquée");
    }
    if redactions > 0 {
        extra.push_str(&format!(" · {redactions} caviardage(s)"));
    }
    anstream::eprintln!(
        "{}{sym} exit={exit}{} {}· {ms} ms · {raidlet}{extra}{}",
        st.render(),
        st.render_reset(),
        style::DIM.render(),
        style::DIM.render_reset()
    );
}

/// Tableau aligné (ou JSON brut).
pub fn table(fmt: Fmt, headers: &[&str], rows: Vec<Vec<String>>, json: &serde_json::Value) {
    if fmt.is_json() {
        println!("{}", serde_json::to_string_pretty(json).unwrap_or_default());
        return;
    }
    let mut w: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            if let Some(x) = w.get_mut(i) {
                *x = (*x).max(c.chars().count());
            }
        }
    }
    let line = |cells: Vec<String>| {
        cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<width$}", width = w.get(i).copied().unwrap_or(0)))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    anstream::println!("{}{}{}", style::DIM.render(), line(headers.iter().map(|h| h.to_string()).collect()), style::DIM.render_reset());
    for r in rows {
        anstream::println!("{}", line(r));
    }
}

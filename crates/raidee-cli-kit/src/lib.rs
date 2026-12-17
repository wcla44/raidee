//! Socle commun des trois CLI (`raidee`, `raidee-server`, `raidlet`).
//!
//! Tout ce qui fait qu'elles se ressemblent : options globales, palette de couleurs et symboles,
//! formats de sortie, codes de sortie, génération de complétion. Voir `docs/cli.md`.
//!
//! Règles :
//! - **la sortie standard est pour les données**, l'erreur standard pour le reste (progression,
//!   avertissements, conseils) : `raidee … -o json | jq` doit toujours marcher ;
//! - **pas de couleur hors d'un terminal**, et jamais si `NO_COLOR` est défini (`CLICOLOR_FORCE=1`
//!   force les couleurs) : `anstream` s'en charge ;
//! - **la couleur ne porte jamais seule l'information** : toujours un symbole ou un mot avec.

use clap::{Args, ValueEnum};

/// Options présentes sur toutes les commandes des trois CLI.
#[derive(Debug, Clone, Args)]
pub struct GlobalArgs {
    /// Format de sortie.
    #[arg(short = 'o', long, global = true, value_enum, default_value_t = Output::Auto, env = "RAIDEE_OUTPUT")]
    pub output: Output,
    /// Couleurs.
    #[arg(long, global = true, value_enum, default_value_t = ColorWhen::Auto, env = "RAIDEE_COLOR")]
    pub color: ColorWhen,
    /// Plus de détails sur l'erreur standard (répétable : -vv).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// N'afficher que les données (pas de conseils, pas de progression).
    #[arg(short, long, global = true)]
    pub quiet: bool,
}

/// Format de sortie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Output {
    /// `table` dans un terminal, `json` sinon.
    Auto,
    /// Tableau aligné, pour les humains.
    Table,
    /// Un document JSON.
    Json,
    /// Un objet JSON par ligne (flux, `jq`).
    Jsonl,
    /// YAML.
    Yaml,
}

/// Quand colorer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorWhen {
    /// Si la sortie est un terminal et que `NO_COLOR` n'est pas défini.
    Auto,
    /// Toujours.
    Always,
    /// Jamais.
    Never,
}

/// Codes de sortie, communs aux trois CLI et stables (scripts, CI, agents IA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    /// Succès.
    Ok = 0,
    /// Erreur générique.
    Error = 1,
    /// Mauvais usage (arguments).
    Usage = 2,
    /// Refusé par la policy du serveur.
    Denied = 3,
    /// En attente d'une validation humaine (anneau `native`).
    Pending = 4,
    /// Cible ou raidlet injoignable.
    Unreachable = 5,
    /// Le script de la mission a échoué (son propre code est dans la sortie).
    MissionFailed = 6,
    /// Délai dépassé.
    Timeout = 124,
    /// Refusé par le raidlet (mission invalide, protections dégradées).
    Refused = 125,
}

/// La palette des CLI. Les couleurs d'état sont réservées à l'état ; la couleur de marque ne sert
/// qu'à mettre en avant les noms (cibles, raidlets) et les titres. Voir `docs/brand.md`.
pub mod style {
    use anstyle::{AnsiColor, Color, RgbColor, Style};

    /// Couleur de marque (« ray ») : noms de cibles et de raidlets, titres.
    pub const BRAND: Style = Style::new().fg_color(Some(Color::Rgb(RgbColor(0x4C, 0x6F, 0xFF)))).bold();
    /// Succès, sain.
    pub const OK: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green)));
    /// Avertissement, dégradé, en attente de validation.
    pub const WARN: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow)));
    /// Erreur, refus.
    pub const ERR: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Red))).bold();
    /// Métadonnées secondaires (durées, identifiants, horodatages).
    pub const DIM: Style = Style::new().dimmed();
    /// Commandes à copier dans les conseils (« prochaine étape : … »).
    pub const CMD: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Cyan)));

    /// Symboles d'état, avec repli ASCII (`RAIDEE_ASCII=1` ou terminal sans UTF-8).
    pub fn symbol(kind: Kind, ascii: bool) -> &'static str {
        match (kind, ascii) {
            (Kind::Ok, false) => "✓",
            (Kind::Warn, false) => "!",
            (Kind::Err, false) => "✗",
            (Kind::Pending, false) => "◷",
            (Kind::Info, false) => "•",
            (Kind::Ok, true) => "ok",
            (Kind::Warn, true) => "!!",
            (Kind::Err, true) => "xx",
            (Kind::Pending, true) => "..",
            (Kind::Info, true) => "-",
        }
    }

    /// Nature d'un message.
    #[derive(Debug, Clone, Copy)]
    pub enum Kind {
        /// Succès.
        Ok,
        /// Avertissement.
        Warn,
        /// Erreur.
        Err,
        /// En attente.
        Pending,
        /// Information.
        Info,
    }
}

/// Styles de l'aide clap, alignés sur la palette.
pub fn help_styles() -> clap::builder::Styles {
    use anstyle::{AnsiColor, Color, Style};
    clap::builder::Styles::styled()
        .header(style::BRAND)
        .usage(style::BRAND)
        .literal(Style::new().fg_color(Some(Color::Ansi(AnsiColor::Cyan))).bold())
        .placeholder(Style::new().fg_color(Some(Color::Ansi(AnsiColor::Cyan))))
        .error(style::ERR)
        .valid(style::OK)
        .invalid(style::WARN)
}

/// Shells pris en charge par `… completion <shell>`.
pub use clap_complete::Shell;

/// Écrit le script de complétion de `cmd` pour `shell` sur la sortie standard.
pub fn print_completion(shell: Shell, cmd: &mut clap::Command) {
    let name = cmd.get_name().to_string();
    clap_complete::generate(shell, cmd, name, &mut std::io::stdout());
}

/// Message « pas encore implémenté » homogène pour le squelette.
pub fn todo(what: &str) -> std::process::ExitCode {
    anstream::eprintln!(
        "{}{}{} {what} : pas encore implémenté (voir docs/roadmap.md)",
        style::WARN.render(),
        style::symbol(style::Kind::Warn, false),
        style::WARN.render_reset()
    );
    std::process::ExitCode::from(Exit::Error as u8)
}

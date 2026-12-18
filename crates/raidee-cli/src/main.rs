//! `raidee` : la CLI des humains (et des scripts) pour piloter un `raidee-server`.
//!
//! Elle parle **uniquement** au serveur, en HTTPS (`/api/v1`, jeton utilisateur), avec les mêmes
//! droits et le même audit que le MCP des agents IA. Elle ne parle jamais directement à un raidlet.
//! Voir `docs/cli.md`.

mod client;
mod out;

use clap::{Args, CommandFactory, Parser, Subcommand};
use client::{CallError, Client};
use raidee_cli_kit::{Exit, GlobalArgs, Output, Shell, help_styles, print_completion, todo};
use serde_json::json;
use std::io::{BufRead, Write};
use std::process::ExitCode;

/// raidee : voir la prod sans y toucher.
#[derive(Parser)]
#[command(name = "raidee", version, styles = help_styles(), propagate_version = true,
          after_help = "Documentation : docs/cli.md · Codes de sortie : 0 ok, 3 refusé, 4 en attente, 5 injoignable, 6 mission en échec, 124 délai, 125 refus du raidlet")]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,
    /// Contexte (serveur) à utiliser, au lieu du contexte courant.
    #[arg(long, global = true, env = "RAIDEE_CONTEXT")]
    context: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    // --- connexion ---------------------------------------------------------------------------
    /// Se connecter à un raidee-server (crée ou met à jour un contexte).
    Login(Login),
    /// Oublier les identifiants du contexte courant.
    Logout,
    /// Gérer les contextes (un par serveur, comme kubectl).
    #[command(subcommand)]
    Context(ContextCmd),
    /// État du serveur, des raidlets et des cibles, en une vue.
    Status,

    // --- diagnostic ----------------------------------------------------------------------------
    /// Lister les cibles visibles.
    Targets(TargetsArgs),
    /// Détails d'une cible : capacités, outils, policy, santé.
    Describe {
        /// Cible.
        target: String,
    },
    /// Lister les outils d'une cible (ou l'aide d'un outil).
    Tools {
        /// Cible.
        target: String,
        /// Outil dont afficher l'aide.
        tool: Option<String>,
    },
    /// Exécuter un script sur une cible (une mission).
    Run(RunArgs),
    /// Shell interactif sur une cible : chaque ligne est une mission.
    Sh {
        /// Cible.
        target: String,
    },
    /// État d'une cible, ou ce qui a changé.
    Snapshot {
        /// Cible.
        target: String,
        /// Ne montrer que les changements depuis (ex. 24h).
        #[arg(long)]
        diff: Option<String>,
    },
    /// Alertes en cours, toutes sources, avec la cible associée.
    Alerts {
        /// Filtre d'étiquettes (k=v, k=~re), répétable.
        #[arg(short = 'l', long = "label")]
        labels: Vec<String>,
    },
    /// Constatations des raidlets.
    Findings {
        /// Depuis (ex. 2h).
        #[arg(long)]
        since: Option<String>,
        /// Suivre en continu.
        #[arg(short, long)]
        follow: bool,
    },

    // --- gouvernance ---------------------------------------------------------------------------
    /// Inbox des actions en écriture proposées (par un agent ou un humain) : voir, approuver, refuser.
    #[command(subcommand, visible_alias = "approvals")]
    Inbox(InboxCmd),
    /// Journal d'audit.
    Audit(AuditArgs),
    /// Politiques d'application des écritures, par groupe (environnement) ou par raidlet.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Groupes de raidlets (environnements : prod, staging…) et leur politique d'écriture.
    #[command(subcommand)]
    Group(GroupCmd),
    /// Groupes, politiques et placements décrits « as code » : exporter, comparer, appliquer.
    #[command(subcommand)]
    Inventory(InventoryCmd),

    // --- administration ------------------------------------------------------------------------
    /// Jetons d'enrôlement des raidlets.
    #[command(subcommand, name = "join-token")]
    JoinToken(JoinTokenCmd),
    /// Raidlets enrôlés.
    #[command(subcommand)]
    Raidlet(RaidletCmd),
    /// Utilisateurs et leurs jetons.
    #[command(subcommand)]
    User(UserCmd),
    /// Relire la sortie enregistrée d'une mission (admin, ou l'auteur de la mission).
    Mission {
        /// Id de la mission (voir `raidee audit`).
        id: String,
    },
    /// Vos jetons d'accès : lister, en créer un de plus, renouveler celui-ci, révoquer.
    #[command(subcommand)]
    Token(TokenCmd),

    // --- intégration ---------------------------------------------------------------------------
    /// Brancher un agent IA (Claude Code, Codex…) sur raidee.
    #[command(subcommand)]
    Mcp(McpCmd),
    /// Vérifier les mises à jour de toute la flotte (CLI, serveur, raidlets) ou mettre à jour cette CLI.
    Upgrade {
        /// Seulement vérifier (code 10 si quelque chose est à mettre à jour).
        #[arg(long)]
        check: bool,
        /// Ne pas demander de confirmation.
        #[arg(short, long)]
        yes: bool,
    },
    /// Releases signées (poste du développeur) : clé, construction, publication sur un serveur.
    #[command(subcommand)]
    Release(ReleaseCmd),
    /// Script d'autocomplétion pour votre shell.
    Completion {
        /// Shell.
        shell: Shell,
    },
    /// Diagnostiquer la configuration du client et la connexion au serveur.
    Doctor,
}

#[derive(Args)]
struct Login {
    /// URL du serveur (https://raidee.example.internal:8443).
    url: String,
    /// Lire le jeton depuis un fichier (sinon : demande interactive, ou SSO plus tard).
    #[arg(long)]
    token_file: Option<std::path::PathBuf>,
    /// Empreinte attendue du serveur (sha256:…) : serveur joint en direct (certificat auto-signé).
    #[arg(long, conflicts_with = "ca")]
    fingerprint: Option<String>,
    /// Vérifier le serveur par une autorité de certification : `system` ou un fichier PEM
    /// (serveur derrière un proxy qui termine TLS, ingress).
    #[arg(long)]
    ca: Option<String>,
    /// Nom du contexte (défaut : nom d'hôte du serveur).
    #[arg(long)]
    name: Option<String>,
    /// Clé publique de release à épingler (pour `raidee upgrade`).
    #[arg(long)]
    release_key: Option<String>,
}

#[derive(Subcommand)]
enum ContextCmd {
    /// Lister les contextes.
    Ls,
    /// Choisir le contexte courant.
    Use {
        /// Nom.
        name: String,
    },
    /// Supprimer un contexte.
    Rm {
        /// Nom.
        name: String,
    },
}

#[derive(Args)]
struct TargetsArgs {
    /// Filtrer par nature (node, k8s, prometheus, loki, graylog, postgres…).
    #[arg(long)]
    kind: Option<String>,
    /// Filtrer par raidlet.
    #[arg(long)]
    raidlet: Option<String>,
    /// Sélecteur d'étiquettes (env=prod,zone=eu).
    #[arg(short = 'l', long)]
    selector: Option<String>,
}

#[derive(Args)]
struct RunArgs {
    /// Cible.
    target: String,
    /// Script (après `--`), ou `-` pour le lire sur l'entrée standard.
    #[arg(last = true, required = true)]
    script: Vec<String>,
    /// Délai maximal.
    #[arg(long, default_value = "30s")]
    timeout: String,
    /// Anneau : sandbox (défaut) ou native (validation humaine requise).
    #[arg(long, default_value = "sandbox", value_parser = ["sandbox", "native"])]
    ring: String,
    /// Justification, montrée au validateur (anneau native) et inscrite à l'audit.
    #[arg(long)]
    reason: Option<String>,
}

#[derive(Subcommand)]
enum ReleaseCmd {
    /// Créer la clé de release (à garder HORS de la prod) ; affiche la clé publique à épingler.
    Keygen {
        /// Fichier de la clé privée (créé en 0600, jamais écrasé).
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Construire une release : copie les binaires et écrit le manifeste signé.
    Build {
        /// Clé privée de release.
        #[arg(long)]
        key: std::path::PathBuf,
        /// Version (MAJEUR.MINEUR.CORRECTIF) ; chaque binaire doit l'annoncer dans `--version`.
        #[arg(long)]
        version: String,
        /// Dossier de sortie.
        #[arg(long)]
        out: std::path::PathBuf,
        /// Binaires : `<composant>=<chemin>` (raidlet, raidee-executor, raidee-server, raidee).
        #[arg(required = true)]
        files: Vec<String>,
    },
    /// Publier une release construite sur le serveur du contexte (admin).
    Publish {
        /// Dossier produit par `raidee release build`.
        dir: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum InboxCmd {
    /// Propositions (défaut : en attente).
    Ls {
        /// Toutes, quel que soit leur état.
        #[arg(long, conflicts_with = "status")]
        all: bool,
        /// Filtrer par état (pending, approved, running, done, failed, rejected, expired).
        #[arg(long)]
        status: Option<String>,
    },
    /// Détail d'une proposition : script exact, motif, risque, retour arrière, résultat.
    Show {
        /// Identifiant (p-…).
        id: String,
    },
    /// Approuver (après relecture) : l'action est exécutée en root sur la cible.
    Approve {
        /// Identifiant.
        id: String,
        /// Ne pas demander de confirmation.
        #[arg(short, long)]
        yes: bool,
        /// Note de décision.
        #[arg(long)]
        note: Option<String>,
        /// Ne pas attendre le résultat.
        #[arg(long)]
        no_wait: bool,
    },
    /// Refuser.
    Reject {
        /// Identifiant.
        id: String,
        /// Motif (transmis au proposant).
        #[arg(long)]
        note: Option<String>,
    },
    /// Attendre qu'une proposition soit terminée et afficher son résultat.
    Wait {
        /// Identifiant.
        id: String,
        /// Attente maximale.
        #[arg(long, default_value = "300s")]
        timeout: String,
    },
    /// Proposer soi-même une action en écriture (un autre humain devra l'approuver).
    Propose {
        /// Cible.
        target: String,
        /// Motif (obligatoire).
        #[arg(long)]
        reason: String,
        /// Risque.
        #[arg(long, default_value = "")]
        risk: String,
        /// Retour arrière.
        #[arg(long, default_value = "")]
        rollback: String,
        /// Script (ou `-` pour lire l'entrée standard).
        #[arg(trailing_var_arg = true, required = true)]
        script: Vec<String>,
    },
}

#[derive(Args)]
struct AuditArgs {
    /// Filtrer par cible.
    #[arg(long)]
    target: Option<String>,
    /// Filtrer par principal (utilisateur ou agent IA).
    #[arg(long)]
    user: Option<String>,
    /// Depuis (ex. 24h).
    #[arg(long)]
    since: Option<String>,
    /// Vérifier la chaîne de hachage (serveur et raidlets) au lieu de lister.
    #[arg(long)]
    verify: bool,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Politiques explicites, et groupe et politique effective de chaque raidlet.
    Ls,
    /// Fixer qui applique les écritures d'une portée (admin).
    Set {
        /// `group:<environnement>` ou `raidlet:<nom>` (le raidlet l'emporte sur son groupe).
        scope: String,
        /// off : aucune écriture · human : un humain approuve (défaut) · danger : l'agent applique
        /// lui-même · inherit : effacer (hériter du groupe, puis du défaut).
        #[arg(value_parser = ["off", "human", "danger", "inherit"])]
        apply: String,
    },
}

#[derive(Subcommand)]
enum GroupCmd {
    /// Groupes, politique effective et membres.
    Ls,
    /// Créer un groupe (admin).
    Create {
        /// Nom.
        name: String,
        /// Description.
        #[arg(long, default_value = "")]
        description: String,
        /// Politique d'écriture du groupe (défaut : human).
        #[arg(long, value_parser = ["off", "human", "danger"])]
        apply: Option<String>,
    },
    /// Modifier un groupe (admin).
    Set {
        /// Nom.
        name: String,
        /// Nouvelle description.
        #[arg(long)]
        description: Option<String>,
        /// Politique d'écriture ; inherit : revenir au défaut (human).
        #[arg(long, value_parser = ["off", "human", "danger", "inherit"])]
        apply: Option<String>,
    },
    /// Supprimer un groupe vide (admin ; jamais `default`).
    Rm {
        /// Nom.
        name: String,
    },
}

#[derive(Subcommand)]
enum InventoryCmd {
    /// Écrire l'état actuel en TOML (point de départ du fichier versionné).
    Export,
    /// Montrer ce que `apply` changerait, sans rien changer (code 10 s'il y a une dérive).
    Diff(InventoryFile),
    /// Appliquer un inventaire, tout ou rien (admin).
    Apply(InventoryFile),
}

#[derive(clap::Args)]
struct InventoryFile {
    /// Fichier TOML (`-` : entrée standard).
    #[arg(short = 'f', long = "file")]
    file: String,
    /// Le fichier décrit TOUT : supprimer les groupes qu'il ne déclare pas, remettre dans
    /// `default` (sans surcharge) les raidlets qu'il ne déclare pas.
    #[arg(long)]
    prune: bool,
}

#[derive(Subcommand)]
enum JoinTokenCmd {
    /// Créer un jeton d'enrôlement (usage unique).
    Create {
        /// Nom attendu du raidlet.
        name: String,
        /// Durée de validité.
        #[arg(long, default_value = "1h")]
        ttl: String,
        /// Approuver automatiquement l'enrôlement (sinon : `raidee raidlet approve`).
        #[arg(long)]
        auto_approve: bool,
        /// Groupe d'arrivée (sinon : le placement déclaré par l'inventaire, puis `default`).
        #[arg(long)]
        group: Option<String>,
    },
    /// Lister les jetons actifs.
    Ls,
    /// Révoquer un jeton.
    Revoke {
        /// Nom ou identifiant.
        name: String,
    },
}

#[derive(Subcommand)]
enum RaidletCmd {
    /// Lister les raidlets (version, santé, cibles, dernière connexion).
    Ls,
    /// Approuver un raidlet en attente d'enrôlement.
    Approve {
        /// Nom.
        name: String,
    },
    /// Révoquer un raidlet (coupe la connexion, refuse ses clés).
    Revoke {
        /// Nom.
        name: String,
    },
    /// Ranger un raidlet dans un groupe (environnement : prod, staging, dev…), même avant son
    /// enrôlement.
    Group {
        /// Nom du raidlet.
        name: String,
        /// Groupe.
        group: String,
    },
}

#[derive(Subcommand)]
enum UserCmd {
    /// Créer un utilisateur et afficher son jeton.
    Add {
        /// Nom.
        name: String,
        /// Rôle.
        #[arg(long, default_value = "operator", value_parser = ["viewer", "operator", "approver", "admin"])]
        role: String,
    },
    /// Lister les utilisateurs.
    Ls,
    /// Supprimer un utilisateur.
    Rm {
        /// Nom.
        name: String,
    },
    /// Émettre un nouveau jeton (l'ancien est révoqué).
    Token {
        /// Nom.
        name: String,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Lister vos jetons (id, étiquette, création ; « * » = celui de ce contexte).
    Ls,
    /// Créer un jeton de plus (autre poste, CI…) et l'afficher, une seule fois.
    Create {
        /// Étiquette (a-z A-Z 0-9 - _ .).
        #[arg(long, default_value = "default")]
        label: String,
    },
    /// Remplacer le jeton de ce contexte par un nouveau (enregistré dans le contexte).
    Rotate,
    /// Révoquer un de vos jetons.
    Revoke {
        /// Id du jeton (`tk-…`, voir `raidee token ls`).
        id: String,
    },
}

#[derive(Subcommand)]
enum McpCmd {
    /// Afficher (ou exécuter avec --apply) la commande qui branche un agent IA sur raidee.
    Install {
        /// Client.
        #[arg(value_parser = ["claude", "codex", "generic"])]
        client: String,
        /// Exécuter la commande au lieu de l'afficher.
        #[arg(long)]
        apply: bool,
    },
    /// Pont MCP sur stdio, pour les clients qui ne parlent pas HTTP.
    Stdio,
}

fn code(e: Exit) -> ExitCode {
    ExitCode::from(e as u8)
}

fn fail(e: CallError) -> ExitCode {
    out::err(&e.0);
    code(e.1)
}

fn secs(v: &str) -> Result<i64, CallError> {
    let (n, u) = v.split_at(v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len()));
    let n: i64 = n.parse().map_err(|_| CallError(format!("durée invalide : {v}"), Exit::Usage))?;
    Ok(n * match u {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(CallError(format!("durée invalide : {v}"), Exit::Usage)),
    })
}

fn login(a: Login) -> Result<ExitCode, CallError> {
    let trust = client::Trust::from_flags(a.fingerprint, a.ca)?;
    let token = match a.token_file {
        Some(f) => std::fs::read_to_string(&f).map_err(|e| CallError(format!("{} : {e}", f.display()), Exit::Usage))?.trim().to_string(),
        None => match std::env::var("RAIDEE_TOKEN") {
            Ok(t) => t,
            Err(_) => {
                eprint!("jeton : ");
                let mut t = String::new();
                std::io::stdin().lock().read_line(&mut t).map_err(|e| CallError(e.to_string(), Exit::Usage))?;
                t.trim().to_string()
            }
        },
    };
    let name = a.name.unwrap_or_else(|| a.url.trim_start_matches("https://").split([':', '/']).next().unwrap_or("raidee").to_string());
    let c = Client::new(&a.url, &trust, &token)?;
    let me = c.get("/api/v1/whoami")?;
    let mut cfg = client::load();
    let release_key = a.release_key.clone().or_else(|| cfg.contexts.get(&name).and_then(|c| c.release_key.clone()));
    let (fingerprint, ca) = trust.to_context();
    cfg.contexts.insert(name.clone(), client::Context { url: a.url.clone(), fingerprint, ca, release_key });
    cfg.current = Some(name.clone());
    client::save(&cfg).map_err(|e| CallError(e, Exit::Error))?;
    client::set_token(&name, Some(&token)).map_err(|e| CallError(e, Exit::Error))?;
    out::ok(&format!(
        "connecté à {} en tant que {} ({}) — contexte « {name} »",
        a.url,
        me["name"].as_str().unwrap_or("?"),
        me["role"].as_str().unwrap_or("?")
    ));
    Ok(ExitCode::SUCCESS)
}

fn run(c: &Client, target: &str, script: &str, timeout: &str, quiet: bool) -> Result<ExitCode, CallError> {
    let r = c.post("/api/v1/run", &json!({"target": target, "script": script, "timeout_s": secs(timeout)?}))?;
    let exit = r["exit"].as_i64().unwrap_or(1);
    print!("{}", r["stdout"].as_str().unwrap_or(""));
    let _ = std::io::stdout().flush();
    eprint!("{}", r["stderr"].as_str().unwrap_or(""));
    if !quiet {
        out::footer(
            exit,
            r["duration_ms"].as_u64().unwrap_or(0),
            r["raidlet"].as_str().unwrap_or("?"),
            r["truncated"].as_bool().unwrap_or(false),
            r["redactions"].as_u64().unwrap_or(0),
        );
    }
    Ok(if exit == 0 { ExitCode::SUCCESS } else { code(Exit::MissionFailed) })
}

fn mcp_stdio(c: &Client) -> Result<ExitCode, CallError> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| CallError(e.to_string(), Exit::Error))?;
        if line.trim().is_empty() {
            continue;
        }
        match c.mcp(&line) {
            Ok(body) if body.trim().is_empty() => {}
            Ok(body) => {
                let _ = writeln!(stdout, "{}", body.trim());
                let _ = stdout.flush();
            }
            Err(e) => {
                // répondre une erreur JSON-RPC si la requête avait un identifiant
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    if let Some(id) = v.get("id") {
                        let _ = writeln!(stdout, "{}", json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": e.0}}));
                        let _ = stdout.flush();
                    }
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn danger_warning(scope: &str) {
    eprintln!("{} {scope} : les agents appliqueront EUX-MÊMES leurs propositions, sans validation humaine", out::brand("⚠ danger"));
}

fn group(c: &Client, fmt: out::Fmt, cmd: GroupCmd) -> Result<ExitCode, CallError> {
    match cmd {
        GroupCmd::Ls => {
            let r = c.get("/api/v1/groups")?;
            let rows = r["groups"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|g| {
                    let members: Vec<String> = g["members"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|m| {
                            let n = m["name"].as_str().unwrap_or("").to_string();
                            if m["enrolled"].as_bool() == Some(false) { format!("{n}*") } else { n }
                        })
                        .collect();
                    let inherited = if g["apply"].is_null() { " (défaut)" } else { "" };
                    vec![
                        g["name"].as_str().unwrap_or("").into(),
                        format!("{}{inherited}", apply_label(g["effective"].as_str().unwrap_or(""))),
                        members.join(","),
                        g["description"].as_str().unwrap_or("").into(),
                    ]
                })
                .collect();
            out::table(fmt, &["GROUPE", "ÉCRITURES", "MEMBRES", "DESCRIPTION"], rows, &r);
            if !fmt.is_json() {
                eprintln!("* : placé d'avance, pas encore enrôlé");
            }
        }
        GroupCmd::Create { name, description, apply } => {
            c.post("/api/v1/groups", &json!({"name": name, "description": description, "apply": apply}))?;
            if apply.as_deref() == Some("danger") {
                danger_warning(&format!("group:{name}"));
            }
            out::ok(&format!("groupe {name} créé"));
        }
        GroupCmd::Set { name, description, apply } => {
            if description.is_none() && apply.is_none() {
                return Err(CallError("rien à changer : --description et/ou --apply".into(), Exit::Usage));
            }
            if let Some(d) = description {
                c.put(&format!("/api/v1/groups/{name}"), &json!({"description": d}))?;
            }
            if let Some(a) = apply {
                let scope = format!("group:{name}");
                let body = if a == "inherit" { json!({"scope": scope}) } else { json!({"scope": scope, "apply": a}) };
                c.put("/api/v1/policies", &body)?;
                if a == "danger" {
                    danger_warning(&scope);
                }
            }
            out::ok(&format!("groupe {name} modifié"));
        }
        GroupCmd::Rm { name } => {
            c.delete(&format!("/api/v1/groups/{name}"))?;
            out::ok(&format!("groupe {name} supprimé"));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// En-tête du fichier exporté : le format se documente lui-même.
const INVENTORY_HEADER: &str = "\
# raidee inventory (ADR 0021) — apply with: raidee inventory apply -f <file> [--prune]
#
# [groups.<name>]      description = \"…\", apply = \"off\" | \"human\" | \"danger\" (absent: human)
# [raidlets.<name>]    group = \"<group>\" (absent: default), apply = override (absent: inherit the group)
#
# A raidlet declared here lands in its group when it enrolls; one that is not declared lands in
# the group of its join token, else in `default`.

";

fn read_inventory(f: &InventoryFile) -> Result<serde_json::Value, CallError> {
    let text = if f.file == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| CallError(format!("stdin : {e}"), Exit::Usage))?;
        s
    } else {
        std::fs::read_to_string(&f.file).map_err(|e| CallError(format!("{} : {e}", f.file), Exit::Usage))?
    };
    // le serveur valide (champs inconnus, modes, noms) ; ici, seulement la syntaxe TOML
    let v: toml::Value = toml::from_str(&text).map_err(|e| CallError(format!("{} : TOML invalide : {e}", f.file), Exit::Usage))?;
    serde_json::to_value(v).map_err(|e| CallError(e.to_string(), Exit::Error))
}

fn print_changes(changes: &serde_json::Value, applied: bool) {
    let list = changes.as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        out::ok("rien à changer : l'inventaire est appliqué");
        return;
    }
    for ch in &list {
        let (op, kind, name) = (ch["op"].as_str().unwrap_or(""), ch["kind"].as_str().unwrap_or(""), ch["name"].as_str().unwrap_or(""));
        let show = |v: &serde_json::Value| v.as_str().map(str::to_string).unwrap_or_else(|| "(hérite)".into());
        let (sign, line) = match (op, kind) {
            ("create", _) => ("+", format!("groupe {name}")),
            ("delete", _) => ("-", format!("groupe {name}")),
            (_, "description") => ("~", format!("{name} : description « {} » → « {} »", show(&ch["from"]), show(&ch["to"]))),
            (_, "placement") => ("~", format!("{name} : groupe {} → {}", show(&ch["from"]), show(&ch["to"]))),
            _ => ("~", format!("{name} : écritures {} → {}", show(&ch["from"]), show(&ch["to"]))),
        };
        println!("{sign} {line}");
        if kind == "policy" && ch["to"].as_str() == Some("danger") {
            danger_warning(name);
        }
    }
    let n = list.len();
    if applied {
        out::ok(&format!("{n} changement(s) appliqué(s)"));
    } else {
        eprintln!("{n} changement(s) prévu(s) ; rien n'a été modifié");
    }
}

fn inventory(c: &Client, json_out: bool, cmd: InventoryCmd) -> Result<ExitCode, CallError> {
    match cmd {
        InventoryCmd::Export => {
            let inv = c.get("/api/v1/inventory")?;
            if json_out {
                println!("{inv}");
            } else {
                // TOML même hors terminal : `raidee inventory export > inventory.toml`
                let t = toml::to_string(&inv).map_err(|e| CallError(e.to_string(), Exit::Error))?;
                print!("{INVENTORY_HEADER}{t}");
            }
            Ok(ExitCode::SUCCESS)
        }
        InventoryCmd::Diff(f) => {
            let body = read_inventory(&f)?;
            let r = c.post(&format!("/api/v1/inventory?dry_run=true&prune={}", f.prune), &body)?;
            if json_out {
                println!("{r}");
            } else {
                print_changes(&r["changes"], false);
            }
            // code 10 s'il y a des différences (comme `upgrade --check`) : détecter une dérive en CI
            let drift = r["changes"].as_array().is_some_and(|a| !a.is_empty());
            Ok(if drift { ExitCode::from(10) } else { ExitCode::SUCCESS })
        }
        InventoryCmd::Apply(f) => {
            let body = read_inventory(&f)?;
            let r = c.post(&format!("/api/v1/inventory?prune={}", f.prune), &body)?;
            if json_out {
                println!("{r}");
            } else {
                print_changes(&r["changes"], true);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn apply_label(m: &str) -> String {
    match m {
        "danger" => "⚠ danger (agent)".into(),
        "human" => "humain".into(),
        "off" => "aucune".into(),
        x => x.into(),
    }
}

fn ts(v: &serde_json::Value) -> String {
    let t = v.as_i64().unwrap_or(0);
    let ago = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) - t).max(0);
    match ago {
        0..60 => format!("il y a {ago} s"),
        60..3600 => format!("il y a {} min", ago / 60),
        3600..86400 => format!("il y a {} h", ago / 3600),
        _ => format!("il y a {} j", ago / 86400),
    }
}

/// Affiche une proposition en détail (le script EXACT, tel qu'il sera exécuté).
fn show_proposal(p: &serde_json::Value) {
    let g = |k: &str| p[k].as_str().unwrap_or("").to_string();
    println!("{} {} · {}", out::brand("◉ proposition"), g("id"), g("status"));
    println!("  cible       {} (raidlet {})", g("target"), g("raidlet"));
    println!("  proposée    par {} · {}", g("proposed_by"), ts(&p["created"]));
    if let Some(by) = p["decided_by"].as_str() {
        println!("  décidée     par {by} · {}", ts(&p["decided_at"]));
    }
    if let Some(n) = p["note"].as_str() {
        println!("  note        {n}");
    }
    println!("\n  motif\n{}", indent(&g("reason")));
    if !g("risk").is_empty() {
        println!("  risque\n{}", indent(&g("risk")));
    }
    if !g("rollback").is_empty() {
        println!("  retour arrière\n{}", indent(&g("rollback")));
    }
    println!("  script (exécuté en root, sha256 {}…)", g("script_sha256").chars().take(16).collect::<String>());
    for l in g("script").lines() {
        println!("    │ {l}");
    }
    if let Some(r) = p.get("result").filter(|r| !r.is_null()) {
        println!();
        if let Some(e) = r.get("error") {
            out::err(&format!("échec : {} : {}", e["code"].as_str().unwrap_or("?"), e["message"].as_str().unwrap_or("")));
        } else {
            print!("{}", r["stdout"].as_str().unwrap_or(""));
            if let Some(e) = r["stderr"].as_str().filter(|e| !e.is_empty()) {
                eprint!("{e}");
            }
            out::footer(
                r["exit"].as_i64().unwrap_or(-1),
                r["duration_ms"].as_u64().unwrap_or(0),
                r["raidlet"].as_str().unwrap_or(""),
                r["truncated"].as_bool().unwrap_or(false),
                r["redactions"].as_u64().unwrap_or(0),
            );
        }
    }
}

fn indent(s: &str) -> String {
    s.lines().map(|l| format!("    {l}\n")).collect()
}

fn proposal_exit(p: &serde_json::Value) -> ExitCode {
    match p["status"].as_str().unwrap_or("") {
        "done" => ExitCode::SUCCESS,
        "pending" | "approved" | "running" => code(Exit::Pending),
        "rejected" | "expired" => code(Exit::Denied),
        _ => code(Exit::MissionFailed),
    }
}

/// `raidee token …` : jetons de l'utilisateur connecté (ADR 0018).
fn token(ctx: Option<&str>, fmt: out::Fmt, cmd: TokenCmd) -> Result<ExitCode, CallError> {
    let c = Client::from_context(ctx)?;
    match cmd {
        TokenCmd::Ls => {
            let r = c.get("/api/v1/me/tokens")?;
            let rows = r
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| {
                    let cur = if x["current"].as_bool().unwrap_or(false) { "*" } else { "" };
                    vec![
                        format!("{}{cur}", x["id"].as_str().unwrap_or("")),
                        x["label"].as_str().unwrap_or("").into(),
                        x["created"].as_i64().map(|t| t.to_string()).unwrap_or_default(),
                    ]
                })
                .collect();
            out::table(fmt, &["ID", "ÉTIQUETTE", "CRÉÉ (epoch)"], rows, &r);
        }
        TokenCmd::Create { label } => {
            let r = c.post("/api/v1/me/tokens", &json!({"label": label}))?;
            eprintln!("jeton {} ({label}) : affiché une seule fois", r["id"].as_str().unwrap_or("?"));
            println!("{}", r["token"].as_str().unwrap_or(""));
        }
        TokenCmd::Rotate => {
            let r = c.post("/api/v1/me/tokens/rotate", &json!({}))?;
            let new = r["token"].as_str().unwrap_or("");
            let id = r["id"].as_str().unwrap_or("?");
            // jeton passé par l'environnement : la CLI ne sait pas où il est rangé, elle l'affiche ;
            // sinon le contexte est mis à jour, faute de quoi l'utilisateur perdrait son accès
            if std::env::var("RAIDEE_TOKEN").is_ok() {
                eprintln!("ancien jeton révoqué ; RAIDEE_TOKEN est à remplacer par :");
                println!("{new}");
            } else {
                let name = ctx.map(str::to_string).or(client::load().current).unwrap_or_default();
                client::set_token(&name, Some(new))
                    .map_err(|e| CallError(format!("jeton renouvelé ({id}) mais non enregistré : {e}\n{new}"), Exit::Error))?;
                out::ok(&format!("jeton renouvelé ({id}), enregistré dans le contexte {name} ; l'ancien est révoqué"));
            }
        }
        TokenCmd::Revoke { id } => {
            let r = c.post(&format!("/api/v1/me/tokens/{id}/revoke"), &json!({}))?;
            out::ok(&format!("jeton {id} révoqué"));
            if r["was_current"].as_bool().unwrap_or(false) {
                eprintln!("c'était le jeton de ce contexte : raidee login avec un autre jeton");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn inbox(c: &Client, fmt: out::Fmt, cmd: InboxCmd) -> Result<ExitCode, CallError> {
    match cmd {
        InboxCmd::Ls { all, status } => {
            let q = if all { String::new() } else { format!("?status={}", status.as_deref().unwrap_or("pending")) };
            let r = c.get(&format!("/api/v1/proposals{q}"))?;
            let rows = r
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| {
                    vec![
                        x["id"].as_str().unwrap_or("").into(),
                        x["status"].as_str().unwrap_or("").into(),
                        x["target"].as_str().unwrap_or("").into(),
                        x["proposed_by"].as_str().unwrap_or("").into(),
                        ts(&x["created"]),
                        x["reason"].as_str().unwrap_or("").lines().next().unwrap_or("").chars().take(60).collect(),
                    ]
                })
                .collect();
            out::table(fmt, &["ID", "ÉTAT", "CIBLE", "PAR", "QUAND", "MOTIF"], rows, &r);
            Ok(ExitCode::SUCCESS)
        }
        InboxCmd::Show { id } => {
            let p = c.get(&format!("/api/v1/proposals/{id}"))?;
            if fmt.is_json() {
                println!("{p}");
            } else {
                show_proposal(&p);
            }
            Ok(ExitCode::SUCCESS)
        }
        InboxCmd::Approve { id, yes, note, no_wait } => {
            let p = c.get(&format!("/api/v1/proposals/{id}"))?;
            if p["status"] != "pending" {
                return Err(CallError(format!("proposition {id} : état {}", p["status"]), Exit::Error));
            }
            if !yes {
                show_proposal(&p);
                eprint!("\nExécuter ce script EN ROOT sur {} ? Tapez « oui » pour approuver : ", p["target"].as_str().unwrap_or("?"));
                let mut l = String::new();
                std::io::stdin().lock().read_line(&mut l).map_err(|e| CallError(e.to_string(), Exit::Usage))?;
                if l.trim() != "oui" {
                    out::err("non approuvée (rien n'a été fait)");
                    return Ok(code(Exit::Denied));
                }
            }
            c.post(&format!("/api/v1/proposals/{id}/approve"), &json!({"note": note}))?;
            out::ok(&format!("proposition {id} approuvée"));
            if no_wait {
                return Ok(ExitCode::SUCCESS);
            }
            let p = c.get(&format!("/api/v1/proposals/{id}?wait=300"))?;
            if fmt.is_json() {
                println!("{p}");
            } else {
                show_proposal(&p);
            }
            Ok(proposal_exit(&p))
        }
        InboxCmd::Reject { id, note } => {
            c.post(&format!("/api/v1/proposals/{id}/reject"), &json!({"note": note}))?;
            out::ok(&format!("proposition {id} refusée"));
            Ok(ExitCode::SUCCESS)
        }
        InboxCmd::Wait { id, timeout } => {
            let p = c.get(&format!("/api/v1/proposals/{id}?wait={}", secs(&timeout)?.min(300)))?;
            if fmt.is_json() {
                println!("{p}");
            } else {
                show_proposal(&p);
            }
            Ok(proposal_exit(&p))
        }
        InboxCmd::Propose { target, reason, risk, rollback, script } => {
            let script = if script == ["-"] {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| CallError(e.to_string(), Exit::Usage))?;
                s
            } else {
                script.join(" ")
            };
            let p = c.post(
                "/api/v1/proposals",
                &json!({"target": target, "script": script, "reason": reason, "risk": risk, "rollback": rollback}),
            )?;
            if fmt.is_json() {
                println!("{p}");
            } else {
                out::ok(&format!("proposition {} · {}", p["id"].as_str().unwrap_or("?"), p["status"].as_str().unwrap_or("?")));
            }
            Ok(proposal_exit(&p))
        }
    }
}

fn upgrade(c: &Client, fmt: out::Fmt, check: bool, yes: bool) -> Result<ExitCode, CallError> {
    use raidee_trust::release::{Manifest, artifact_name, check_artifact, is_newer, replace_binary, verify_manifest};
    let st = c.get("/api/v1/updates")?;
    let avail = st["available"].as_str().map(str::to_string);
    let mine = env!("CARGO_PKG_VERSION");
    let a = avail.clone().unwrap_or_else(|| "—".into());
    let state = |outdated: bool| if outdated { "↑ à mettre à jour".to_string() } else { "✓ à jour".to_string() };
    let cli_out = avail.as_deref().is_some_and(|v| is_newer(v, mine));
    let mut rows = vec![vec!["cli (ce poste)".into(), mine.into(), a.clone(), state(cli_out), "raidee upgrade".into()]];
    let srv_out = st["server"]["outdated"].as_bool() == Some(true);
    rows.push(vec![
        "raidee server".into(),
        st["server"]["version"].as_str().unwrap_or("?").into(),
        a.clone(),
        state(srv_out),
        "sudo raidee server upgrade".into(),
    ]);
    let mut n = usize::from(cli_out) + usize::from(srv_out);
    for r in st["raidlets"].as_array().into_iter().flatten() {
        let out_ = r["outdated"].as_bool() == Some(true);
        n += usize::from(out_);
        let how = if r["in_cluster"].as_bool() == Some(true) {
            format!("helm upgrade raidlet … --set image.tag={a}")
        } else {
            "sudo raidlet upgrade".into()
        };
        let (v, s) = match r["version"].as_str() {
            Some(v) => (v.to_string(), state(out_)),
            None => ("?".into(), "déconnecté".into()),
        };
        rows.push(vec![format!("raidlet {}", r["name"].as_str().unwrap_or("?")), v, a.clone(), s, how]);
    }
    if check || !cli_out {
        out::table(fmt, &["COMPOSANT", "INSTALLÉ", "DISPONIBLE", "ÉTAT", "COMMANDE"], rows, &st);
        if avail.is_none() && !fmt.is_json() {
            eprintln!("aucune release publiée sur ce serveur (raidee release publish)");
        }
        return Ok(if check && n > 0 { ExitCode::from(10) } else { ExitCode::SUCCESS });
    }
    // mise à jour de cette CLI
    let key = c.release_key.clone().ok_or_else(|| {
        CallError("aucune clé de release épinglée : raidee login … --release-key <clé> (ou RAIDEE_RELEASE_KEY)".into(), Exit::Usage)
    })?;
    let m: Manifest = serde_json::from_slice(&c.get_bytes("/updates/manifest.json")?)
        .map_err(|e| CallError(format!("manifeste illisible : {e}"), Exit::Error))?;
    verify_manifest(&key, &m).map_err(|_| CallError("manifeste NON signé par la clé de release épinglée : refus".into(), Exit::Denied))?;
    if !is_newer(&m.version, mine) {
        out::ok(&format!("raidee {mine} est à jour"));
        return Ok(ExitCode::SUCCESS);
    }
    if !yes {
        eprint!("Mettre à jour raidee {mine} → {} ? Tapez « oui » : ", m.version);
        let mut l = String::new();
        std::io::stdin().lock().read_line(&mut l).map_err(|e| CallError(e.to_string(), Exit::Usage))?;
        if l.trim() != "oui" {
            return Ok(code(Exit::Denied));
        }
    }
    let name = artifact_name("raidee");
    let b = c.get_bytes(&format!("/updates/{name}"))?;
    check_artifact(&m, &name, &b).map_err(|e| CallError(e, Exit::Denied))?;
    let exe = std::env::current_exe().map_err(|e| CallError(e.to_string(), Exit::Error))?;
    replace_binary(&exe, &b, &m.version).map_err(|e| CallError(e, Exit::Error))?;
    out::ok(&format!("raidee {} installé ({})", m.version, exe.display()));
    Ok(ExitCode::SUCCESS)
}

fn release(c: Option<&Client>, cmd: ReleaseCmd) -> Result<ExitCode, CallError> {
    use raidee_trust::release::{Artifact, Manifest, artifact_name, sign_manifest};
    use std::os::unix::fs::OpenOptionsExt;
    let io = |e: std::io::Error| CallError(e.to_string(), Exit::Error);
    match cmd {
        ReleaseCmd::Keygen { out } => {
            let k = raidee_trust::Keypair::generate();
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&out).map_err(io)?;
            writeln!(f, "{}", k.secret_b64()).map_err(io)?;
            println!("{}", k.public_b64());
            eprintln!("clé privée : {} (à garder HORS de la prod) · la ligne ci-dessus est la clé publique à épingler :", out.display());
            eprintln!("  server.toml [server] release_key · raidlet.toml [raidlet] release_key · raidee login --release-key");
            Ok(ExitCode::SUCCESS)
        }
        ReleaseCmd::Build { key, version, out, files } => {
            raidee_trust::release::parse_version(&version)
                .ok_or_else(|| CallError("version : MAJEUR.MINEUR.CORRECTIF".into(), Exit::Usage))?;
            let k = raidee_trust::Keypair::from_b64(std::fs::read_to_string(&key).map_err(io)?.trim())
                .map_err(|e| CallError(e.to_string(), Exit::Usage))?;
            std::fs::create_dir_all(&out).map_err(io)?;
            let mut m = Manifest {
                version: version.clone(),
                created: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
                artifacts: Default::default(),
                signature: None,
            };
            for f in files {
                let (comp, path) =
                    f.split_once('=').ok_or_else(|| CallError(format!("attendu <composant>=<chemin> : {f}"), Exit::Usage))?;
                // trois binaires (ADR 0020) : raidee (CLI + server), raidlet, raidee-executor
                if !["raidlet", "raidee-executor", "raidee"].contains(&comp) {
                    return Err(CallError(format!("composant inconnu : {comp}"), Exit::Usage));
                }
                // le binaire doit annoncer la version de la release
                let v = std::process::Command::new(path).arg("--version").output().map_err(io)?;
                if !String::from_utf8_lossy(&v.stdout).split_whitespace().any(|w| w == version) {
                    return Err(CallError(format!("{path} n'annonce pas la version {version}"), Exit::Usage));
                }
                let b = std::fs::read(path).map_err(io)?;
                let name = artifact_name(comp);
                std::fs::write(out.join(&name), &b).map_err(io)?;
                m.artifacts.insert(name, Artifact { sha256: raidee_trust::sha256_hex(&b), size: b.len() as u64 });
            }
            sign_manifest(&k, &mut m);
            std::fs::write(out.join("manifest.json"), serde_json::to_vec_pretty(&m).unwrap_or_default()).map_err(io)?;
            out::ok(&format!("release {version} signée : {} ({} fichier(s))", out.display(), m.artifacts.len()));
            Ok(ExitCode::SUCCESS)
        }
        ReleaseCmd::Publish { dir } => {
            let c = c.ok_or_else(|| CallError("aucun contexte".into(), Exit::Usage))?;
            let raw = std::fs::read(dir.join("manifest.json")).map_err(io)?;
            let m: raidee_trust::release::Manifest = serde_json::from_slice(&raw).map_err(|e| CallError(e.to_string(), Exit::Usage))?;
            for name in m.artifacts.keys() {
                let b = std::fs::read(dir.join(name)).map_err(io)?;
                eprintln!("  ↑ {name} ({} Mio)", b.len() >> 20);
                c.put_bytes(&format!("/api/v1/updates/{name}"), b)?;
            }
            c.put_bytes("/api/v1/updates/manifest.json", raw)?;
            out::ok(&format!("release {} publiée sur {}", m.version, c.url));
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, CallError> {
    let fmt = out::Fmt::from(cli.global.output);
    let ctx = cli.context.as_deref();
    match cli.cmd {
        Cmd::Completion { shell } => {
            print_completion(shell, &mut Cli::command());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Login(a) => login(a),
        Cmd::Logout => {
            let cfg = client::load();
            let name = ctx.map(str::to_string).or(cfg.current).ok_or_else(|| CallError("aucun contexte".into(), Exit::Usage))?;
            client::set_token(&name, None).map_err(|e| CallError(e, Exit::Error))?;
            out::ok(&format!("jeton du contexte « {name} » oublié"));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Context(ContextCmd::Ls) => {
            let cfg = client::load();
            let rows: Vec<Vec<String>> = cfg
                .contexts
                .iter()
                .map(|(n, c)| vec![if cfg.current.as_deref() == Some(n) { "*".into() } else { String::new() }, n.clone(), c.url.clone()])
                .collect();
            out::table(fmt, &["", "CONTEXTE", "URL"], rows, &json!(cfg.contexts));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Context(ContextCmd::Use { name }) => {
            let mut cfg = client::load();
            if !cfg.contexts.contains_key(&name) {
                return Err(CallError(format!("contexte inconnu : {name}"), Exit::Usage));
            }
            cfg.current = Some(name.clone());
            client::save(&cfg).map_err(|e| CallError(e, Exit::Error))?;
            out::ok(&format!("contexte courant : {name}"));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Context(ContextCmd::Rm { name }) => {
            let mut cfg = client::load();
            cfg.contexts.remove(&name);
            if cfg.current.as_deref() == Some(&name) {
                cfg.current = None;
            }
            client::save(&cfg).map_err(|e| CallError(e, Exit::Error))?;
            client::set_token(&name, None).map_err(|e| CallError(e, Exit::Error))?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Status => {
            let c = Client::from_context(ctx)?;
            let me = c.get("/api/v1/whoami")?;
            let rl = c.get("/api/v1/raidlets")?;
            let t = c.get("/api/v1/targets")?;
            let list = rl.as_array().cloned().unwrap_or_default();
            let up = list.iter().filter(|r| r["connected"].as_bool() == Some(true)).count();
            let degraded = list.iter().filter(|r| r["degraded"].as_array().is_some_and(|d| !d.is_empty())).count();
            if fmt.is_json() {
                println!(
                    "{}",
                    json!({"server": me, "raidlets": {"total": list.len(), "connected": up, "degraded": degraded}, "targets": t.as_array().map(|a| a.len())})
                );
            } else {
                println!(
                    "{} {} · {} ({})",
                    out::brand("◉ raidee"),
                    c.url,
                    me["name"].as_str().unwrap_or("?"),
                    me["role"].as_str().unwrap_or("?")
                );
                println!(
                    "  raidlets  {up}/{} connectés{}",
                    list.len(),
                    if degraded > 0 { format!(" · {degraded} dégradé(s)") } else { String::new() }
                );
                println!("  cibles     {}", t.as_array().map(|a| a.len()).unwrap_or(0));
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Targets(a) => {
            let c = Client::from_context(ctx)?;
            let mut t = c.get("/api/v1/targets")?;
            if let Some(arr) = t.as_array_mut() {
                arr.retain(|x| a.kind.as_deref().is_none_or(|k| x["kind"] == k) && a.raidlet.as_deref().is_none_or(|r| x["raidlet"] == r));
            }
            let rows = t
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| {
                    vec![
                        x["target"].as_str().unwrap_or("").into(),
                        x["kind"].as_str().unwrap_or("").into(),
                        x["raidlet"].as_str().unwrap_or("").into(),
                        x["tools"].as_array().into_iter().flatten().filter_map(|t| t["name"].as_str()).collect::<Vec<_>>().join(","),
                        if x["degraded"].as_array().is_some_and(|d| !d.is_empty()) { "! dégradé".into() } else { "✓".into() },
                    ]
                })
                .collect();
            out::table(fmt, &["CIBLE", "NATURE", "RAIDLET", "OUTILS", "ÉTAT"], rows, &t);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Describe { target } => {
            let c = Client::from_context(ctx)?;
            let t = c.get("/api/v1/targets")?;
            let x = t
                .as_array()
                .into_iter()
                .flatten()
                .find(|x| x["target"] == target.as_str())
                .cloned()
                .ok_or_else(|| CallError(format!("cible inconnue : {target}"), Exit::Unreachable))?;
            println!("{}", serde_json::to_string_pretty(&x).unwrap_or_default());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Tools { target, tool } => {
            let c = Client::from_context(ctx)?;
            let script = match &tool {
                Some(t) if t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') => format!("{t} --help"),
                Some(_) => return Err(CallError("nom d'outil invalide".into(), Exit::Usage)),
                None => "tools".into(),
            };
            run(&c, &target, &script, "30s", true)
        }
        Cmd::Run(a) => {
            let c = Client::from_context(ctx)?;
            let script = if a.script == ["-"] {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| CallError(e.to_string(), Exit::Usage))?;
                s
            } else {
                a.script.join(" ")
            };
            if a.ring != "sandbox" {
                return Err(CallError("écriture : passer par une proposition (raidee inbox propose …)".into(), Exit::Denied));
            }
            run(&c, &a.target, &script, &a.timeout, cli.global.quiet)
        }
        Cmd::Sh { target } => {
            let c = Client::from_context(ctx)?;
            eprintln!("{} shell sur {target} — une ligne = une mission, lecture seule. Ctrl-D pour sortir.", out::brand("◉"));
            let stdin = std::io::stdin();
            loop {
                eprint!("{target}$ ");
                let mut line = String::new();
                if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
                    eprintln!();
                    break;
                }
                if line.trim().is_empty() {
                    continue;
                }
                if let Err(e) = run(&c, &target, line.trim(), "60s", false) {
                    out::err(&e.0);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::JoinToken(JoinTokenCmd::Create { name, ttl, auto_approve, group }) => {
            let c = Client::from_context(ctx)?;
            let r =
                c.post("/api/v1/join-tokens", &json!({"name": name, "ttl_s": secs(&ttl)?, "auto_approve": auto_approve, "group": group}))?;
            println!("{}", r["token"].as_str().unwrap_or(""));
            if !cli.global.quiet {
                eprintln!("→ sur la machine : sudo raidlet install --preset node --join <jeton>   (usage unique, expire dans {ttl})");
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Raidlet(RaidletCmd::Ls) => {
            let c = Client::from_context(ctx)?;
            let r = c.get("/api/v1/raidlets")?;
            let rows = r
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| {
                    let conn = x["connected"].as_bool() == Some(true);
                    let deg = x["degraded"].as_array().map(|d| d.len()).unwrap_or(0);
                    vec![
                        x["name"].as_str().unwrap_or("").into(),
                        x["group"].as_str().unwrap_or("").into(),
                        x["status"].as_str().unwrap_or("").into(),
                        if conn { "✓ connecté".into() } else { "✗ déconnecté".into() },
                        x["version"].as_str().unwrap_or("-").into(),
                        x["targets"].as_array().into_iter().flatten().filter_map(|t| t.as_str()).collect::<Vec<_>>().join(","),
                        apply_label(x["apply"].as_str().unwrap_or("")),
                        if deg > 0 { format!("! {deg}") } else { String::new() },
                    ]
                })
                .collect();
            out::table(fmt, &["RAIDLET", "GROUPE", "STATUT", "CONNEXION", "VERSION", "CIBLES", "ÉCRITURES", "DÉGRADÉ"], rows, &r);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Raidlet(RaidletCmd::Approve { name }) => {
            let c = Client::from_context(ctx)?;
            c.post(&format!("/api/v1/raidlets/{name}/approve"), &json!({}))?;
            out::ok(&format!("raidlet {name} approuvé"));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Raidlet(RaidletCmd::Revoke { name }) => {
            let c = Client::from_context(ctx)?;
            c.post(&format!("/api/v1/raidlets/{name}/revoke"), &json!({}))?;
            out::ok(&format!("raidlet {name} révoqué (connexion coupée)"));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::User(UserCmd::Add { name, role }) => {
            let c = Client::from_context(ctx)?;
            let r = c.post("/api/v1/users", &json!({"name": name, "role": role}))?;
            println!("{}", r["token"].as_str().unwrap_or(""));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Token(cmd) => token(ctx, fmt, cmd),
        Cmd::Mission { id } => {
            let c = Client::from_context(ctx)?;
            let o = c.get(&format!("/api/v1/missions/{id}"))?;
            if fmt.is_json() {
                println!("{}", serde_json::to_string_pretty(&o).unwrap_or_default());
                return Ok(ExitCode::SUCCESS);
            }
            eprintln!(
                "mission {id} · {} → {} via {} · exit {} · {} ms",
                o["principal"].as_str().unwrap_or("?"),
                o["target"].as_str().unwrap_or("?"),
                o["raidlet"].as_str().unwrap_or("?"),
                o["exit"],
                o["duration_ms"]
            );
            print!("{}", o["stdout"].as_str().unwrap_or(""));
            eprint!("{}", o["stderr"].as_str().unwrap_or(""));
            if o["truncated"].as_bool().unwrap_or(false) {
                eprintln!("(sortie tronquée par le raidlet : on garde la fin)");
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::User(UserCmd::Ls) => {
            let c = Client::from_context(ctx)?;
            let r = c.get("/api/v1/users")?;
            let rows = r
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| vec![x["name"].as_str().unwrap_or("").into(), x["role"].as_str().unwrap_or("").into()])
                .collect();
            out::table(fmt, &["UTILISATEUR", "RÔLE"], rows, &r);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Audit(a) => {
            let c = Client::from_context(ctx)?;
            if a.verify {
                let r = c.get("/api/v1/audit?verify=true")?;
                return if r["ok"].as_bool() == Some(true) {
                    out::ok(&format!("chaîne d'audit du serveur intacte ({} entrées)", r["entries"]));
                    Ok(ExitCode::SUCCESS)
                } else {
                    Err(CallError(format!("audit : {}", r["error"]), Exit::Error))
                };
            }
            let r = c.get("/api/v1/audit?limit=50")?;
            let rows = r
                .as_array()
                .into_iter()
                .flatten()
                .rev()
                .map(|x| {
                    vec![
                        x["seq"].to_string(),
                        x["ts"].to_string(),
                        x["principal"].as_str().unwrap_or("").into(),
                        x["event"].as_str().unwrap_or("").into(),
                        {
                            let d = x["detail"].to_string();
                            d.chars().take(90).collect()
                        },
                    ]
                })
                .collect();
            out::table(fmt, &["#", "TS", "QUI", "ÉVÉNEMENT", "DÉTAIL"], rows, &r);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Mcp(McpCmd::Stdio) => mcp_stdio(&Client::from_context(ctx)?),
        Cmd::Mcp(McpCmd::Install { client, apply }) => {
            let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "raidee".into());
            let ctxarg = ctx.map(|c| format!(" --context {c}")).unwrap_or_default();
            let cmd = match client.as_str() {
                "claude" => format!("claude mcp add raidee -- {exe}{ctxarg} mcp stdio"),
                "codex" => format!("codex mcp add raidee -- {exe}{ctxarg} mcp stdio"),
                _ => format!("{exe}{ctxarg} mcp stdio   # serveur MCP sur stdio"),
            };
            if apply && client != "generic" {
                let parts: Vec<&str> = cmd.split_whitespace().collect();
                let st = std::process::Command::new(parts[0])
                    .args(&parts[1..])
                    .status()
                    .map_err(|e| CallError(format!("{} : {e}", parts[0]), Exit::Error))?;
                return Ok(if st.success() { ExitCode::SUCCESS } else { code(Exit::Error) });
            }
            println!("{cmd}");
            Ok(ExitCode::SUCCESS)
        }
        Cmd::JoinToken(_) => Ok(todo("join-token ls/revoke")),
        Cmd::User(_) => Ok(todo("user rm/token")),
        Cmd::Snapshot { .. } => Ok(todo("snapshot")),
        Cmd::Alerts { .. } => Ok(todo("alerts")),
        Cmd::Findings { .. } => Ok(todo("findings")),
        Cmd::Inbox(cmd) => inbox(&Client::from_context(ctx)?, fmt, cmd),
        Cmd::Upgrade { check, yes } => upgrade(&Client::from_context(ctx)?, fmt, check, yes),
        Cmd::Release(cmd) => {
            let c = if matches!(cmd, ReleaseCmd::Publish { .. }) { Some(Client::from_context(ctx)?) } else { None };
            release(c.as_ref(), cmd)
        }
        Cmd::Policy(PolicyCmd::Ls) => {
            let c = Client::from_context(ctx)?;
            let p = c.get("/api/v1/policies")?;
            let r = c.get("/api/v1/raidlets")?;
            if fmt.is_json() {
                println!("{}", json!({"policies": p, "raidlets": r}));
                return Ok(ExitCode::SUCCESS);
            }
            let rows = p["policies"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| {
                    vec![
                        x["scope"].as_str().unwrap_or("").into(),
                        apply_label(x["apply"].as_str().unwrap_or("")),
                        x["updated_by"].as_str().unwrap_or("").into(),
                    ]
                })
                .collect();
            println!("{}", out::brand("politiques explicites (défaut : human)"));
            out::table(fmt, &["PORTÉE", "APPLICATION", "PAR"], rows, &p);
            println!();
            let rows = r
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| {
                    vec![
                        x["name"].as_str().unwrap_or("").into(),
                        x["group"].as_str().unwrap_or("").into(),
                        apply_label(x["apply"].as_str().unwrap_or("")),
                        x["apply_from"].as_str().unwrap_or("").into(),
                    ]
                })
                .collect();
            out::table(fmt, &["RAIDLET", "GROUPE", "EFFECTIVE", "DEPUIS"], rows, &r);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Policy(PolicyCmd::Set { scope, apply }) => {
            let c = Client::from_context(ctx)?;
            let body = if apply == "inherit" { json!({"scope": scope}) } else { json!({"scope": scope, "apply": apply}) };
            c.put("/api/v1/policies", &body)?;
            if apply == "danger" {
                eprintln!(
                    "{} {scope} : les agents appliqueront EUX-MÊMES leurs propositions, sans validation humaine",
                    out::brand("⚠ danger")
                );
            }
            out::ok(&format!("{scope} : {apply}"));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Raidlet(RaidletCmd::Group { name, group }) => {
            let c = Client::from_context(ctx)?;
            let r = c.put(&format!("/api/v1/raidlets/{name}/group"), &json!({"group": group}))?;
            let later = if r["enrolled"].as_bool() == Some(false) { " (à son enrôlement)" } else { "" };
            out::ok(&format!("raidlet {name} → groupe {group}{later}"));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Group(cmd) => group(&Client::from_context(ctx)?, fmt, cmd),
        Cmd::Inventory(cmd) => inventory(&Client::from_context(ctx)?, matches!(cli.global.output, Output::Json), cmd),
        Cmd::Doctor => Ok(todo("doctor")),
    }
}

fn main() -> ExitCode {
    // `raidee server …` : le point central, dans le même binaire que la CLI (ADR 0020). Aiguillé
    // sur le PREMIER argument seulement. Le raidlet et l'exécuteur restent des binaires à part :
    // ni la CLI ni le serveur n'ont leur place sur les machines de production.
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "server") {
        args.splice(0..2, [std::ffi::OsString::from("raidee server")]);
        return raidee_server::main_from(args);
    }
    let _ = raidee_trust::tls::provider().install_default();
    let cli = Cli::parse_from(args);
    out::set_color(cli.global.color);
    dispatch(cli).unwrap_or_else(fail)
}

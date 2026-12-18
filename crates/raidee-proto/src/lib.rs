//! Protocole entre le harnais, le serveur et les raidlets.
//!
//! - Une valeur JSON par ligne (JSON Lines), dans les deux sens. Le format reste ainsi lisible dans
//!   les enregistrements d'un bastion, et transportable sur n'importe quel flux (stdio ssh, TCP, …).
//! - Versionné par [`PROTOCOL_VERSION`] ; le raidlet l'annonce dans [`Hello`].
//! - Ce crate ne contient **que des types** : aucune I/O, aucune logique. Tous les autres crates
//!   peuvent en dépendre.
//!
//! Voir `docs/protocol.md`.

use serde::{Deserialize, Serialize};

/// Version du protocole. Incrémentée à chaque changement incompatible.
/// v2 : missions liées à la session ([`Mission::session`], ADR 0027).
/// v3 : signatures hybrides post-quantiques et annonce de la clé du serveur ([`ToRaidlet::ServerKey`],
/// ADR 0029).
pub const PROTOCOL_VERSION: u32 = 3;

/// Identifiant d'une cible (un nœud, un cluster, une base…), unique dans un raidlet.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetId(pub String);

/// Identifiant d'un raidlet, unique pour un serveur.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RaidletId(pub String);

/// L'anneau d'exécution demandé.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ring {
    /// Sandbox WASM : colle shell + outils typés. Sûr par construction, automatique.
    Sandbox,
    /// Exécution native dans le profil noyau `diag`. Échappatoire, soumise à validation.
    Native,
}

/// Limites d'une mission. Le raidlet applique toujours le minimum entre ces valeurs et les siennes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    /// Durée maximale, en secondes.
    pub timeout_s: u32,
    /// Taille maximale de stdout et de stderr, chacun, en octets.
    pub max_output_bytes: u32,
}

/// Un travail confié à un raidlet, sur une cible.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mission {
    /// Identifiant unique, choisi par le serveur.
    pub id: String,
    /// Raidlet destinataire : une mission adressée à un autre est refusée.
    pub raidlet: RaidletId,
    /// Cible visée dans ce raidlet.
    pub target: TargetId,
    /// Script shell exécuté tel quel (jamais analysé : la sûreté vient de l'enveloppe).
    pub script: String,
    /// Anneau d'exécution.
    pub ring: Ring,
    /// Limites demandées.
    pub limits: Limits,
    /// Émission et expiration (secondes Unix). Une mission expirée est refusée.
    pub issued_at: u64,
    /// Voir `issued_at`.
    pub expires_at: u64,
    /// Nonce à usage unique (anti-rejeu).
    pub nonce: String,
    /// Principal pour le compte duquel la mission est lancée (humain → agent IA).
    pub on_behalf_of: String,
    /// Validation humaine : OBLIGATOIRE pour l'anneau `native`, absente sinon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<Approval>,
    /// Session (protocole ≥ 2) : le nonce du défi d'authentification de la connexion sur laquelle
    /// la mission est envoyée. Couvert par la signature : une mission captée ne vaut que sur
    /// cette connexion, jamais après une reconnexion ou un redémarrage du raidlet (ADR 0027).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Signature du serveur sur tous les champs précédents. Optionnelle en v0 uniquement.
    pub signature: Option<String>,
}

/// Preuve de validation humaine d'une mission de l'anneau `native`, portée par la mission signée.
///
/// Elle lie l'approbation au **script exact** (`script_sha256`) : un script modifié après coup ne
/// correspond plus et est refusé par le raidlet comme par son exécuteur privilégié.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Proposition approuvée.
    pub proposal: String,
    /// Qui a proposé (souvent un agent IA).
    pub proposed_by: String,
    /// Qui a approuvé (un humain, différent du proposant).
    pub approved_by: String,
    /// SHA-256 (hex) du script approuvé.
    pub script_sha256: String,
    /// Horodatage de l'approbation (secondes Unix).
    pub approved_at: u64,
}

/// Résultat d'une mission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissionResult {
    /// Identifiant de la mission.
    pub id: String,
    /// Raidlet qui l'a exécutée.
    pub raidlet: RaidletId,
    /// Code de sortie du script (124 = timeout, 125 = refus du raidlet).
    pub exit: i32,
    /// Sortie standard, caviardée à la source, éventuellement tronquée (on garde la fin).
    pub stdout: String,
    /// Sortie d'erreur, mêmes règles.
    pub stderr: String,
    /// Vrai si une sortie a été tronquée.
    pub truncated: bool,
    /// Nombre de valeurs caviardées.
    pub redactions: u32,
    /// Durée réelle.
    pub duration_ms: u64,
    /// Hash de l'entrée d'audit locale du raidlet (chaînée).
    pub audit_hash: String,
    /// Signature du raidlet sur tous les champs précédents.
    pub signature: Option<String>,
}

/// Effet maximal d'un outil, tel que déclaré par sa spécification.
///
/// Il n'existe volontairement **pas** de variante « écriture » : un raidlet de diagnostic ne
/// peut pas en exprimer une. Voir `docs/security/invariants.md` (I1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Lit un état local ou distant sans le modifier.
    Read,
    /// Émet un trafic réseau borné (dns, tcp, tls, icmp, http GET) vers des destinations autorisées.
    Probe,
}

/// Résumé d'un outil, tel qu'annoncé au serveur et à l'agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSummary {
    /// Nom de la commande dans la sandbox.
    pub name: String,
    /// Une ligne d'aide.
    pub summary: String,
    /// Effet maximal.
    pub effect: Effect,
}

/// Ce qu'une cible offre.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    /// Identifiant.
    pub id: TargetId,
    /// Nature (« node », « k8s », « postgres », « redis »…), informative.
    pub kind: String,
    /// Capacités accordées par la configuration.
    pub caps: Vec<String>,
    /// Outils disponibles (ceux dont toutes les capacités requises sont accordées).
    pub tools: Vec<ToolSummary>,
    /// Anneaux acceptés par la configuration locale (« sandbox », et « native » si activé).
    #[serde(default)]
    pub rings: Vec<String>,
}

/// Premier message d'un raidlet sur un flux.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    /// Version du protocole parlée.
    pub protocol: u32,
    /// Identité du raidlet.
    pub raidlet: RaidletId,
    /// Version du binaire.
    pub version: String,
    /// Cibles servies.
    pub targets: Vec<TargetInfo>,
    /// Résultat de l'auto-test des protections : vide si tout tient.
    pub degraded: Vec<String>,
}

/// Une constatation produite par un raidlet sans qu'on la lui demande (v3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Cible concernée.
    pub target: TargetId,
    /// Gravité.
    pub severity: Severity,
    /// Titre court.
    pub title: String,
    /// Détail et éléments de preuve (caviardés).
    pub detail: String,
    /// Horodatage (secondes Unix).
    pub at: u64,
}

/// Gravité d'une constatation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Pour information.
    Info,
    /// À regarder.
    Warning,
    /// Panne ou dégradation probable.
    Critical,
}

/// Messages du serveur vers un raidlet.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToRaidlet {
    /// Défi d'authentification, après `Connect` : le raidlet signe le nonce avec sa clé.
    Challenge {
        /// Nonce aléatoire (base64).
        nonce: String,
    },
    /// Authentification réussie : le raidlet peut envoyer `Hello`.
    Accepted,
    /// Clé de signature HYBRIDE du serveur (Ed25519 + ML-DSA-87), envoyée juste après `Hello` aux
    /// raidlets de protocole ≥ 3 et avant toute mission (ADR 0029). Un raidlet qui n'épingle que
    /// la moitié Ed25519 l'adopte si elle porte la même identité Ed25519 et que la preuve vérifie.
    ServerKey {
        /// Clé publique hybride.
        key: String,
        /// Preuve de possession des deux moitiés, liée au raidlet et à la session.
        proof: String,
    },
    /// Exécuter une mission.
    Mission(Box<Mission>),
    /// Produire un état (et éventuellement sa différence avec un état antérieur).
    Snapshot {
        /// Cible.
        target: TargetId,
        /// Si présent : ne renvoyer que ce qui a changé depuis cet instant.
        diff_since: Option<u64>,
    },
    /// Vérification de vie.
    Ping,
    /// Refus (authentification, enrôlement en attente…), suivi de la fermeture.
    Error {
        /// Code stable (`pending_approval`, `revoked`, `bad_token`, `bad_proof`, `duplicate_target`…).
        code: String,
        /// Explication.
        message: String,
    },
}

/// Messages d'un raidlet vers le serveur.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromRaidlet {
    /// Premier message d'une connexion : identité, et secret d'enrôlement la première fois.
    Connect {
        /// Nom du raidlet.
        raidlet: RaidletId,
        /// Clé publique Ed25519 (base64).
        pubkey: String,
        /// Secret du jeton d'enrôlement (première connexion uniquement).
        join_secret: Option<String>,
        /// Version du binaire.
        version: String,
    },
    /// Réponse au défi : signature du nonce.
    Proof {
        /// Signature (base64).
        signature: String,
    },
    /// Présentation, en premier sur chaque flux.
    Hello(Hello),
    /// Résultat d'une mission.
    Result(MissionResult),
    /// Constatation proactive.
    Finding(Finding),
    /// Refus ou erreur, rattaché à une mission si possible.
    Error {
        /// Mission concernée.
        id: Option<String>,
        /// Code stable (`expired`, `replayed`, `bad_signature`, `unknown_target`, `degraded`…).
        code: String,
        /// Explication lisible.
        message: String,
    },
    /// Réponse à `Ping`.
    Pong,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mission_is_one_json_line() {
        let m = ToRaidlet::Ping;
        let line = serde_json::to_string(&m).expect("serialize");
        assert!(!line.contains('\n'));
        assert_eq!(line, r#"{"type":"ping"}"#);
    }
}

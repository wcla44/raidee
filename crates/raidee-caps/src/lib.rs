//! Implémentations des capacités : **la frontière de sécurité** de raidee.
//!
//! C'est le seul crate (avec `raidlet`) autorisé à faire des I/O vers la cible. Chaque
//! capacité applique sa propre politique *avant* de toucher au monde. Toute modification de ce
//! crate est relue comme du code de sécurité et doit être accompagnée de cas dans la suite
//! d'attaques (`tests/redteam`). Ajouter une capacité demande une ADR.
//!
//! Voir `docs/security/invariants.md`.

pub mod exec;
pub mod http;
pub mod journal;
pub mod k8s;
pub mod net;
pub mod obs;
pub mod secret;
pub mod sql;
pub mod systemd;
mod tlsprobe;
pub mod vfs;

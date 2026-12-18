//! Inventaire déclaratif (ADR 0021) : groupes, leur politique d'écriture, et où vont les raidlets,
//! décrits « as code » et appliqués d'un bloc.
//!
//! Sécurité : appliquer un inventaire peut passer un groupe en `danger`. C'est exactement le
//! pouvoir de `PUT /api/v1/policies` (rôle admin), ni plus : la vérification du rôle est faite par
//! l'appelant. Ce module garantit le reste :
//! - tout ou rien : la validation précède toute écriture, et tout (audit compris) tient dans UNE
//!   transaction ; une entrée invalide rejette le fichier entier ;
//! - pas de faute de frappe silencieuse : champ inconnu refusé (`aply = "off"` n'est pas un
//!   « hériter » déguisé), mode inconnu refusé ;
//! - `default` ne se supprime jamais, un groupe ne disparaît qu'une fois vide ;
//! - chaque changement est audité, avec le sha256 de l'inventaire appliqué.

use crate::store::{ApplyMode, R, valid_name};
use raidee_trust::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Bornes : un inventaire est un document humain, pas un vecteur de saturation.
const MAX_GROUPS: usize = 1000;
const MAX_RAIDLETS: usize = 10_000;
const MAX_DESCRIPTION: usize = 200;

/// L'inventaire (fichier TOML côté CLI, JSON sur l'API).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    /// Groupes, par nom.
    #[serde(default)]
    pub groups: BTreeMap<String, GroupSpec>,
    /// Raidlets, par nom (enrôlés ou à venir).
    #[serde(default)]
    pub raidlets: BTreeMap<String, RaidletSpec>,
}

/// Un groupe.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GroupSpec {
    /// Description libre.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// `off`, `human`, `danger` ; absent : défaut (`human`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply: Option<String>,
}

/// Un raidlet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RaidletSpec {
    /// Son groupe ; absent : `default`.
    #[serde(default = "default_group")]
    pub group: String,
    /// Surcharge de la politique du groupe ; absent : hériter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply: Option<String>,
}

fn default_group() -> String {
    "default".into()
}

/// Un changement, prévu (`dry_run`) ou appliqué.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Change {
    /// `create`, `delete`, `set`.
    pub op: &'static str,
    /// `group`, `description`, `policy`, `placement`.
    pub kind: &'static str,
    /// Groupe, portée (`group:x`, `raidlet:y`) ou raidlet.
    pub name: String,
    /// Avant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Après.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

fn mode(v: &Option<String>, at: &str) -> R<Option<ApplyMode>> {
    match v {
        None => Ok(None),
        Some(m) => ApplyMode::parse(m).map(Some).ok_or_else(|| format!("{at} : apply « {m} » invalide (off, human, danger)")),
    }
}

/// Vérifie tout ce qui ne dépend pas de la base. Renvoie les modes analysés.
fn validate(inv: &Inventory) -> R<()> {
    if inv.groups.len() > MAX_GROUPS || inv.raidlets.len() > MAX_RAIDLETS {
        return Err(format!("inventaire trop grand (au plus {MAX_GROUPS} groupes, {MAX_RAIDLETS} raidlets)"));
    }
    for (g, spec) in &inv.groups {
        if !valid_name(g) {
            return Err(format!("groupe « {g} » : nom invalide (1 à 64 caractères [A-Za-z0-9._-])"));
        }
        if spec.description.chars().count() > MAX_DESCRIPTION || spec.description.chars().any(char::is_control) {
            return Err(format!("groupe « {g} » : description trop longue ou avec caractères de contrôle"));
        }
        mode(&spec.apply, &format!("groupe « {g} »"))?;
    }
    for (r, spec) in &inv.raidlets {
        if !valid_name(r) {
            return Err(format!("raidlet « {r} » : nom invalide"));
        }
        if !valid_name(&spec.group) {
            return Err(format!("raidlet « {r} » : nom de groupe invalide"));
        }
        mode(&spec.apply, &format!("raidlet « {r} »"))?;
    }
    Ok(())
}

/// Ce que l'inventaire lit et écrit, dans UNE transaction ouverte par le moteur (SQLite ou
/// PostgreSQL) : la logique de rapprochement ci-dessous est écrite une seule fois pour les deux.
pub(crate) trait InvTx {
    /// Description d'un groupe ; `None` s'il n'existe pas.
    fn group_description(&mut self, name: &str) -> R<Option<String>>;
    fn group_insert(&mut self, name: &str, description: &str, by: &str) -> R<()>;
    fn group_set_description(&mut self, name: &str, description: &str) -> R<()>;
    fn group_exists(&mut self, name: &str) -> R<bool>;
    /// Supprime un groupe (refusé par la base s'il a encore des membres).
    fn group_delete(&mut self, name: &str) -> R<()>;
    /// Tous les groupes : (nom, description, politique).
    fn groups(&mut self) -> R<Vec<(String, String, Option<String>)>>;
    /// Politique d'une portée (`group:x`, `raidlet:y`).
    fn policy(&mut self, scope: &str) -> R<Option<String>>;
    fn set_policy(&mut self, scope: &str, apply: Option<ApplyMode>, by: &str) -> R<()>;
    /// Placement déclaré d'un raidlet ; `None` : `default`.
    fn placement(&mut self, raidlet: &str) -> R<Option<String>>;
    /// Place un raidlet ; `default` efface le placement.
    fn set_placement(&mut self, raidlet: &str, group: &str, by: &str) -> R<()>;
    /// Raidlets placés hors de `default` ou surchargés.
    fn declared_raidlets(&mut self) -> R<Vec<String>>;
    /// Raidlets enrôlés, placés ou surchargés : (nom, groupe, surcharge).
    fn listed_raidlets(&mut self) -> R<Vec<(String, String, Option<String>)>>;
    /// Entrée d'audit chaînée, dans la même transaction.
    fn audit(&mut self, principal: &str, event: &str, detail: &serde_json::Value) -> R<String>;
}

/// Aligne la politique d'une portée sur `want` ; note le changement.
fn reconcile_policy(db: &mut dyn InvTx, scope: String, want: Option<ApplyMode>, by: &str, out: &mut Vec<Change>) -> R<()> {
    let cur = db.policy(&scope)?;
    let want_s = want.map(|m| m.as_str().to_string());
    if cur != want_s {
        db.set_policy(&scope, want, by)?;
        out.push(Change { op: "set", kind: "policy", name: scope, from: cur, to: want_s });
    }
    Ok(())
}

/// L'état actuel, sous forme d'inventaire : tous les groupes, et chaque raidlet enrôlé, placé
/// ou surchargé.
pub(crate) fn export(db: &mut dyn InvTx) -> R<Inventory> {
    let mut inv = Inventory::default();
    for (name, description, apply) in db.groups()? {
        inv.groups.insert(name, GroupSpec { description, apply });
    }
    for (name, group, apply) in db.listed_raidlets()? {
        inv.raidlets.insert(name, RaidletSpec { group, apply });
    }
    Ok(inv)
}

/// Rapproche l'état de `inv` dans la transaction `db` ; renvoie les changements. Le moteur valide
/// la transaction, ou l'annule si `dry_run` (rien n'est écrit, rien n'est audité).
///
/// Sans `prune`, ce qui n'est pas dans le fichier reste tel quel. Avec `prune`, le fichier
/// décrit TOUT : les raidlets absents reviennent dans `default` sans surcharge, les groupes absents
/// (sauf `default`) sont supprimés, la politique de `default` est effacée s'il est absent.
pub(crate) fn apply(db: &mut dyn InvTx, inv: &Inventory, prune: bool, dry_run: bool, by: &str) -> R<Vec<Change>> {
    validate(inv)?;
    let mut out = Vec::new();

    // groupes référencés : déclarés dans le fichier, ou (sans prune) déjà existants
    for (r, spec) in &inv.raidlets {
        let known = spec.group == "default" || inv.groups.contains_key(&spec.group) || (!prune && db.group_exists(&spec.group)?);
        if !known {
            return Err(format!("raidlet « {r} » : groupe « {} » ni déclaré ni existant", spec.group));
        }
    }

    for (g, spec) in &inv.groups {
        match db.group_description(g)? {
            None => {
                db.group_insert(g, &spec.description, by)?;
                out.push(Change { op: "create", kind: "group", name: g.clone(), from: None, to: None });
            }
            Some(d) if d != spec.description => {
                db.group_set_description(g, &spec.description)?;
                out.push(Change { op: "set", kind: "description", name: g.clone(), from: Some(d), to: Some(spec.description.clone()) });
            }
            Some(_) => {}
        }
        reconcile_policy(db, format!("group:{g}"), mode(&spec.apply, g)?, by, &mut out)?;
    }

    for (r, spec) in &inv.raidlets {
        let cur = db.placement(r)?.unwrap_or_else(default_group);
        if cur != spec.group {
            db.set_placement(r, &spec.group, by)?;
            out.push(Change { op: "set", kind: "placement", name: r.clone(), from: Some(cur), to: Some(spec.group.clone()) });
        }
        reconcile_policy(db, format!("raidlet:{r}"), mode(&spec.apply, r)?, by, &mut out)?;
    }

    if prune {
        let absent: BTreeSet<String> = db.declared_raidlets()?.into_iter().filter(|n| !inv.raidlets.contains_key(n)).collect();
        for r in absent {
            if let Some(cur) = db.placement(&r)? {
                db.set_placement(&r, "default", by)?;
                out.push(Change { op: "set", kind: "placement", name: r.clone(), from: Some(cur), to: Some(default_group()) });
            }
            reconcile_policy(db, format!("raidlet:{r}"), None, by, &mut out)?;
        }
        let groups: Vec<String> = db.groups()?.into_iter().map(|(n, _, _)| n).filter(|n| n != "default").collect();
        for g in groups.into_iter().filter(|g| !inv.groups.contains_key(g)) {
            reconcile_policy(db, format!("group:{g}"), None, by, &mut out)?;
            // les placements restants ne visent que des groupes du fichier (vérifié plus haut) ;
            // la clé étrangère refuserait de toute façon de supprimer un groupe non vide
            db.group_delete(&g)?;
            out.push(Change { op: "delete", kind: "group", name: g, from: None, to: None });
        }
        if !inv.groups.contains_key("default") {
            reconcile_policy(db, "group:default".into(), None, by, &mut out)?;
        }
    }

    if !dry_run && !out.is_empty() {
        let canonical = serde_json::to_string(inv).map_err(|x| x.to_string())?;
        db.audit(
            by,
            "inventory.applied",
            &serde_json::json!({"prune": prune, "inventory_sha256": sha256_hex(canonical.as_bytes()), "changes": out}),
        )?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // les tests qui touchent une base tournent sur les deux moteurs : voir `store/tests.rs`

    #[test]
    fn attack_typo_in_field_is_not_silently_inherit() {
        assert!(toml::from_str::<Inventory>("[groups.prod]\naply = \"off\"\n").is_err());
        assert!(toml::from_str::<Inventory>("[raidlets.r1]\ngrp = \"prod\"\n").is_err());
        assert!(toml::from_str::<Inventory>("[group.prod]\n").is_err());
    }
}

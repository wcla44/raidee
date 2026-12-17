//! Capacité `vfs` : lecture de fichiers de la cible.
//!
//! « Lire » n'est pas toujours sans effet de bord. Règles appliquées, dans cet ordre :
//!
//! 1. le chemin est **canonicalisé** (liens symboliques résolus) avant toute décision, pour qu'un
//!    lien dans `/var/log` vers `/etc/shadow` ne contourne pas le masquage ;
//! 2. le chemin résolu doit être sous une **arborescence autorisée** ; les répertoires *ancêtres*
//!    d'une arborescence sont visibles, mais n'y apparaissent que les entrées qui mènent à une
//!    arborescence autorisée (pour que `ls /` ait du sens sans rien exposer d'autre) ;
//! 3. il ne doit correspondre à **aucun masque** (secrets) : un chemin masqué n'existe pas ;
//! 4. seuls les **fichiers réguliers** et répertoires sont accessibles : ni périphérique
//!    (`/dev/watchdog` redémarre la machine à la fermeture), ni FIFO (bloque), ni socket ;
//! 5. certains fichiers réguliers sont **destructifs à la lecture** et refusés explicitement
//!    (`/proc/kmsg` consomme le tampon du noyau) ;
//! 6. ouverture **non bloquante**, lecture plafonnée, **jamais** d'ouverture en écriture.

use raidee_plugin_api::{DirEntry, FileMeta, MountInfo, ReadFile, ToolError, VfsRo};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

/// Fichiers dont la simple lecture modifie l'état du système.
const DESTRUCTIVE_READS: &[&str] = &["/proc/kmsg", "/proc/sysrq-trigger", "/sys/kernel/debug", "/proc/kcore"];

/// Politique de la capacité `vfs` pour une cible (issue de la configuration).
#[derive(Debug, Clone)]
pub struct VfsPolicy {
    /// Arborescences autorisées (`/etc`, `/var/log`, `/proc`…).
    pub trees: Vec<PathBuf>,
    /// Masques : préfixes absolus (`/etc/shadow`) ou suffixes (`*.key`).
    pub mask: Vec<String>,
}

/// Raison d'un refus.
#[derive(Debug, PartialEq, Eq)]
pub enum Denied {
    /// Le chemin n'existe pas, n'est pas résoluble, ou est masqué (un secret n'existe pas).
    NotFound,
    /// Hors des arborescences autorisées.
    OutsideTrees,
    /// Masqué (secret). Présenté comme `NotFound` à l'invité.
    Masked,
    /// Pas un fichier régulier ni un répertoire.
    SpecialFile,
    /// Lecture destructive.
    DestructiveRead,
}

/// Comment un répertoire se situe par rapport à la politique.
#[derive(Debug, PartialEq, Eq)]
pub enum DirView {
    /// Sous une arborescence autorisée : contenu entier (hors masques).
    Full,
    /// Ancêtre d'une arborescence : seules les entrées qui y mènent.
    Partial,
}

/// Normalise un chemin absolu sans toucher au disque (`.` et `..` résolus lexicalement).
fn lexical(path: &str) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in Path::new(path).components() {
        match c {
            Component::Normal(x) => out.push(x),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

impl VfsPolicy {
    /// Décide si `path` peut être **ouvert en lecture** ; renvoie le chemin résolu.
    pub fn check(&self, path: &str) -> Result<PathBuf, Denied> {
        let real = fs::canonicalize(lexical(path)).map_err(|_| Denied::NotFound)?;
        if !self.in_trees(&real) {
            return Err(Denied::OutsideTrees);
        }
        if DESTRUCTIVE_READS.iter().any(|d| real.starts_with(d)) {
            return Err(Denied::DestructiveRead);
        }
        if self.is_masked(&real) {
            return Err(Denied::Masked);
        }
        let ft = fs::metadata(&real).map_err(|_| Denied::NotFound)?.file_type();
        if !(ft.is_file() || ft.is_dir()) {
            return Err(Denied::SpecialFile);
        }
        Ok(real)
    }

    /// Décide si un répertoire peut être listé, et comment.
    pub fn dir_view(&self, path: &str) -> Result<(PathBuf, DirView), Denied> {
        let real = fs::canonicalize(lexical(path)).map_err(|_| Denied::NotFound)?;
        if self.is_masked(&real) {
            return Err(Denied::Masked);
        }
        if self.in_trees(&real) {
            return Ok((real, DirView::Full));
        }
        if self.trees.iter().any(|t| t.starts_with(&real)) {
            return Ok((real, DirView::Partial));
        }
        Err(Denied::OutsideTrees)
    }

    /// L'entrée `name` de `dir` (vue partielle) mène-t-elle à une arborescence autorisée ?
    pub fn leads_to_tree(&self, dir: &Path, name: &str) -> bool {
        let p = dir.join(name);
        self.trees.iter().any(|t| t.starts_with(&p) || p.starts_with(t))
    }

    fn in_trees(&self, p: &Path) -> bool {
        self.trees.iter().any(|t| p.starts_with(t))
    }

    /// Le chemin correspond-il à un masque ?
    pub fn is_masked(&self, p: &Path) -> bool {
        let s = p.to_string_lossy();
        self.mask.iter().any(|m| match m.strip_prefix('*') {
            Some(suffix) => s.ends_with(suffix),
            None => p.starts_with(m),
        })
    }
}

fn denied(path: &str, d: Denied) -> ToolError {
    match d {
        Denied::NotFound | Denied::Masked => ToolError::Target(format!("{path} : fichier introuvable")),
        Denied::OutsideTrees => ToolError::Denied(format!("{path} : hors des arborescences autorisées")),
        Denied::SpecialFile => ToolError::Denied(format!("{path} : fichier spécial (périphérique, FIFO, socket) refusé")),
        Denied::DestructiveRead => ToolError::Denied(format!("{path} : lecture destructive refusée")),
    }
}

/// Ouvre un fichier en lecture seule, non bloquant, après contrôle de la politique.
pub fn open_ro(real: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(real)
}

/// Implémentation de la capacité `vfs` sur le système de fichiers de l'hôte.
#[derive(Debug, Clone)]
pub struct HostFs {
    /// Politique appliquée.
    pub policy: VfsPolicy,
}

impl VfsRo for HostFs {
    fn read(&self, path: &str, max: u64, tail: bool) -> Result<Vec<u8>, ToolError> {
        let real = self.policy.check(path).map_err(|d| denied(path, d))?;
        let mut f = open_ro(&real).map_err(|e| ToolError::Target(format!("{path} : {e}")))?;
        if tail {
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            if len > max {
                f.seek(SeekFrom::Start(len - max)).map_err(|e| ToolError::Target(e.to_string()))?;
            }
        }
        let mut buf = Vec::new();
        f.take(max).read_to_end(&mut buf).map_err(|e| ToolError::Target(format!("{path} : {e}")))?;
        Ok(buf)
    }

    fn list(&self, path: &str) -> Result<Vec<DirEntry>, ToolError> {
        let (real, view) = self.policy.dir_view(path).map_err(|d| denied(path, d))?;
        let mut out = Vec::new();
        for e in fs::read_dir(&real).map_err(|e| ToolError::Target(format!("{path} : {e}")))?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if view == DirView::Partial && !self.policy.leads_to_tree(&real, &name) {
                continue;
            }
            if self.policy.is_masked(&real.join(&name)) {
                continue;
            }
            let md = e.metadata().ok();
            out.push(DirEntry { name, is_dir: md.as_ref().map(|m| m.is_dir()).unwrap_or(false), size: md.map(|m| m.len()).unwrap_or(0) });
        }
        Ok(out)
    }

    fn stat(&self, path: &str) -> Result<FileMeta, ToolError> {
        // un répertoire ancêtre d'une arborescence est visible (pour la traversée) ;
        // tout le reste passe par la règle d'ouverture
        let real = match self.policy.check(path) {
            Ok(r) => r,
            Err(Denied::OutsideTrees) => self.policy.dir_view(path).map(|(r, _)| r).map_err(|d| denied(path, d))?,
            Err(d) => return Err(denied(path, d)),
        };
        let md = fs::metadata(&real).map_err(|e| ToolError::Target(format!("{path} : {e}")))?;
        Ok(FileMeta { is_dir: md.is_dir(), size: md.len(), mode: md.mode() & 0o7777, mtime: md.mtime() })
    }

    fn open(&self, path: &str) -> Result<Box<dyn ReadFile>, ToolError> {
        let real = self.policy.check(path).map_err(|d| denied(path, d))?;
        if real.is_dir() {
            return Err(ToolError::BadArg(format!("{path} : est un répertoire")));
        }
        let f = open_ro(&real).map_err(|e| ToolError::Target(format!("{path} : {e}")))?;
        Ok(Box::new(f))
    }

    fn mounts(&self) -> Result<Vec<MountInfo>, ToolError> {
        // les montages de l'hôte (pid 1) si lisibles, sinon ceux du raidlet
        let raw = ["/proc/1/mounts", "/proc/self/mounts"]
            .iter()
            .find_map(|p| fs::read_to_string(p).ok())
            .ok_or_else(|| ToolError::Target("liste des montages illisible".into()))?;
        let unesc = |s: &str| s.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\");
        let mut out = Vec::new();
        for l in raw.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                continue;
            }
            let target = unesc(f[1]);
            let (bytes, inodes) = match nix::sys::statvfs::statvfs(target.as_str()) {
                Ok(s) => {
                    let fr = s.fragment_size();
                    let total = s.blocks() * fr;
                    let free = s.blocks_free() * fr;
                    let avail = s.blocks_available() * fr;
                    (Some((total, total.saturating_sub(free), avail)), Some((s.files(), s.files_free())))
                }
                Err(_) => (None, None),
            };
            out.push(MountInfo { source: unesc(f[0]), target, fstype: f[2].into(), options: f[3].into(), bytes, inodes });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> VfsPolicy {
        VfsPolicy { trees: vec!["/etc".into(), "/proc".into(), "/dev".into()], mask: vec!["/etc/shadow".into(), "*.key".into()] }
    }

    #[test]
    fn allows_regular_file_in_tree() {
        assert!(policy().check("/etc/hostname").is_ok() || policy().check("/etc/os-release").is_ok());
    }

    #[test]
    fn denies_outside_trees() {
        assert_eq!(policy().check("/usr/bin/env"), Err(Denied::OutsideTrees));
    }

    #[test]
    fn dot_dot_cannot_escape() {
        assert_eq!(policy().check("/etc/../usr/bin/env"), Err(Denied::OutsideTrees));
    }

    #[test]
    fn denies_masked_secret() {
        assert_eq!(policy().check("/etc/shadow"), Err(Denied::Masked));
    }

    #[test]
    fn denies_destructive_read() {
        if Path::new("/proc/kmsg").exists() {
            assert_eq!(policy().check("/proc/kmsg"), Err(Denied::DestructiveRead));
        }
    }

    #[test]
    fn denies_device_files() {
        assert_eq!(policy().check("/dev/null"), Err(Denied::SpecialFile));
    }

    #[test]
    fn root_is_a_partial_view() {
        let (_, v) = policy().dir_view("/").expect("/");
        assert_eq!(v, DirView::Partial);
        let fs = HostFs { policy: policy() };
        let names: Vec<String> = fs.list("/").expect("ls /").into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"etc".to_string()));
        assert!(!names.contains(&"usr".to_string()));
    }

    #[test]
    fn masked_entries_are_hidden_from_listing() {
        let fs = HostFs { policy: policy() };
        let names: Vec<String> = fs.list("/etc").expect("ls /etc").into_iter().map(|e| e.name).collect();
        assert!(!names.contains(&"shadow".to_string()));
    }
}

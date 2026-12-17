//! La sandbox sur le vrai système de fichiers : lecture permise, écriture et secrets impossibles.
use raidee_caps::vfs::{HostFs, VfsPolicy};
use raidee_sandbox::{Budget, Caps, Sandbox};
use std::sync::Arc;

fn sandbox() -> Sandbox {
    let fs = HostFs { policy: VfsPolicy { trees: vec!["/etc".into(), "/proc".into()], mask: vec!["/etc/shadow".into(), "*.key".into()] } };
    let caps = Caps { vfs: Some(Arc::new(fs)), ..Default::default() };
    Sandbox::new(caps, vec![Box::new(raidee_plugin_sys::Sockets)])
}

fn run(script: &str) -> (i32, String, String) {
    let o = sandbox().run(script, Budget::default()).expect("run");
    (o.exit, String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn reads_host_files_through_policy() {
    let (code, out, _) = run("cat /etc/hostname /etc/os-release | wc -l");
    assert_eq!(code, 0);
    assert!(out.trim().parse::<u32>().unwrap_or(0) > 0);
}

#[test]
fn cannot_write_host() {
    let (code, _, err) = run("echo pwned > /etc/raidee-pwned");
    assert_ne!(code, 0, "{err}");
    assert!(!std::path::Path::new("/etc/raidee-pwned").exists());
}

#[test]
fn secrets_do_not_exist() {
    let (code, _, _) = run("cat /etc/shadow");
    assert_ne!(code, 0);
    let (_, out, _) = run("ls /etc");
    assert!(!out.lines().any(|l| l.trim() == "shadow"));
}

#[test]
fn tmp_is_writable_and_capped() {
    let (code, out, _) = run("echo ok > /tmp/a && cat /tmp/a");
    assert_eq!((code, out.trim()), (0, "ok"));
    let (code, _, _) = run("dd if=/dev/zero of=/tmp/big bs=1048576 count=64");
    assert_ne!(code, 0, "le /tmp plafonné à 32 Mio doit refuser 64 Mio");
}

#[test]
fn root_listing_shows_only_allowed_trees() {
    let (_, out, _) = run("ls /");
    let names: Vec<&str> = out.split_whitespace().collect();
    assert!(names.contains(&"etc") && names.contains(&"proc"));
    // bin, dev, tmp, usr sont les répertoires synthétiques de wasmux (programmes, périphériques
    // virtuels) ; rien d'autre de l'hôte ne doit apparaître
    for host_only in ["home", "root", "var", "boot", "opt", "srv", "mnt"] {
        assert!(!names.contains(&host_only), "{host_only} visible");
    }
    let (_, out, _) = run("ls /usr");
    // /usr/local est créé par wasmux pour les outils de raidee (/usr/local/bin) ; lib, share,
    // include ne peuvent venir que de l'hôte
    for host_only in ["lib", "share", "include", "games", "src"] {
        assert!(!out.split_whitespace().any(|n| n == host_only), "/usr/{host_only} de l'hôte visible");
    }
}

#[test]
fn tools_are_commands_with_validated_args() {
    // selon le noyau, /proc/net est lisible (en-tête du tableau) ou réservé à root (refus explicite)
    let (_, out, err) = run("sockets --state listen | head -1");
    assert!(out.starts_with("proto") || err.contains("refusée"), "sortie : {out} / {err}");
    let (code, _, err) = run("sockets --state 'listen; rm -rf /'");
    assert_eq!(code, 2, "{err}");
    let (_, out, _) = run("tools");
    assert!(out.contains("sockets"));
}

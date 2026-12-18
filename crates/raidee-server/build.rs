//! Compile SQLite3MultipleCiphers (sqlite3mc) et l'expose sous le nom `libsqlite3` (ADR 0026).
//!
//! Pourquoi : chiffrer la base du serveur au repos (disque éphémère d'un pod, copies envoyées
//! vers S3). Le SQLite `bundled` de rusqlite n'a pas de chiffrement ; sqlite3mc l'ajoute
//! (AEGIS-256, ChaCha20-Poly1305, AES-256) sans OpenSSL.
//!
//! Comment le lien se résout : rusqlite est pris SANS `bundled`, donc libsqlite3-sys émet
//! seulement `-lsqlite3` (pkg-config est coupé par `.cargo/config.toml`). Ce script compile
//! l'amalgamation en `libsqlite3.a` dans OUT_DIR et ajoute OUT_DIR aux chemins de recherche :
//! c'est elle que trouve l'éditeur de liens, avant toute bibliothèque du système.
//!
//! La source vient de la crate `sqlite3mc-src` : l'amalgamation telle que publiée (sommes de
//! contrôle signées par l'amont), figée par Cargo.lock.

fn main() {
    let dir = sqlite3mc_src::source_dir();
    let src = dir.join(sqlite3mc_src::SOURCE_FILE);
    assert!(src.is_file(), "amalgamation sqlite3mc introuvable : {}", src.display());
    cc::Build::new()
        .file(&src)
        .include(dir)
        .define("SQLITE_THREADSAFE", "1")
        // ce que rusqlite attend (cf. ses options `bundled`)
        .define("SQLITE_ENABLE_COLUMN_METADATA", None)
        .define("SQLITE_USE_URI", "1")
        .define("SQLITE_ENABLE_API_ARMOR", None)
        .define("SQLITE_DEFAULT_FOREIGN_KEYS", "1")
        // aucun chargement de code natif depuis une base ou une requête
        .define("SQLITE_OMIT_LOAD_EXTENSION", None)
        .define("HAVE_USLEEP", "1")
        .flag_if_supported("-w")
        .opt_level(2)
        .compile("sqlite3");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", src.display());
}

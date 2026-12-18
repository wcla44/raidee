{
  description = "raidee — diagnostiquer la prod sans y toucher : toolchain, binaires statiques, images";

  # Ce que ce flake couvre, et pourquoi :
  #
  #   devShells.default   la toolchain de développement : Rust stable (+ clippy, rustfmt,
  #                       rust-analyzer), helm (lint du chart), kubectl (bancs locaux UNIQUEMENT,
  #                       avec un KUBECONFIG explicite), postgresql (tests du stockage PostgreSQL,
  #                       base jetable). `make ci` y tourne tel quel.
  #   packages.*          les binaires, en **musl statique** : le raidlet est copié sur des
  #                       serveurs de prod (Debian, RHEL, Ubuntu de tous âges). Un binaire glibc
  #                       construit par nix ne démarre nulle part ailleurs (son interpréteur est
  #                       sous /nix/store) ; un binaire glibc construit ailleurs dépend de la
  #                       glibc de la machine de build. musl statique : un fichier, partout.
  #   packages.*-image    les images OCI (dockerTools), sans couche de distribution : le binaire
  #                       statique, les AC, un utilisateur numérique. `docker load < result`.
  #
  # La CI (GitHub Actions, .github/workflows/) n'utilise pas nix : le Dockerfile y fait le même
  # build musl ; les deux chemins produisent le même binaire à la toolchain près.

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system:
          f (import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          }));
      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
    in
    {
      packages = forAllSystems (pkgs:
        let
          # nixpkgs.pkgsStatic : stdenv musl + rustPlatform qui produit des binaires statiques.
          # Les dépendances C (sqlite embarqué de rusqlite, ring) sont compilées par le cc musl
          # de ce même stdenv : rien de la glibc ne fuit dans le résultat.
          static = pkgs.pkgsStatic;
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            # le contexte de build : le workspace, sans target/, bancs, spike ni secrets locaux
            filter = path: type:
              let rel = pkgs.lib.removePrefix (toString ./. + "/") (toString path);
              in !(pkgs.lib.any (p: pkgs.lib.hasPrefix p rel) [ "target" "spike" "testbed" "tests" ".git" "brand" "docs" ]);
          };
          # Le build.rs de wasmux cherche busybox et jq dans `../../bin` (racine de SON dépôt) et les
          # ignore EN SILENCE s'ils manquent : la vendorisation de nix ne garde que le dossier du crate,
          # d'où un binaire qui compile mais dont la sandbox n'a aucun programme (constaté en pratique :
          # l'auto-test du raidlet l'a détecté et a tout refusé). On fournit donc `bin/` à côté.
          wasmuxSrc = pkgs.fetchgit {
            url = "https://github.com/Marlinski/wasmux";
            rev = "5171cc56c5b41526b0882aee4f74015032d6b7a1";
            hash = "sha256-xgtjprEEtdC5ZpoYR5VtImBwnNf8rfl5jWHb1zLS7OY=";
          };
          mk = { pname, package }:
            static.rustPlatform.buildRustPackage {
              inherit pname version src;
              cargoLock = {
                lockFile = ./Cargo.lock;
                # wasmux est une dépendance git épinglée (ADR 0005) : son hash est figé ici.
                outputHashes = {
                  "wasmux-0.1.0" = "sha256-xgtjprEEtdC5ZpoYR5VtImBwnNf8rfl5jWHb1zLS7OY=";
                };
              };
              cargoBuildFlags = [ "-p" package ];
              # le SQLite lié est sqlite3mc (build.rs du serveur, ADR 0026) : jamais celui que
              # trouverait pkg-config (doublon de .cargo/config.toml, que la vendorisation de nix
              # pourrait réécrire)
              SQLITE3_NO_PKG_CONFIG = "1";
              preBuild = ''
                found=0
                for d in "$cargoDepsCopy"/wasmux-* "$NIX_BUILD_TOP"/cargo-vendor-dir/wasmux-*; do
                  [ -f "$d/build.rs" ] || continue
                  mkdir -p "$d/../../bin"
                  cp ${wasmuxSrc}/bin/busybox.wasm ${wasmuxSrc}/bin/busybox.commands ${wasmuxSrc}/bin/jq.wasm ${wasmuxSrc}/bin/jq.commands "$d/../../bin/"
                  found=1
                done
                [ "$found" = 1 ] || { echo "wasmux vendorisé introuvable : la sandbox serait vide" >&2; exit 1; }
              '';
              # Les tests tournent dans `make test` (devShell / CI), pas à chaque construction
              # de paquet : ils lisent /etc et /proc de la machine de build, ce que le bac à
              # sable de nix interdit.
              doCheck = false;
              meta = {
                description = "raidee : ${pname}";
                license = pkgs.lib.licenses.asl20;
                mainProgram = pname;
              };
            };
          # Garde-fou : le paquet n'existe que si sa sandbox exécute vraiment busybox (cf. wasmuxSrc).
          raidlet = (mk { pname = "raidlet"; package = "raidlet"; }).overrideAttrs (_: {
            doInstallCheck = true;
            installCheckPhase = ''
              mkdir -p "$TMPDIR/rl"
              printf '[raidlet]\nname = "t"\nserver_url = "https://127.0.0.1:1"\nserver_cert_fp = "sha256:00"\nserver_signing_key = "AAAA"\nstate_dir = "%s"\n[target.t]\nkind = "node"\ncaps = ["vfs"]\n[target.t.vfs]\ntrees = ["%s"]\nmask = []\n' "$TMPDIR/rl" "$TMPDIR/rl" > "$TMPDIR/rl/c.toml"
              out_=$("$out/bin/raidlet" exec t 'echo ok | tr a-z A-Z' -c "$TMPDIR/rl/c.toml")
              [ "$out_" = "OK" ] || { echo "sandbox du raidlet inutilisable (busybox absent ?) : $out_" >&2; exit 1; }
            '';
          });
          raidee = mk { pname = "raidee"; package = "raidee-cli"; };
          raidee-executor = mk { pname = "raidee-executor"; package = "raidee-executor"; };
          # `exe` : le binaire lancé (le serveur est `raidee server`, ADR 0020)
          image = { name, bin, exe ? name, cmd }:
            pkgs.dockerTools.buildLayeredImage {
              name = "raidee/${name}";
              tag = version;
              contents = [ pkgs.cacert ];
              config = {
                Entrypoint = [ "${bin}/bin/${exe}" ];
                Cmd = cmd;
                User = "65532:65532";
                Labels = { "org.opencontainers.image.title" = name; "org.opencontainers.image.version" = version; };
              };
            };
        in
        {
          inherit raidlet raidee raidee-executor;
          default = pkgs.symlinkJoin { name = "raidee-${version}"; paths = [ raidee raidlet raidee-executor ]; };
          raidlet-image = image { name = "raidlet"; bin = raidlet; cmd = [ "serve" "--config" "/etc/raidlet/raidlet.toml" ]; };
          raidee-server-image = image { name = "raidee-server"; bin = raidee; exe = "raidee"; cmd = [ "server" "serve" "--config" "/etc/raidee-server/server.toml" ]; };
        });

      devShells = forAllSystems (pkgs:
        let
          rust = pkgs.rust-bin.stable.latest.default.override {
            extensions = [ "rust-src" "rust-analyzer" "clippy" "rustfmt" ];
            # plugins hors arbre (ADR 0024) : modules WASM sans WASI, construits avec le SDK invité
            targets = [ "wasm32-unknown-unknown" ];
          };
          rustStatic = pkgs.rust-bin.stable.latest.default.override {
            targets = [ "x86_64-unknown-linux-musl" ];
          };
        in
        {
          default = pkgs.mkShell {
            name = "raidee-dev";
            # postgresql : serveur jetable des tests du stockage PostgreSQL (scripts/pg-test.sh, ADR 0022)
            # garage, curl : S3 jetable du test de bout en bout de la réplication (tests/redteam/replica.sh, ADR 0026)
            packages = [ rust pkgs.pkg-config pkgs.git pkgs.gnumake pkgs.kubernetes-helm pkgs.kubectl pkgs.jq pkgs.postgresql_17 pkgs.garage pkgs.curl ];
            RUST_SRC_PATH = "${rust}/lib/rustlib/src/rust/library";
            # un target/ propre à ce shell : les artefacts d'une autre toolchain (rustup, nix
            # profile) ne sont pas réutilisables et casseraient clippy (« incompatible rustc »)
            CARGO_TARGET_DIR = "target/nix";
            shellHook = ''
              echo "raidee dev shell · $(rustc --version) · helm $(helm version --short 2>/dev/null)"
              echo "  make help   ·   kubectl : toujours avec un KUBECONFIG explicite vers un banc local"
            '';
          };

          # musl statique avec cargo directement (sans nix build) : `make static`.
          static = pkgs.mkShell {
            name = "raidee-static";
            packages = [ rustStatic pkgs.pkgsCross.musl64.stdenv.cc pkgs.gnumake pkgs.git ];
            CARGO_TARGET_DIR = "target/nix";
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "${pkgs.pkgsCross.musl64.stdenv.cc}/bin/x86_64-unknown-linux-musl-gcc";
            CC_x86_64_unknown_linux_musl = "${pkgs.pkgsCross.musl64.stdenv.cc}/bin/x86_64-unknown-linux-musl-gcc";
            AR_x86_64_unknown_linux_musl = "${pkgs.pkgsCross.musl64.stdenv.cc.bintools}/bin/x86_64-unknown-linux-musl-ar";
            shellHook = ''
              echo "raidee static shell · $(rustc --version) · cc musl"
            '';
          };
        });

      formatter = forAllSystems (pkgs: pkgs.nixpkgs-fmt);
    };
}

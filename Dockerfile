# raidee — binaires musl statiques (raidee = CLI + server, raidlet, raidee-executor ; ADR 0020)
# et images `scratch` du raidlet et du serveur.
#   docker build --target raidlet|raidee-server .                 → images
#   docker buildx build --target binaries --output type=local,dest=dist .   → binaires (releases)
#
# Le même build que `nix build .#raidlet` : binaires **musl statiques**, puis des images `scratch`
# qui ne contiennent que le binaire et les AC. Pas de shell, pas de gestionnaire de paquets : rien
# à exploiter dans le conteneur, et un `kubectl exec` n'y trouve rien à lancer.

ARG UPSTREAM_REGISTRY=docker.io
# Majeure seulement : la CI suit le stable de Rust comme `nix develop` (rust-overlay stable).
ARG RUST_TAG=1-bookworm

# ── Build : binaires musl statiques ─────────────────────────────────────────────
FROM ${UPSTREAM_REGISTRY}/library/rust:${RUST_TAG} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-unknown-linux-musl
# rusqlite (sqlite embarqué) et ring compilent du C : le compilateur musl, pas celui de la glibc.
# L'édition de liens reste celle de rustc (objets musl fournis par la cible) avec +crt-static :
# forcer `musl-gcc` comme éditeur de liens donne un binaire musl DYNAMIQUE, qui ne démarre pas dans
# une image scratch (constaté : « exec … No such file or directory »).
ENV CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
# .cargo/config.toml : coupe pkg-config pour libsqlite3-sys (le SQLite lié est sqlite3mc, ADR 0026)
COPY .cargo .cargo
COPY crates crates
COPY plugins plugins
# les unités systemd et les migrations PostgreSQL sont embarquées dans les binaires (include_str!)
COPY deploy/systemd deploy/systemd
COPY deploy/postgres deploy/postgres
RUN --mount=type=cache,id=raidee-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=raidee-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=raidee-target,target=/src/target \
    cargo build --release --locked --target x86_64-unknown-linux-musl \
      -p raidlet -p raidee-cli -p raidee-executor \
 && mkdir -p /out \
 && cp target/x86_64-unknown-linux-musl/release/raidlet \
       target/x86_64-unknown-linux-musl/release/raidee \
       target/x86_64-unknown-linux-musl/release/raidee-executor /out/

# ── binaires seuls (assets des releases GitHub) ─────────────────────────────────
FROM scratch AS binaries
COPY --from=build /out/ /

# ── raidlet ───────────────────────────────────────────────────────────────────
FROM scratch AS raidlet
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/raidlet /usr/local/bin/raidlet
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/raidlet"]
CMD ["serve", "--config", "/etc/raidlet/raidlet.toml"]

# ── raidee-server ──────────────────────────────────────────────────────────────
FROM scratch AS raidee-server
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# un seul binaire : `raidee server …` est le serveur, le reste est la CLI d'administration
COPY --from=build /out/raidee /usr/local/bin/raidee
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/raidee"]
CMD ["server", "serve", "--config", "/etc/raidee-server/server.toml"]

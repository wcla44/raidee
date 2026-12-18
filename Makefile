# raidee — point d'entrée unique du dev et de la CI (la CI GitHub Actions appelle `make ci`).
# Dans le shell nix : `nix develop` puis `make <cible>`.

VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PLATFORM ?= linux/amd64
# plugins hors arbre (ADR 0024) : SDK invité et exemple, hors de l'espace de travail, cible wasm32
PLUGINS_DIR := $(or $(CARGO_TARGET_DIR),target)/plugins
GUEST := --manifest-path crates/raidee-plugin-guest/Cargo.toml --target-dir $(PLUGINS_DIR)
HELLO := --manifest-path examples/plugins/hello/Cargo.toml --target-dir $(PLUGINS_DIR) --target wasm32-unknown-unknown

.PHONY: help build static test test-pg lint fmt layering chart-lint plugin-example ci images image-raidlet image-raidee-server nix-images

help: ## Cette aide
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

build: ## Binaires release (glibc de la machine) : raidee (CLI + server), raidlet, raidee-executor
	cargo build --release --locked -p raidee-cli -p raidlet -p raidee-executor

static: ## Binaires musl statiques via nix (raidlet copiable sur n'importe quel serveur)
	nix build .#raidee .#raidlet .#raidee-executor

test: ## Tests unitaires et d'intégration du workspace + règles de couches
	cargo test --workspace --locked
	scripts/check-layering.sh

test-pg: ## Tests du stockage sur une base PostgreSQL jetable (initdb, socket Unix ; ADR 0022)
	scripts/pg-test.sh

lint: ## rustfmt + clippy (avertissements = erreurs)
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --locked -- -D warnings

fmt: ## Reformater le code
	cargo fmt --all

layering: ## Règles de dépendances entre crates (I2, I6…)
	scripts/check-layering.sh

chart-lint: ## Lint et rendu du chart Helm du raidlet
	helm lint deploy/helm/raidlet --set cluster=ci --set join=x
	helm template ci deploy/helm/raidlet -n raidee --set cluster=ci --set join=x >/dev/null

plugin-example: ## SDK invité + plugin hors arbre d'exemple (WASM) : fmt, clippy, tests, construction
	cargo fmt --manifest-path crates/raidee-plugin-guest/Cargo.toml -- --check
	cargo fmt --manifest-path examples/plugins/hello/Cargo.toml -- --check
	cargo test $(GUEST)
	cargo clippy $(GUEST) --target wasm32-unknown-unknown -- -D warnings
	cargo clippy $(HELLO) --locked -- -D warnings
	cargo build $(HELLO) --locked --release
	@sha256sum $(PLUGINS_DIR)/wasm32-unknown-unknown/release/raidee_plugin_hello.wasm

ci: lint test test-pg plugin-example chart-lint ## Ce que la CI exige avant toute image

images: image-raidlet image-raidee-server ## Images Docker (Dockerfile multi-étapes, binaires musl)

image-raidlet: ## Image du raidlet
	docker build --platform $(PLATFORM) --target raidlet \
	  --label org.opencontainers.image.revision=$$(git rev-parse HEAD 2>/dev/null) \
	  -t raidee/raidlet:$(VERSION) -t raidee/raidlet:latest .

image-raidee-server: ## Image du serveur
	docker build --platform $(PLATFORM) --target raidee-server \
	  --label org.opencontainers.image.revision=$$(git rev-parse HEAD 2>/dev/null) \
	  -t raidee/raidee-server:$(VERSION) -t raidee/raidee-server:latest .

nix-images: ## Les mêmes images, construites par nix (docker load < result)
	nix build .#raidlet-image .#raidee-server-image

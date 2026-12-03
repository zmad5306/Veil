SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

ENV_FILE := $(if $(wildcard .env.dev),.env.dev,.env.dev.example)
COMPOSE  := docker compose --env-file $(ENV_FILE) -f docker-compose.yml

.PHONY: help build test check clippy fmt fmt-check audit-unsafe verify-memory ci \
        dev-up dev-down dev-reset dev-status dev-logs dev-psql dev-shell dev-validate

help: ## Show available workspace and isolated local dev targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# --- Cargo Workspace ---

build: ## Build all workspace crates
	cargo build --workspace

test: ## Run all workspace unit and doc tests
	cargo test --workspace

check: ## Type-check all workspace crates (including veil-core)
	cargo check --workspace --all-targets

clippy: ## Run Clippy across all workspace targets (warnings denied)
	cargo clippy --workspace --all-targets -- -D warnings

fmt: ## Format all Rust code in the workspace
	cargo fmt --all

fmt-check: ## Verify formatting without modifying files
	cargo fmt --all -- --check

audit-unsafe: ## Verify unsafe code only exists in explicitly audited FFI/memory-pinning modules
	bash scripts/audit-unsafe.sh

verify-memory: ## Run automated Valgrind memcheck and Linux /proc/self/mem sentinel scrubbing suite
	bash scripts/verify-memory-scrubbing.sh

ci: fmt-check clippy audit-unsafe build test dev-validate ## Run all local CI checks

# --- Isolated Docker Local Dev Environment (Postgres + Nextcloud) ---

dev-up: ## Start isolated Postgres + Nextcloud in Docker and create local sync scratch dir
	mkdir -p .dev-data/nextcloud-sync
	$(COMPOSE) up -d postgres nextcloud
	@echo ""
	@echo "Isolated local dev services starting:"
	@echo "  PostgreSQL: 127.0.0.1:54329 (DBs: veil, veil_test, nextcloud)"
	@echo "  Nextcloud:  http://127.0.0.1:8088 (WebDAV: /remote.php/dav/files/veil_dev/Veil)"
	@echo "  Sync dir:   .dev-data/nextcloud-sync"
	@echo "Run 'make dev-status' to check health or 'make dev-logs' to follow startup."

dev-down: ## Stop isolated Docker services (preserving volumes)
	$(COMPOSE) --profile dev down --remove-orphans

dev-reset: ## Destroy isolated Docker containers, volumes, and .dev-data scratch dir
	$(COMPOSE) --profile dev down -v --remove-orphans
	rm -rf .dev-data

dev-status: ## Show status and health of isolated Docker services
	$(COMPOSE) ps

dev-logs: ## Tail logs from isolated Postgres and Nextcloud containers
	$(COMPOSE) logs -f postgres nextcloud

dev-psql: ## Open an interactive psql shell against the isolated Veil dev database
	$(COMPOSE) exec postgres psql -U veil -d veil

dev-shell: ## Start an isolated Rust + Valgrind dev container attached to veil-dev-net
	mkdir -p .dev-data/nextcloud-sync
	$(COMPOSE) --profile dev run --rm dev

dev-validate: ## Validate docker-compose.yml and shell init scripts without starting containers
	$(COMPOSE) config -q
	bash -n docker/postgres/init-databases.sh
	bash -n docker/nextcloud/post-installation.sh
	bash -n scripts/audit-unsafe.sh
	bash -n scripts/verify-memory-scrubbing.sh

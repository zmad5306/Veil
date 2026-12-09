SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

ENV_FILE := $(if $(wildcard .env.dev),.env.dev,.env.dev.example)
COMPOSE  := docker compose --env-file $(ENV_FILE) -f docker-compose.yml

.PHONY: help build test check clippy fmt fmt-check audit-unsafe audit-deps verify-memory ci \
        desktop-ui-install desktop-ui-build desktop-ui-test server-run desktop-run desktop-dev \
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

audit-deps: ## Run Rust (cargo-deny, cargo-audit) and desktop UI (npm audit) supply-chain checks
	cargo deny --locked check
	cargo audit --deny warnings
	npm --prefix crates/veil-desktop/ui audit --audit-level=high

verify-memory: ## Run automated Valgrind memcheck and Linux /proc/self/mem sentinel scrubbing suite
	bash scripts/verify-memory-scrubbing.sh

ci: fmt-check clippy audit-unsafe build test dev-validate ## Run all local CI checks

# --- Local Application Runners (Server & Desktop Client) ---

desktop-ui-install: ## Install desktop frontend npm dependencies
	npm --prefix crates/veil-desktop/ui ci --ignore-scripts

desktop-ui-build: ## Typecheck and bundle desktop frontend into crates/veil-desktop/ui/dist
	npm --prefix crates/veil-desktop/ui run build

desktop-ui-test: ## Run desktop frontend unit and CSP verification tests
	npm --prefix crates/veil-desktop/ui test

server-run: ## Run veil-server locally against the isolated Docker PostgreSQL stack
	set -a && source $(ENV_FILE) && set +a && cargo run -p veil-server

desktop-run: ## Build desktop UI bundle, LOK worker binary, and launch veil-desktop standalone with local dev env
	@if [ ! -d crates/veil-desktop/ui/node_modules ]; then npm --prefix crates/veil-desktop/ui ci --ignore-scripts; fi
	npm --prefix crates/veil-desktop/ui run build
	cargo build -p veil-lok-worker --bin veil-lok-worker
	set -a && source $(ENV_FILE) && set +a && cargo run -p veil-desktop

desktop-dev: ## Run Vite HMR dev server alongside veil-desktop (--no-default-features)
	@if [ ! -d crates/veil-desktop/ui/node_modules ]; then npm --prefix crates/veil-desktop/ui ci --ignore-scripts; fi
	cargo build -p veil-lok-worker --bin veil-lok-worker
	@set -euo pipefail; \
	set -a && source $(ENV_FILE) && set +a; \
	npm --prefix crates/veil-desktop/ui run dev & \
	VITE_PID=$$!; \
	trap 'kill $$VITE_PID 2>/dev/null || true' EXIT INT TERM; \
	for i in $$(seq 1 50); do \
		if curl -sf http://127.0.0.1:5173 >/dev/null 2>&1; then break; fi; \
		sleep 0.2; \
	done; \
	cargo run -p veil-desktop --no-default-features

# --- Isolated Docker Local Dev Environment (Postgres + Nextcloud) ---

dev-up: ## Start isolated Postgres + Nextcloud in Docker and create local sync scratch dir
	mkdir -p .dev-data/nextcloud-sync
	$(COMPOSE) up -d postgres nextcloud
	@echo ""
	@echo "Isolated local dev services starting:"
	@echo "  PostgreSQL: 127.0.0.1:15432 (DBs: veil, veil_test, nextcloud)"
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

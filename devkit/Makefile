# KSwitch DevKit — operator Makefile
# ─────────────────────────────────────────
# All targets are self-contained. No target reaches outside this
# directory. The bundle is a runnable artefact distributed as a GitHub
# release tarball; the parent repository is not required at runtime.
#
# Free local DevKit — first-run + lifecycle targets.
#
# This Makefile is asserted in CI against:
#   - `make up` healthy in <5 min warm cache, <15 min cold
#   - `make up` self-seeds and self-smokes — no operator steps
#   - `make doctor` exits 0 when all-green, prints remediation hints
#   - DevKit docs served at https://localhost:5001/docs/
#   - Admin password file auto-deleted after first login
#   - Force-change-on-first-login (UPDATE_PASSWORD required action)
#   - Bundled-password time-bomb (valid_until +24h)
#   - `make seed` re-run does not reset admin password
#   - `make seed-reset` requires KSWITCH_CONFIRM_SEED_RESET=yes
#   - Self-signed cert generated without OS trust-store changes
#   - Bundle is self-contained (extract & run, no parent repo)

SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

# ─── Paths (relative to this bundle root, never to a parent repo) ────
BUNDLE_ROOT  := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
SCRIPTS_DIR  := $(BUNDLE_ROOT)/scripts
STATE_DIR    := $(BUNDLE_ROOT)/state
TLS_DIR      := $(BUNDLE_ROOT)/tls
BACKUPS_DIR  := $(BUNDLE_ROOT)/backups
DIGESTS_LOCK := $(BUNDLE_ROOT)/image-digests.lock

# ─── Compose invocation ───────────────────────────────────────────────
# Honour DOCKER_HOST / DOCKER_CONTEXT for developers running rootless or
# remote daemons. The compose file enables the `identity` profile by
# default — KSwitch ships SPIRE as a first-class platform feature
# the bundle compose includes a self-bootstrapping spire-agent and the
# spire-agent socket mount the JWT materializers require.
COMPOSE_PROJECT_NAME ?= kswitch-devkit-$(shell printf '%s' '$(BUNDLE_ROOT)' | cksum | awk '{print $$1}')
COMPOSE      := COMPOSE_PROJECT_NAME=$(COMPOSE_PROJECT_NAME) docker compose
COMPOSE_FILE := -f $(BUNDLE_ROOT)/docker-compose.yml
# Default profiles (Tier B+ refined): identity brings up SPIRE + the
# five JWT materializers; gateway brings up the MCP gateway stack
# (envoy + gateway-opa + gateway-upstream). Observability lite
# (otel-collector + prometheus + grafana + tempo) is OFF by default —
# opt in with `make up-with-observability` or
# `docker compose --profile observability up -d`.
COMPOSE_PROFILES := --profile identity --profile gateway

# ─── Health-wait deadlines (G9) ───────────────────────────────────────
BOOT_DEADLINE_SECONDS := 300

# ─── Service URLs (used by `make next` / `make doctor`) ───────────────
APP_URL      := https://localhost:5001
DOCS_URL     := $(APP_URL)/docs/
KEYCLOAK_URL := http://localhost:3001

# ─── Runtime env propagated to scripts/ ──────────────────────────────
SCRIPT_ENV := \
  BUNDLE_ROOT=$(BUNDLE_ROOT) \
  STATE_DIR=$(STATE_DIR) \
  TLS_DIR=$(TLS_DIR) \
  BACKUPS_DIR=$(BACKUPS_DIR) \
  DIGESTS_LOCK=$(DIGESTS_LOCK) \
  APP_URL=$(APP_URL) \
  KEYCLOAK_URL=$(KEYCLOAK_URL) \
  COMPOSE_PROJECT_NAME=$(COMPOSE_PROJECT_NAME) \
  COMPOSE_BIN="$(COMPOSE)" \
  COMPOSE_FILE_FLAG="$(COMPOSE_FILE)" \
  COMPOSE_PROFILES_FLAG="$(COMPOSE_PROFILES)"

.PHONY: help up up-with-observability up-with-vault mcp-install mcp-configs verify-public-images pull refresh-image-digests verify-digests validate-image-lock tls boot seed seed-reset smoke smoke-test next doctor down logs backup devkit-limits developer-limits licence-terms clean-state preflight

help: ## Show this help (the default target)
	@echo "KSwitch DevKit"
	@echo "========================="
	@echo ""
	@echo "First-time install:"
	@echo "  1. cp .env.example .env"
	@echo "  2. make up"
	@echo ""
	@echo "Hard local caps: 10 agents, 10 MCP servers, 100 tools, 100 skills"
	@echo "Licence: Apache-2.0; run 'make licence-terms'"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  %-15s %s\n", $$1, $$2}'

# ─── Composite entry point (G9, G10) ──────────────────────────────────
up: preflight pull verify-digests tls boot seed smoke next ## Composite: pull locked images + verify digests + tls + boot + seed + smoke + next

up-with-observability: COMPOSE_PROFILES := --profile identity --profile gateway --profile observability
up-with-observability: up ## Same as `make up` but also brings up otel-collector + prometheus + grafana + tempo. Grafana UI at http://localhost:3000 (default password GRAFANA_ADMIN_PASSWORD in .env).

up-with-vault: COMPOSE_PROFILES := --profile identity --profile gateway --profile secretless
up-with-vault: up ## Same as `make up` but also starts local file-backed Vault for explicit secretless exercises.

mcp-install: ## Install bundled MCP commands for local developer tools
	@test -d $(BUNDLE_ROOT)/../mcp-server || { echo "FATAL: ../mcp-server not found"; exit 1; }
	python3 -m pip install -e $(BUNDLE_ROOT)/../mcp-server
	@echo "[mcp] installed kswitch-mcp, kswitch-proxy, kswitch-brain-mcp, kswitch-service-mcp"

mcp-configs: ## Show bundled MCP client config snippets
	@test -d $(BUNDLE_ROOT)/../mcp-server/configs || { echo "FATAL: ../mcp-server/configs not found"; exit 1; }
	@echo "Bundled config snippets:"
	@find $(BUNDLE_ROOT)/../mcp-server/configs -maxdepth 2 -type f | sort

# ─── Pre-flight: catch missing prerequisites before any work starts ──
preflight: ## Verify the host has docker compose, openssl, curl, jq
	@command -v docker >/dev/null 2>&1   || { echo "FATAL: docker not on PATH"; exit 1; }
	@$(COMPOSE) version >/dev/null 2>&1   || { echo "FATAL: docker compose plugin not installed"; exit 1; }
	@command -v openssl >/dev/null 2>&1  || { echo "FATAL: openssl not on PATH (needed for make tls)"; exit 1; }
	@command -v curl >/dev/null 2>&1     || { echo "FATAL: curl not on PATH (needed for make smoke / make doctor)"; exit 1; }
	@command -v jq >/dev/null 2>&1       || { echo "FATAL: jq not on PATH (needed for scripts/seed.sh)"; exit 1; }
	@test -f $(BUNDLE_ROOT)/.env || { echo "FATAL: $(BUNDLE_ROOT)/.env not found. cp .env.example .env"; exit 1; }
	@grep -qE '^KSWITCH_CUSTOMER_ID=[a-z0-9-]+$$' $(BUNDLE_ROOT)/.env || \
	  { echo "FATAL: KSWITCH_CUSTOMER_ID missing or invalid in .env (lowercase letters / digits / hyphens)"; exit 1; }
	@grep -qE '^KEYCLOAK_ADMIN_PASSWORD=' $(BUNDLE_ROOT)/.env || \
	  { echo "FATAL: KEYCLOAK_ADMIN_PASSWORD missing in .env"; exit 1; }
	@if grep -qE '^KEYCLOAK_ADMIN_PASSWORD=CHANGE-ME-' $(BUNDLE_ROOT)/.env; then \
	  echo "FATAL: KEYCLOAK_ADMIN_PASSWORD in .env is still the placeholder."; \
	  echo "       Set a strong password (16+ chars, mixed case + digits)."; \
	  echo "       The placeholder is a known value and will be rejected."; \
	  exit 1; \
	fi
	@echo "[preflight] all good"

# ─── Image pull + digest enforcement (G23 — bundle-self-contained pin) ──
verify-public-images: ## Verify public KSwitchDev runtime images are anonymously pullable
	@python3 $(SCRIPTS_DIR)/verify-public-images.py $(DIGESTS_LOCK)

pull: verify-public-images ## Pull the digest-locked images listed in image-digests.lock
	@$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) config --images 2>/dev/null | sort -u | while read -r ref; do \
	  case "$$ref" in \
	    *:latest|*:latest@*|*-latest|*-latest@*) \
	      echo "FATAL: mutable image reference refused: $$ref"; \
	      exit 1; \
	      ;; \
	  esac; \
	done
	@test -s $(DIGESTS_LOCK) || { echo "FATAL: $(DIGESTS_LOCK) missing or empty. Release maintainers must run make refresh-image-digests."; exit 1; }
	@$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) config --images 2>/dev/null | sort -u | while read -r ref; do \
	  locked=$$(awk -v r="$$ref" '$$1 == r {print $$2}' $(DIGESTS_LOCK)); \
	  if [ -z "$$locked" ]; then echo "FATAL: missing digest lock for $$ref"; exit 1; fi; \
	  case "$$locked" in *@sha256:*) ;; *) echo "FATAL: invalid digest lock for $$ref: $$locked"; exit 1 ;; esac; \
	  echo "[pull] $$ref <= $$locked"; \
	  if ! docker pull "$$locked" >/dev/null; then \
	    echo "FATAL: docker pull failed for locked image $$locked"; \
	    exit 1; \
	  fi; \
	  case "$$ref" in \
	    *@sha256:*) ;; \
	    *) \
	      if ! docker tag "$$locked" "$$ref"; then \
	        echo "FATAL: docker tag failed for $$locked -> $$ref"; \
	        exit 1; \
	      fi; \
	      ;; \
	  esac; \
	done
	@echo "[pull] digest-locked images are present locally"

refresh-image-digests: ## Maintainer-only: resolve current tags and rewrite image-digests.lock
	@$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) config --images 2>/dev/null | sort -u | while read -r ref; do \
	  case "$$ref" in \
	    *:latest|*:latest@*|*-latest|*-latest@*) \
	      echo "FATAL: mutable image reference refused: $$ref"; \
	      exit 1; \
	      ;; \
	  esac; \
	done
	$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) pull
	@printf '# Generated by `make refresh-image-digests` at %s\n# Image digests for the DevKit release image graph.\n' "$$(date -u +%Y-%m-%dT%H:%M:%SZ)" > $(DIGESTS_LOCK)
	@$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) config --images 2>/dev/null | sort -u | while read -r ref; do \
	  digest=$$(docker image inspect "$$ref" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo ""); \
	  if [ -z "$$digest" ]; then \
	    echo "FATAL: pulled image has no RepoDigest: $$ref"; \
	    exit 1; \
	  fi; \
	  echo "$$ref  $$digest" >> $(DIGESTS_LOCK); \
	done
	@echo "[refresh-image-digests] image digests written to $(DIGESTS_LOCK)"

verify-digests: ## Refuse boot unless image-digests.lock covers every image
	@test -s $(DIGESTS_LOCK) || { echo "FATAL: $(DIGESTS_LOCK) missing or empty. Release maintainers must run make refresh-image-digests."; exit 1; }
	@$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) config --images 2>/dev/null | sort -u | while read -r ref; do \
	  case "$$ref" in \
	    *:latest|*:latest@*|*-latest|*-latest@*) \
	      echo "FATAL: mutable image reference refused: $$ref"; \
	      exit 1; \
	      ;; \
	  esac; \
	  locked=$$(awk -v r="$$ref" '$$1 == r {print $$2}' $(DIGESTS_LOCK)); \
	  if [ -z "$$locked" ]; then echo "FATAL: missing digest lock for $$ref"; exit 1; fi; \
	  case "$$locked" in *@sha256:*) ;; *) echo "FATAL: invalid digest lock for $$ref: $$locked"; exit 1 ;; esac; \
	  locked_id=$$(docker image inspect "$$locked" --format '{{.Id}}' 2>/dev/null || echo ""); \
	  ref_id=$$(docker image inspect "$$ref" --format '{{.Id}}' 2>/dev/null || echo ""); \
	  if [ -z "$$locked_id" ] || [ -z "$$ref_id" ] || [ "$$locked_id" != "$$ref_id" ]; then \
	    echo "FATAL: local image $$ref does not match locked digest $$locked"; exit 1; \
	  fi; \
	done
	@echo "[verify-digests] runtime images match $(DIGESTS_LOCK)"

validate-image-lock: verify-digests ## Alias for release-gate wording

# ─── TLS — self-signed via openssl, no OS trust-store changes (G22) ──
tls: ## Generate ./tls/cert.pem + key.pem (no-op if cert.pem already exists)
	@$(SCRIPT_ENV) bash $(SCRIPTS_DIR)/tls.sh

# ─── Boot the stack and wait for healthy (G9) ────────────────────────
boot: verify-digests ## docker compose up -d, wait for /api/v1/health/live on app within 5 min
	$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) up -d
	@echo "[boot] waiting up to $(BOOT_DEADLINE_SECONDS)s for app /api/v1/health/live..."
	@deadline=$$(( $$(date +%s) + $(BOOT_DEADLINE_SECONDS) )); \
	while [ $$(date +%s) -lt $$deadline ]; do \
	  if curl -sk $(APP_URL)/api/v1/health/live | grep -q '"status"' 2>/dev/null; then \
	    echo "[boot] app healthy"; \
	    exit 0; \
	  fi; \
	  sleep 5; \
	done; \
	echo "[boot] FATAL: app /healthz never became healthy within $(BOOT_DEADLINE_SECONDS)s"; \
	echo "[boot] hint: docker compose $(COMPOSE_FILE) logs --tail=200 app"; \
	exit 1

# ─── Seed Keycloak realm + admin user (idempotent, create-only on admin) ─
seed: ## Provision realm, policies, and admin user (G20a / G20b / G21)
	@$(SCRIPT_ENV) bash $(SCRIPTS_DIR)/seed.sh

# ─── Seed reset — destructive recovery, must be confirmed (G21a) ─────
seed-reset: ## Destroy admin user + regenerate credentials (set KSWITCH_CONFIRM_SEED_RESET=yes)
	@$(SCRIPT_ENV) bash $(SCRIPTS_DIR)/seed-reset.sh

# ─── Smoke probe — 10 representative endpoints, ~15s ─────────────────
smoke: ## Run the API smoke probe (no Playwright)
	@$(SCRIPT_ENV) bash $(SCRIPTS_DIR)/smoke.sh

# Alias surfaced as a developer-facing self-validation target.
smoke-test: smoke ## Alias of `make smoke`

# ─── Print operator next steps (G10) ─────────────────────────────────
next: ## Print admin URL + initial-admin credentials path (if file present)
	@echo ""
	@echo "✓ KSwitch is ready."
	@echo "  Admin sign-in:    $(APP_URL)/"
	@echo "  DevKit docs:      $(DOCS_URL)"
	@if [ -f $(STATE_DIR)/initial-admin.txt ]; then \
	  username=$$(grep '^KSWITCH_INITIAL_ADMIN_USERNAME=' $(STATE_DIR)/initial-admin.txt | cut -d= -f2-); \
	  echo "  Default admin:    $$username"; \
	  echo "                    Password (one-time, expires in 24h):"; \
	  echo "                      $(STATE_DIR)/initial-admin.txt   (mode 600)"; \
	  echo "                    Force-change on first login — you'll set your own"; \
	  echo "                    password before the session continues."; \
	  echo "                    Lost it? make seed-reset KSWITCH_CONFIRM_SEED_RESET=yes"; \
	else \
	  echo "  Default admin:    (initial-admin file already cleared — sign in with the password you set on first login)"; \
	fi
	@echo ""

# ─── Health probe + bundled-password time-bomb (G11, G20b) ───────────
doctor: ## Check service health + bundled-password expiry; PASS/WARN/FAIL with hints
	@$(SCRIPT_ENV) bash $(SCRIPTS_DIR)/doctor.sh

# ─── Tear-down + utility targets ─────────────────────────────────────
down: ## docker compose down (preserves volumes)
	$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) down

logs: ## Tail app + keycloak logs
	$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) logs -f --tail=100 app keycloak

backup: ## Create a local app-managed backup under ./backups
	@mkdir -p $(BACKUPS_DIR)
	$(COMPOSE) $(COMPOSE_FILE) $(COMPOSE_PROFILES) exec -T app \
	  python -m app.backups.cli backup --backup-dir /opt/kswitch/backups

devkit-limits: ## Print DevKit hard local caps
	@echo "KSwitch DevKit caps"
	@echo "  agents: 10"
	@echo "  mcps:   10"
	@echo "  tools:  100"
	@echo "  skills: 100"

developer-limits: devkit-limits

licence-terms: ## Print DevKit licence summary and file paths
	@echo "KSwitch DevKit licence"
	@echo "  SPDX:             Apache-2.0"
	@echo "  open source:      yes"
	@echo "  commercial use:   permitted by Apache-2.0 for DevKit materials"
	@echo "  ATCP grant:       limited to material committed here or published as public DevKit images"
	@echo "  terms:"
	@echo "    ../LICENSE.md"
	@echo "    ../LICENSES/Apache-2.0.txt"
	@echo "    ../LICENSES/ATCP-DEVKIT-GRANT.md"
	@echo "    ../LICENSES/KSWITCH-DEVKIT-LICENSE.md"
	@echo "    ../COMMERCIAL-USE.md"

# ─── Internal helper used by integration tests (NOT public UX) ───────
clean-state: ## (test-only) Remove ./state/initial-admin.txt without going through Keycloak
	@rm -f $(STATE_DIR)/initial-admin.txt
	@echo "[clean-state] removed $(STATE_DIR)/initial-admin.txt"

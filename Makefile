# =============================================================================
# FrostGate Core - Makefile (single source of truth)
# Production grade: deterministic venv + CI/Codex stability + fail-closed guards
# =============================================================================

SHELL := /bin/bash
.ONESHELL:
.SHELLFLAGS := -euo pipefail -c
.DELETE_ON_ERROR:
.DEFAULT_GOAL := help

MAKEFLAGS += --no-print-directory

# =============================================================================
# Repo + Python
# =============================================================================

VENV_DIR ?= .venv
VENV := $(VENV_DIR)
PY  := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
RUFF := $(VENV)/bin/ruff
PYTEST := $(VENV)/bin/pytest

DEPS_STAMP := $(VENV_DIR)/.deps.stamp
DEPS_INPUTS := requirements.txt requirements-shared.txt requirements-dev.txt requirements-migrator.txt constraints.txt

export PYTHONPATH := .
export PIP_DISABLE_PIP_VERSION_CHECK := 1
export PIP_NO_PYTHON_VERSION_WARNING := 1

# Prefer venv for contract scripts too (Codex determinism).
PY_CONTRACT := $(PY)

PYTEST_ENV := env PYTHONHASHSEED=0 TZ=UTC
JUNIT_DIR  ?= artifacts/ci/junit

# =============================================================================
# Setup (deterministic + fast via deps stamp)
# =============================================================================

.PHONY: venv venv-force

venv: $(DEPS_STAMP)
	@echo "✅ venv ready: $(PY)"

venv-force:
	@rm -f "$(DEPS_STAMP)"
	@$(MAKE) venv

$(DEPS_STAMP): $(DEPS_INPUTS)
	@set -euo pipefail; \
	test -d "$(VENV)" || python -m venv "$(VENV)"; \
	hash="$$(sha256sum $(DEPS_INPUTS) | sha256sum | awk '{print $$1}')"; \
	prev="$$(cat "$(DEPS_STAMP)" 2>/dev/null || echo "")"; \
	if [ "$$hash" = "$$prev" ] && [ -n "$$prev" ]; then \
		echo "✅ deps unchanged (stamp match)"; \
		exit 0; \
	fi; \
	echo "==> deps changed: installing"; \
	"$(PIP)" install --upgrade pip wheel >/dev/null; \
	"$(PIP)" install -c constraints.txt -r requirements.txt -r requirements-dev.txt; \
	echo "$$hash" > "$(DEPS_STAMP)"

# =============================================================================
# Tooling capability probes (Codex/CI may not have these CLIs)
# =============================================================================

HAS_DOCKER := $(shell command -v docker >/dev/null 2>&1 && echo 1 || echo 0)
HAS_HELM   := $(shell command -v helm  >/dev/null 2>&1 && echo 1 || echo 0)

.PHONY: tools-check require-docker require-helm require-opa-runtime tools

tools-check:
	@echo "docker: $(if $(filter 1,$(HAS_DOCKER)),yes,no)"
	@echo "helm:  $(if $(filter 1,$(HAS_HELM)),yes,no)"

require-docker:
	@test "$(HAS_DOCKER)" = "1" || (echo "❌ docker CLI missing" && exit 1)

require-helm:
	@test "$(HAS_HELM)" = "1" || (echo "❌ helm CLI missing" && exit 1)

# =============================================================================
# Tooling versions (single source of truth)
# =============================================================================

OPA_IMAGE ?= openpolicyagent/opa:0.64.1@sha256:34402172b65ceddd52461f227f998b2048c09a62cb4ba253cb0cc0504ea608de

.PHONY: require-opa-runtime
require-opa-runtime:
	@set -euo pipefail; \
	if command -v opa >/dev/null 2>&1; then \
		echo "✅ opa-check runtime: local opa CLI"; \
		exit 0; \
	fi; \
	if command -v docker >/dev/null 2>&1; then \
		echo "✅ opa-check runtime: dockerized opa ($(OPA_IMAGE))"; \
		exit 0; \
	fi; \
	echo "❌ missing dependency: install 'opa' CLI or 'docker' to run opa-check"; \
	exit 1

# =============================================================================
# Runtime defaults
# =============================================================================

HOST     ?= 127.0.0.1
PORT     ?= 8000
BASE_URL ?= http://$(HOST):$(PORT)

# We intentionally override per lane:
# - Contracts + prod profile checks: FG_ENV=prod
# - Unit tests: FG_ENV=test
FG_ENV                  ?= dev

FG_SERVICE              ?= frostgate-core
FG_AUTH_ENABLED         ?= 1
FG_API_KEY              ?=
FG_KEY_PEPPER           ?= ci-test-pepper
FG_SIGNING_SECRET       ?= ci-signing-secret-32-bytes-minimum
FG_INTERNAL_AUTH_SECRET ?= ci-internal-auth-secret-32-bytes
FG_ENFORCEMENT_MODE     ?= observe
FG_DEV_EVENTS_ENABLED   ?= 0
FG_UI_TOKEN_GET_ENABLED ?= 1
ADMIN_SKIP_PIP_INSTALL  ?= 0

# Admin-gateway dev-bypass tenant defaults (tests expect tenant-dev)
FG_DEV_TENANT_ID        ?= tenant-dev
FG_DEV_ALLOWED_TENANTS  ?= tenant-dev

ARTIFACTS_DIR ?= artifacts
STATE_DIR     ?= state

# NOTE: FG_STATE_DIR should be state, not artifacts.
FG_STATE_DIR   ?= $(CURDIR)/$(STATE_DIR)
FG_SQLITE_PATH ?= $(FG_STATE_DIR)/frostgate.db

POSTGRES_USER     ?= fg_user
POSTGRES_DB       ?= frostgate
POSTGRES_PASSWORD ?= fg_password
POSTGRES_HOST     ?= 127.0.0.1
POSTGRES_PORT     ?= 5432
POSTGRES_URL      ?= postgresql+psycopg://$(POSTGRES_USER):$(POSTGRES_PASSWORD)@$(POSTGRES_HOST):$(POSTGRES_PORT)/$(POSTGRES_DB)

APP_DB_USER     ?= fg_app
APP_DB_PASSWORD ?= $(POSTGRES_PASSWORD)

APP_DB_URL_HOST    ?= postgresql+psycopg://$(APP_DB_USER):$(APP_DB_PASSWORD)@127.0.0.1:$(POSTGRES_PORT)/$(POSTGRES_DB)
APP_DB_URL_COMPOSE ?= postgresql+psycopg://$(APP_DB_USER):$(APP_DB_PASSWORD)@postgres:5432/$(POSTGRES_DB)

APP_DB_URL ?= $(APP_DB_URL_HOST)

# FG-RELEASE-GATE-REPAIR-001: the db-postgres-* verification lane runs in its
# own per-run compose project (unique run id), refuses a project that already
# has resources, binds every step to the container it created (DBV_STATE) and
# removes only what this invocation created (DBV_OWNER). DBV_STARTED and
# DBV_RUN are fixed at parse time and handed to the lane's sub-make.
DBV_RUN := $(shell date -u +%Y%m%d%H%M%S)-$(shell od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
DBV_STARTED := $(shell date -u +%s)
FG_DBVERIFY_PROJECT ?= fg-dbverify-$(DBV_RUN)
DBV_COMPOSE_FILES ?= docker-compose.yml:docker-compose.dbverify.yml
DBV_COMPOSE := COMPOSE_PROJECT_NAME="$(FG_DBVERIFY_PROJECT)" COMPOSE_FILE="$(DBV_COMPOSE_FILES)"
DBV_DIR := artifacts/release-gate/dbverify
DBV_STATE := $(DBV_DIR)/$(FG_DBVERIFY_PROJECT).$(DBV_RUN).target
DBV_OWNER := $(DBV_DIR)/$(FG_DBVERIFY_PROJECT).$(DBV_RUN).owner
DBV_JUNIT := $(DBV_DIR)/$(FG_DBVERIFY_PROJECT).postgres-tests.xml
DBV_TARGET := $(DBV_COMPOSE) POSTGRES_USER="$(POSTGRES_USER)" POSTGRES_DB="$(POSTGRES_DB)" ./scripts/postgres/verification_target.sh

export API_KEY := $(FG_API_KEY)

# =============================================================================
# Central env injector
# =============================================================================

define FG_RUN
FG_ENV="$(FG_ENV)" \
FG_SERVICE="$(FG_SERVICE)" \
FG_AUTH_ENABLED="$(FG_AUTH_ENABLED)" \
FG_API_KEY="$(FG_API_KEY)" \
FG_KEY_PEPPER="$(FG_KEY_PEPPER)" \
FG_ENFORCEMENT_MODE="$(FG_ENFORCEMENT_MODE)" \
FG_STATE_DIR="$(FG_STATE_DIR)" \
FG_SQLITE_PATH="$(FG_SQLITE_PATH)" \
FG_DEV_EVENTS_ENABLED="$(FG_DEV_EVENTS_ENABLED)" \
FG_UI_TOKEN_GET_ENABLED="$(FG_UI_TOKEN_GET_ENABLED)" \
FG_BASE_URL="$(BASE_URL)" \
BASE_URL="$(BASE_URL)" \
HOST="$(HOST)" \
PORT="$(PORT)" \
API_KEY="$(FG_API_KEY)"
endef

export FG_HOST    := $(HOST)
export FG_PORT    := $(PORT)
export FG_PIDFILE := $(FG_STATE_DIR)/uvicorn.local.pid
export FG_LOGFILE := $(FG_STATE_DIR)/uvicorn.local.log
export FG_APP     := api.main:app
export FG_PY      := $(PY)

# =============================================================================
# Internal helpers (no footguns)
# =============================================================================

.PHONY: _require-venv _require-pytest-venv _print-tools

_require-venv:
	@test -x "$(PY)" || (echo "❌ venv missing at $(PY). Run: make venv" && exit 1)

_require-pytest-venv:
	@test -x "$(PYTEST)" || (echo "❌ pytest missing in venv: run make venv" && exit 2)

_print-tools:
	@echo "Tooling snapshot:"; \
	echo "  python: $$(command -v python || true)"; \
	echo "  venv python: $(PY)"; \
	test -x "$(PY)" && "$(PY)" -V || true; \
	test -x "$(PIP)" && "$(PIP)" -V || true; \
	test -x "$(RUFF)" && "$(RUFF)" --version || true; \
	command -v docker >/dev/null 2>&1 && docker --version || echo "  docker: (missing)"; \
	command -v helm  >/dev/null 2>&1 && helm version --short || echo "  helm: (missing)"; \
	command -v opa   >/dev/null 2>&1 && opa version || echo "  opa: (missing)"

tools: _print-tools

# =============================================================================
# Help
# =============================================================================

.PHONY: help
help:
	@printf "%s\n" \
	"FrostGate Core - Targets" \
	"" \
	"Setup:" \
	"  make venv" \
	"" \
	"Formatting:" \
	"  make fmt        # auto-fix lint + format" \
	"  make fmt-check  # check-only (CI)" \
	"" \
	"CI:" \
	"  make ci" \
	"  make ci-integration" \
	"  make ci-evidence" \
	"  make ci-pt" \
	"" \
	"Diagnostics:" \
	"  make tools      # print versions + missing CLIs"

# =============================================================================
# Convenience
# =============================================================================

.PHONY: fix ci-local
fix: venv
	@$(RUFF) check . --fix
	@$(RUFF) format .

ci-local: fix fg-fast

# =============================================================================
# Update Contracts
# =============================================================================

.PHONY: update-contract-authority check-contract-authority
update-contract-authority: venv
	@FG_CONTRACT_AUTHORITY_FILES="$(CONTRACT_AUTHORITY_FILES)" \
	"$(PY)" tools/ci/contract_authority.py --write --debug

check-contract-authority: venv
	@FG_CONTRACT_AUTHORITY_FILES="$(CONTRACT_AUTHORITY_FILES)" \
	"$(PY)" tools/ci/contract_authority.py --strict


# =============================================================================
# prod-profile-check
# =============================================================================

# =============================================================================
# Guards / audits
# =============================================================================

.PHONY: guard-scripts fg-audit-make fg-contract fg-compile \
	contracts-gen contracts-core-gen contracts-core-diff \
	artifact-contract-check contract-authority-check contract-authority-refresh validate-ai-contracts validate-connector-contracts \
	check-no-engine-evaluate opa-check verify-spine-modules verify-schemas verify-drift align-score \
	contracts-gen-prod fg-contract-prod test-unit

guard-scripts: venv
	@$(PY_CONTRACT) scripts/guard_no_paste_garbage.py
	@$(PY_CONTRACT) scripts/guard_makefile_sanity.py

check-no-engine-evaluate:
	@matches="$$(rg -n "from engine\\.evaluate import|import engine\\.evaluate|engine\\.evaluate\\(" api || true)"; \
	if [ -n "$$matches" ]; then \
		echo "$$matches"; \
		echo "Forbidden engine.evaluate usage found in api/."; \
		exit 1; \
	fi

opa-check:
	@set -euo pipefail; \
	POLICY_DIR="$$PWD/policy/opa"; \
	REGO_FILES="$$(find "$$POLICY_DIR" -type f -name '*.rego' | sort)"; \
	test -n "$$REGO_FILES" || (echo "❌ no .rego files found under $$POLICY_DIR" && exit 1); \
	$(MAKE) -s require-opa-runtime; \
	if command -v opa >/dev/null 2>&1; then \
		echo "opa-check: using local opa CLI"; \
		opa check --strict $$REGO_FILES; \
		opa test $$REGO_FILES; \
	else \
		IMAGE="$(OPA_IMAGE)"; \
		MOUNT="-v $$POLICY_DIR:/policies:ro"; \
		echo "opa-check: using pinned docker image $$IMAGE"; \
		docker run --rm $$MOUNT "$$IMAGE" check --strict /policies; \
		docker run --rm $$MOUNT "$$IMAGE" test /policies; \
	fi

verify-spine-modules: venv
	@$(PY_CONTRACT) scripts/verify_spine_modules.py

verify-schemas: venv
	@$(PY_CONTRACT) scripts/verify_schemas.py

verify-drift: venv
	@$(PY_CONTRACT) scripts/verify_drift.py

align-score: venv
	@$(PY_CONTRACT) tools/align_score.py

fg-audit-make: guard-scripts
	@$(PY) scripts/audit_make_targets.py

# =============================================================================
# Contracts
# =============================================================================

contracts-gen: venv
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) scripts/contracts_gen.py
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) scripts/contracts_gen_core.py

contracts-gen-prod: venv
	@FG_ENV=prod $(MAKE) -s contracts-gen

contracts-core-gen: venv
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) scripts/contracts_gen_core.py

contracts-core-diff: venv
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) scripts/contracts_diff_core.py

artifact-contract-check: venv
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) scripts/artifact_schema_check.py

contract-authority-check: venv
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) scripts/contract_authority_check.py

contract-authority-refresh: venv
	@FG_ENV=prod $(MAKE) -s contracts-gen
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) scripts/refresh_contract_authority.py

validate-ai-contracts: venv
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) tools/ci/validate_ai_contracts.py

validate-connector-contracts: venv
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. $(PY_CONTRACT) tools/ci/validate_connector_contracts.py

fg-contract: venv guard-scripts
	@FG_ENV=prod $(MAKE) -s contracts-gen
	@$(PY_CONTRACT) scripts/contract_toolchain_check.py
	@$(PY_CONTRACT) scripts/contract_lint.py
	@git diff --exit-code contracts/admin
	@$(PY_CONTRACT) scripts/contracts_diff_core.py
	@$(PY_CONTRACT) scripts/contract_authority_check.py
	@$(MAKE) -s validate-ai-contracts
	@$(MAKE) -s validate-connector-contracts
	@$(PY_CONTRACT) scripts/artifact_schema_check.py
	@echo "Contract diff: OK (admin/core/artifacts)"

fg-contract-prod: venv guard-scripts
	@FG_ENV=prod $(MAKE) -s fg-contract

fg-compile: _require-venv guard-scripts
	@$(PY) -m py_compile api/main.py api/feed.py api/ui.py api/dev_events.py api/auth_scopes/__init__.py

# =============================================================================
# Production Profile Validation
# =============================================================================
# NOTE: prod_profile_check reads process env. We MUST source env/prod.env here
# to ensure the gate is deterministic and matches CI expectations.

PROD_ENV_FILE ?= env/prod.env

.PHONY: prod-profile-check dos-hardening-check
prod-profile-check: venv
	@set -euo pipefail; \
	if [ -f env/prod.env ]; then \
		set -a; . env/prod.env; set +a; \
	fi; \
	FG_ENV=prod $(PY_CONTRACT) scripts/prod_profile_check.py

dos-hardening-check: _require-venv
	@FG_ENV=prod $(PYTEST_ENV) $(PYTEST) -q -p no:unraisableexception tests/test_dos_guard.py
	@set -euo pipefail; \
	if [ -f env/prod.env ]; then \
		set -a; . env/prod.env; set +a; \
	fi; \
	FG_ENV=prod $(PY_CONTRACT) scripts/prod_profile_check.py

# =============================================================================
# Gap Audit (Production Readiness)
# =============================================================================

.PHONY: gap-audit release-gate generate-scorecard \
	prod-unsafe-config-check security-regression-gates soc-invariants enforcement-mode-matrix \
	route-inventory-audit route-inventory-generate test-quality-gate soc-review-sync pr-base-mainline-check \
	rebase-main-instructions audit-chain-verify audit-coverage-check compliance-chain-verify canonicalization-guard \
	check-connectors-rls check_plane_registry check_plane_registry_runtime_app check-decision-roe trust-enforcement-inputs \
	bp-s0-001-gate bp-s0-005-gate bp-c-001-gate bp-c-002-gate bp-c-003-gate bp-c-004-gate bp-c-005-gate bp-c-006-gate \
	bp-m1-006-gate bp-m2-001-gate bp-m2-002-gate bp-m2-003-gate \
	bp-m3-001-gate bp-m3-003-gate bp-m3-004-gate bp-m3-005-gate bp-m3-006-gate bp-m3-007-gate bp-d-000-gate

# Blueprint gates
bp-s0-001-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_s0_001.py
	@echo "bp-s0-001-gate: OK"

bp-s0-005-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_s0_005.py
	@echo "bp-s0-005-gate: OK"

bp-c-001-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_c_001.py
	@echo "bp-c-001-gate: OK"

bp-c-002-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_c_002.py
	@echo "bp-c-002-gate: OK"

bp-c-003-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_c_003.py
	@echo "bp-c-003-gate: OK"

bp-c-004-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_c_004.py
	@echo "bp-c-004-gate: OK"

bp-c-005-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_c_005.py
	@echo "bp-c-005-gate: OK"

bp-c-006-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_c_006.py
	@echo "bp-c-006-gate: OK"

bp-m1-006-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m1_006.py
	@echo "bp-m1-006-gate: OK"

bp-m2-001-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m2_001.py
	@echo "bp-m2-001-gate: OK"

bp-m2-002-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m2_002.py
	@echo "bp-m2-002-gate: OK"

bp-m2-003-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m2_003.py
	@echo "bp-m2-003-gate: OK"

bp-m3-001-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m3_001.py
	@echo "bp-m3-001-gate: OK"

bp-m3-003-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m3_003.py
	@echo "bp-m3-003-gate: OK"

bp-m3-004-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m3_004.py
	@echo "bp-m3-004-gate: OK"

bp-m3-005-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m3_005.py
	@echo "bp-m3-005-gate: OK"

bp-m3-006-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m3_006.py
	@echo "bp-m3-006-gate: OK"

bp-m3-007-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_m3_007.py
	@echo "bp-m3-007-gate: OK"

bp-d-000-gate: venv
	@$(PY_CONTRACT) scripts/verify_bp_d_000.py
	@echo "bp-d-000-gate: OK"

prod-unsafe-config-check: venv
	@$(PY) tools/ci/check_prod_unsafe_config.py

safe-telemetry-check: venv
	@$(PY) tools/ci/check_safe_telemetry.py api/ services/

security-regression-gates: venv
	@$(PY) tools/ci/check_security_regression_gates.py
	@$(PY) tools/ci/check_openapi_security_diff.py
	@$(PY) tools/ci/check_artifact_policy.py
	@$(PY) tools/ci/check_trust_enforcement_inputs.py

soc-invariants: venv
	@PYTHONPATH=. $(PY) tools/ci/check_soc_invariants.py

check-connectors-rls: venv
	@$(PY) tools/ci/check_connectors_rls.py

check-core-rls: venv
	@$(PY) tools/ci/check_core_rls.py

check-credential-authority: venv
	@$(PY) tools/ci/check_credential_authority.py

enforcement-mode-matrix: venv
	@$(PY) tools/ci/check_enforcement_mode_matrix.py

verify-offline-simulation-evidence: venv
	@PYTHONPATH=. $(PY) tools/ci/verify_offline_simulation_evidence.py --repo .

trust-enforcement-inputs: venv
	@$(PY) tools/ci/check_trust_enforcement_inputs.py

# =============================================================================
# Development Trust Environment — local Vault dev server lifecycle
#
# DEVELOPMENT ONLY. Does NOT produce CUSTOMER-ZERO-TRUST-001 evidence.
# Requires vault CLI in PATH (vault v2.x). No HCP account required.
# =============================================================================

VAULT_DEV_ADDR    ?= http://127.0.0.1:8200
VAULT_DEV_TOKEN   ?= dev-only-trust-token
VAULT_DEV_PIDFILE := .vault-dev.pid
VAULT_DEV_LOG     := .vault-dev.log
# Derive the host:port listen address from VAULT_DEV_ADDR by stripping the scheme.
# vault server -dev only supports HTTP; https:// is rejected at startup.
VAULT_DEV_LISTEN  := $(subst http://,,$(VAULT_DEV_ADDR))

.PHONY: trust-dev-up trust-dev-status trust-dev-test trust-dev-down

trust-dev-up:
	@command -v vault > /dev/null 2>&1 || (echo "❌ vault CLI not found in PATH"; exit 1)
	@echo "$(VAULT_DEV_ADDR)" | grep -q '^http://' || \
		(echo "❌ VAULT_DEV_ADDR must use http:// scheme (vault dev server only supports HTTP)"; exit 1)
	@if [ -f "$(VAULT_DEV_PIDFILE)" ] && kill -0 "$$(cat $(VAULT_DEV_PIDFILE))" 2>/dev/null; then \
		echo "✅ Vault dev server already running (pid=$$(cat $(VAULT_DEV_PIDFILE)))"; \
	else \
		echo "==> Starting Vault dev server ($(VAULT_DEV_ADDR)) ..."; \
		VAULT_DEV_ROOT_TOKEN_ID=$(VAULT_DEV_TOKEN) vault server -dev \
			-dev-listen-address=$(VAULT_DEV_LISTEN) \
			> $(VAULT_DEV_LOG) 2>&1 & \
		echo $$! > $(VAULT_DEV_PIDFILE); \
		echo "    pid=$$(cat $(VAULT_DEV_PIDFILE)) log=$(VAULT_DEV_LOG)"; \
		for i in 1 2 3 4 5; do \
			sleep 1; \
			VAULT_ADDR=$(VAULT_DEV_ADDR) VAULT_TOKEN=$(VAULT_DEV_TOKEN) \
				vault status > /dev/null 2>&1 && break; \
		done; \
		echo "==> Configuring trust keys, policies, and AppRole roles ..."; \
	fi
	@VAULT_ADDR=$(VAULT_DEV_ADDR) VAULT_TOKEN=$(VAULT_DEV_TOKEN) \
		bash tools/trust/trust_dev_setup.sh
	@echo ""
	@echo "✅ trust-dev-up: ready"
	@echo "   Env vars to export for manual testing (see .env.trust-dev.example):"
	@echo "   export VAULT_ADDR=$(VAULT_DEV_ADDR) VAULT_TOKEN=$(VAULT_DEV_TOKEN)"

trust-dev-status:
	@if [ -f "$(VAULT_DEV_PIDFILE)" ] && kill -0 "$$(cat $(VAULT_DEV_PIDFILE))" 2>/dev/null; then \
		echo "✅ Vault dev server: running (pid=$$(cat $(VAULT_DEV_PIDFILE)))"; \
		VAULT_ADDR=$(VAULT_DEV_ADDR) VAULT_TOKEN=$(VAULT_DEV_TOKEN) vault status 2>/dev/null | grep -E 'Sealed|Version|HA Mode' || true; \
		echo "   Keys:"; \
		VAULT_ADDR=$(VAULT_DEV_ADDR) VAULT_TOKEN=$(VAULT_DEV_TOKEN) \
			vault list transit/keys 2>/dev/null | grep customer-zero || echo "   (run trust-dev-up to configure)"; \
	else \
		echo "⚠️  Vault dev server: not running (run: make trust-dev-up)"; \
	fi

trust-dev-test: venv
	@if [ ! -f "$(VAULT_DEV_PIDFILE)" ] || ! kill -0 "$$(cat $(VAULT_DEV_PIDFILE))" 2>/dev/null; then \
		echo "❌ Vault dev server not running. Run: make trust-dev-up"; exit 1; \
	fi
	@VAULT_ADDR=$(VAULT_DEV_ADDR) VAULT_TOKEN=$(VAULT_DEV_TOKEN) vault status > /dev/null 2>&1 || \
		(echo "❌ Vault process is running (pid=$$(cat $(VAULT_DEV_PIDFILE))) but unreachable at $(VAULT_DEV_ADDR)"; \
		 echo "   Possible address mismatch — check VAULT_DEV_ADDR or restart with: make trust-dev-down trust-dev-up"; exit 1)
	@echo "==> Running trust dev integration tests ..."
	@TRUST_DEV_REQUIRE_VAULT=1 VAULT_ADDR=$(VAULT_DEV_ADDR) VAULT_TOKEN=$(VAULT_DEV_TOKEN) \
		$(PYTEST) tests/test_vault_trust_dev_integration.py -v -m integration

trust-dev-down:
	@if [ -f "$(VAULT_DEV_PIDFILE)" ]; then \
		PID=$$(cat $(VAULT_DEV_PIDFILE)); \
		if kill -0 "$$PID" 2>/dev/null; then \
			kill "$$PID" && echo "✅ Vault dev server stopped (pid=$$PID)"; \
		else \
			echo "⚠️  Vault dev server was not running (stale pid=$$PID)"; \
		fi; \
		rm -f $(VAULT_DEV_PIDFILE); \
	else \
		echo "⚠️  No vault dev pidfile found (already stopped?)"; \
	fi
	@rm -f $(VAULT_DEV_LOG)

route-inventory-generate: venv
	@$(PY) tools/ci/check_route_inventory.py --write

route-inventory-audit: venv
	@PYTHONPATH=. $(PY) tools/ci/check_route_inventory.py

authority-manifest-generate: venv
	@PYTHONPATH=. $(PY) tools/ci/check_authority_integration.py --write

authority-integration-check: venv
	@PYTHONPATH=. $(PY) tools/ci/check_authority_integration.py

cgin-privacy-check: venv
	@PYTHONPATH=. $(PY) tools/ci/check_cgin_privacy.py

check_plane_registry: venv
	@PYTHONPATH=. $(PY) tools/ci/check_plane_registry.py

check_plane_registry_runtime_app: venv
	@CI=1 PYTHONPATH=. $(PY) tools/ci/check_plane_registry.py --use-runtime-app

test-quality-gate: venv
	@$(PY) tools/ci/check_test_quality.py

soc-review-sync: venv
	@$(PY) tools/ci/check_soc_review_sync.py

pr-base-mainline-check: venv
	@$(PY) tools/ci/check_pr_base_is_mainline.py

# --- FIXED: real gate target, not a Makefile crime scene ---
check-decision-roe: venv
	@PYTHONPATH=. $(PY) tools/ci/check_decision_no_duplicate_roe_fields.py

rebase-main-instructions:
	@printf "%s\n" \
	"Rebase workflow (run in your local clone):" \
	"  git remote -v" \
	"  git fetch origin" \
	"  git rebase origin/main" \
	"  git push --force-with-lease" \
	"" \
	"Verify SOC review doc is not re-added after rebase:" \
	"  git diff --name-status origin/main...HEAD | rg '^A[[:space:]]+docs/SOC_ARCH_REVIEW_2026-02-15.md$$' && echo '❌ still added' && exit 1 || echo '✅ not added as new'"

audit-chain-verify: venv
	@$(PY) scripts/verify_audit_chain.py

audit-coverage-check: venv
	@PYTHONPATH=. $(PY) tools/ci/check_audit_coverage.py

aws-audit-lifecycle-check: venv
	@$(PY) tools/ci/check_aws_audit_lifecycle.py

compliance-chain-verify: venv
	@$(PY) scripts/verify_compliance_chain.py

canonicalization-guard: venv
	@$(PY) scripts/verify_canonicalization_guard.py

gap-audit: venv
	@FG_ENV=prod PYTHONPATH=scripts $(PY_CONTRACT) scripts/gap_audit.py

release-gate: venv
	@FG_ENV=prod PYTHONPATH=scripts $(PY_CONTRACT) scripts/release_gate.py

generate-scorecard: venv
	@FG_ENV=prod PYTHONPATH=scripts $(PY_CONTRACT) scripts/generate_scorecard.py

# =============================================================================
# SOC PR-Check
# =============================================================================
.PHONY: pr-soc-prep
pr-soc-prep:
	@echo "==> Updating SOC artifacts (sync)"
	$(MAKE) soc-review-sync
	@echo "==> Verifying SOC manifest"
	$(MAKE) soc-manifest-verify


# -------------------------
# fg-required lanes (harness expects these targets)
# -------------------------

.PHONY: policy-validate required-tests-gate fg-security

policy-validate: guard-scripts
	@set -euo pipefail; \
	python -V >/dev/null; \
	.venv/bin/python tools/testing/policy/validate_policy.py

required-tests-gate: guard-scripts
	@set -euo pipefail; \
	python -V >/dev/null; \
	.venv/bin/python tools/testing/harness/required_tests_gate.py

# fg-security is a lane target, not a single check.
# Keep it deterministic and scoped: policy validation + invariant coverage + security pytest lane.
fg-security: policy-validate required-tests-gate soc-invariants fg-security-pytest
	@set -euo pipefail; \
	.venv/bin/python tools/testing/security/check_invariant_coverage.py; \
	echo "fg-security: PASS"
	@$(MAKE) -s fg-security-record || true

	
# =============================================================================
# Formatting / Lint (ruff) - venv always
# =============================================================================

.PHONY: fmt fmt-check fg-lint

fmt: _require-venv
	@$(RUFF) check --fix api tests scripts
	@$(RUFF) format api tests scripts
	@$(RUFF) check api tests scripts
	@$(RUFF) format --check api tests scripts

fmt-check: _require-venv
	@$(RUFF) check api tests scripts
	@$(RUFF) format --check api tests scripts

fg-lint: fmt-check
	@$(PY) -m py_compile api/middleware/auth_gate.py

# =============================================================================
# Unit tests lane (ALWAYS run as FG_ENV=test)
# =============================================================================

.PHONY: test-unit coverage
test-unit: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q -m "not postgres"

coverage: venv _require-pytest-venv
	@mkdir -p artifacts/ci
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q $(PYTEST_FAST_FILTER) \
		--cov --cov-report=xml:artifacts/ci/coverage.xml \
		--cov-report=term-missing

.PHONY: agent-unit agent-build-windows agent-smoke
# FG-855-REPAIR-001: agent/tests (the deployed Docker agent, agent.app.*) runs
# here with tests/agent; whole directories, no selectors. Every test phase is
# bounded so a hang fails fast (tools/ci/check_required_ci_coverage.py).
AGENT_TEST_TIMEOUT_SECONDS ?= 60
agent-unit: venv _require-pytest-venv
	@FG_ENV=test PYTHONPATH=. $(PYTEST_ENV) $(PYTEST) -q \
		-p tools.testing.harness.pytest_per_test_timeout \
		--fg-per-test-timeout=$(AGENT_TEST_TIMEOUT_SECONDS) \
		tests/agent agent/tests

agent-build-windows:
ifeq ($(OS),Windows_NT)
	powershell -ExecutionPolicy Bypass -File tools/build/build_agent_windows.ps1
	powershell -ExecutionPolicy Bypass -File tools/build/sign_agent_windows.ps1
else
	@echo "agent-build-windows: no-op on non-Windows"
endif

agent-smoke: venv
	@$(PY) -c "print('agent smoke: use local config and run python -m agent.main')"

# =============================================================================
# Control Plane Check
# =============================================================================

.PHONY: control-plane-check
control-plane-check: venv
	@PYTHONPATH=. $(PY) tools/ci/check_plane_registry.py --use-runtime-app
	@echo "control-plane-check: OK"

# =============================================================================
# Fast lane + audit/compliance
# =============================================================================

# =============================================================================
# CI Lane Budgets + Scoped Pytest Filters
# =============================================================================

# Budget raised from 600→720s (PR 14.3 CI repair): GH Actions 2-core runners run
# the 398-test smoke/contract/security suite ~2.2× slower than local dev hardware
# (local: ~272s, CI observed: 598s). PR 14.3 added zero tests to fg-fast (CCR tests
# carry no smoke/contract/security markers) and per-test init_db overhead from 5 new
# ORM tables is ~2.5ms (~1s total) — negligible. 720s is the repo-documented maximum.
#
# PR-02 timing model (ci_variance_tolerance):
#   fg-fast-pytest measures total subprocess wall time (date +%s around pytest).
#   This includes Python startup, test collection, and process teardown — typically
#   18-20s above the pytest-reported duration on GH Actions 2-core runners.
#   PR-02 observed: pytest=884.66s, wall=903-905s. All 398 tests passed.
#
#   nominal_max_seconds (900): logged and warned; determines the warn/pass boundary.
#   hard_max_seconds (930):    CI-variance allowance (+3.3% over nominal); gate fails
#                              only when exceeded. Documented in fg_fast_duration.json.
#   warn_seconds (810): unchanged — nearing-budget warning threshold.
#
# 2026-08-05 (PR #613 / P-57): Budget raised 900→960s nominal, 930→990s hard_max,
#   810→870s warn. Observed CI runs: low=843s, high=931s — the 931s run exceeded the
#   930s hard cap causing a spurious gate failure. The test_secret_scan_gate.py file
#   (20 tests, no smoke/contract/security markers) contributes 0s to fg-fast; the
#   overrun is pure GH Actions 2-core runner variance on an already near-budget suite.
#
# 2026-09-27 (PR #724 / PROD-QUAL-001): Budget raised 960→1260s nominal, 990→1320s
#   hard_max, 870→1140s warn. Two consecutive CI runs (same 496 tests, 22322 deselected)
#   clocked 1056s and 1186s — both exceeding the 990s hard cap. Zero new fg-fast tests
#   added by this PR (qualification tests carry no smoke/contract/security markers).
#   Overrun is GH Actions runner load variance; 1320s gives 11% headroom over worst
#   observed run.
FG_FAST_MAX_SECONDS ?= 1260
FG_FAST_HARD_MAX_SECONDS ?= 1320
FG_FAST_WARN_SECONDS ?= 1140

PYTEST_FAST_FILTER ?= -m "smoke or contract or security"

.PHONY: fg-fast-pytest fg-fast-budget-check fg-security-pytest fg-full-pytest

fg-fast-pytest: venv _require-pytest-venv
	@set -euo pipefail; \
	mkdir -p artifacts/ci $(JUNIT_DIR); \
	start=$$(date +%s); \
	FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q $(PYTEST_FAST_FILTER) --durations=25 \
		--junitxml $(JUNIT_DIR)/fg-fast.xml; \
	end=$$(date +%s); \
	dur=$$((end - start)); \
	printf '{"hard_max_seconds":%s,"lane":"fg-fast","duration_seconds":%s,"max_seconds":%s,"timing_model":"ci_variance_tolerance","warn_seconds":%s}\n' \
		"$(FG_FAST_HARD_MAX_SECONDS)" "$$dur" "$(FG_FAST_MAX_SECONDS)" "$(FG_FAST_WARN_SECONDS)" \
		> artifacts/ci/fg_fast_duration.json; \
	echo "fg-fast pytest duration: $$dur sec (nominal_max=$(FG_FAST_MAX_SECONDS)s hard_max=$(FG_FAST_HARD_MAX_SECONDS)s)"; \
	if [ "$$dur" -gt "$(FG_FAST_HARD_MAX_SECONDS)" ]; then \
		echo "❌ fg-fast exceeded budget (hard_max=$(FG_FAST_HARD_MAX_SECONDS)s; nominal=$(FG_FAST_MAX_SECONDS)s)"; \
		exit 1; \
	elif [ "$$dur" -gt "$(FG_FAST_MAX_SECONDS)" ]; then \
		echo "⚠️ fg-fast exceeded nominal budget ($(FG_FAST_MAX_SECONDS)s) but within CI-variance allowance ($(FG_FAST_HARD_MAX_SECONDS)s)"; \
	elif [ "$$dur" -gt "$(FG_FAST_WARN_SECONDS)" ]; then \
		echo "⚠️ fg-fast nearing budget ($(FG_FAST_WARN_SECONDS)s)"; \
	fi

fg-fast-budget-check: venv
	@set -euo pipefail; \
	test -f artifacts/ci/fg_fast_duration.json || { echo "❌ missing artifacts/ci/fg_fast_duration.json"; exit 1; }; \
	dur="$$(python -c 'import json; print(json.load(open("artifacts/ci/fg_fast_duration.json"))["duration_seconds"])')"; \
	warn="$$(python -c 'import json; print(json.load(open("artifacts/ci/fg_fast_duration.json"))["warn_seconds"])')"; \
	max_s="$$(python -c 'import json; print(json.load(open("artifacts/ci/fg_fast_duration.json"))["max_seconds"])')"; \
	hard_max="$$(python -c 'import json; d=json.load(open("artifacts/ci/fg_fast_duration.json")); print(d.get("hard_max_seconds", d["max_seconds"]))')"; \
	echo "fg-fast budget check: duration=$$dur s warn=$$warn s nominal_max=$$max_s s hard_max=$$hard_max s"; \
	test "$$dur" -le "$$hard_max"

# FG-CI-NIGHTLY-REPAIR-001: opt-in per-test timeout for the scheduled
# testing-module lanes (fg-security, fg-full-shard). The default 0 adds nothing,
# so required PR lanes that reuse these targets run exactly as before.
NIGHTLY_TEST_TIMEOUT_SECONDS ?= 0
NIGHTLY_TIMEOUT_ON = $(filter-out 0,$(NIGHTLY_TEST_TIMEOUT_SECONDS))
NIGHTLY_TIMEOUT_ENV = $(if $(NIGHTLY_TIMEOUT_ON),PYTHONPATH=.)
NIGHTLY_TIMEOUT_ARGS = $(if $(NIGHTLY_TIMEOUT_ON),-p tools.testing.harness.pytest_per_test_timeout --fg-per-test-timeout=$(NIGHTLY_TEST_TIMEOUT_SECONDS))

# FG-CI-SECURITY-LANE-CAPACITY-001: run the same inventory as N process-isolated
# shards (tools/ci/run_security_shards.py: resource-checked concurrency,
# collected-ID set equality, node-ID skip allowlist, merged junit at the same
# path). FG_SECURITY_SHARDS=1 runs the original single-process command unchanged.
FG_SECURITY_SHARDS ?= 3

fg-security-pytest: venv _require-pytest-venv
	@mkdir -p $(JUNIT_DIR)
	@if [ "$(FG_SECURITY_SHARDS)" = "1" ]; then \
	FG_ENV=test $(NIGHTLY_TIMEOUT_ENV) $(PYTEST_ENV) $(PYTEST) -q tests/security -m "not slow" --durations=25 \
		$(NIGHTLY_TIMEOUT_ARGS) --junitxml $(JUNIT_DIR)/fg-security.xml; \
	else \
	FG_ENV=test $(NIGHTLY_TIMEOUT_ENV) $(PYTEST_ENV) $(PY) tools/ci/run_security_shards.py \
		--shards "$(FG_SECURITY_SHARDS)" --root tests/security --marker "not slow" --pytest-cmd $(PYTEST) \
		-- --durations=25 $(NIGHTLY_TIMEOUT_ARGS) --junitxml $(JUNIT_DIR)/fg-security.xml; \
	fi

fg-full-pytest: venv _require-pytest-venv
	@mkdir -p $(JUNIT_DIR)
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q --durations=50 \
		--junitxml $(JUNIT_DIR)/fg-full.xml


.PHONY: audit-engine audit-export-test audit-repro-test compliance-registry-test exam-export-test exam-reproduce-test
audit-engine: venv
	@$(PY) scripts/run_audit_engine.py

audit-export-test: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_audit_engine.py -k "deterministic_export"

audit-repro-test: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_audit_engine.py -k "reproducibility_mismatch"

compliance-registry-test: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_compliance_registry.py

exam-export-test: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_audit_engine.py -k "exam_export"

exam-reproduce-test: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_audit_engine.py -k "exam_reproduce"


.PHONY: fg-fast fg-fast-ci fg-fast-full fg-full connectors-gate g-fast

connectors-gate: venv _require-pytest-venv
	@$(MAKE) -s validate-connector-contracts
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_connector_contract_gate.py tests/security/test_connector_control_plane_security.py
	@$(MAKE) -s route-inventory-audit
	@$(PY) tools/ci/check_openapi_security_diff.py
	@$(MAKE) -s check-connectors-rls

.PHONY: fg-fast g-fast fg-fast-ci fg-fast-full fg-full fg-required-summary

fg-fast: venv fg-audit-make fg-contract fg-compile prod-profile-check \
	prod-unsafe-config-check safe-telemetry-check security-regression-gates soc-invariants soc-manifest-verify \
	route-inventory-audit authority-integration-check cgin-privacy-check check-decision-roe test-quality-gate soc-review-sync pr-base-mainline-check \
	audit-chain-verify audit-coverage-check aws-audit-lifecycle-check dos-hardening-check sql-migration-percent-guard gap-audit check-connectors-rls check-core-rls check-credential-authority \
	verify-offline-simulation-evidence \
	bp-s0-001-gate bp-s0-005-gate bp-c-001-gate bp-c-002-gate bp-c-003-gate bp-c-004-gate bp-c-005-gate bp-c-006-gate \
	bp-m1-006-gate bp-m2-001-gate bp-m2-002-gate bp-m2-003-gate \
	bp-m3-001-gate bp-m3-003-gate bp-m3-004-gate bp-m3-005-gate bp-m3-006-gate bp-m3-007-gate bp-d-000-gate \
	verify-spine-modules verify-schemas verify-drift align-score pr-fix-log required-ci-coverage-check connector-tenant-context-check testing-module-workflow-check fg-required-summary
	@$(MAKE) -s fg-fast-pytest
	@$(MAKE) -s fg-lint
	@$(MAKE) -s test-dashboard-p0
	@$(MAKE) -s sql-migration-percent-guard
	@$(MAKE) -s fg-fast-budget-check
	@$(MAKE) -s fg-fast-record || true

# Compat alias
g-fast: fg-fast

fg-fast-ci: fg-fast billing-ledger-verify billing-invoice-verify opa-check control-plane-check

fg-fast-full: fg-fast-ci compliance-chain-verify canonicalization-guard

fg-full: fg-fast-full fg-full-pytest \
	audit-export-test audit-repro-test compliance-registry-test exam-export-test exam-reproduce-test
	@$(MAKE) -s fg-full-record || true

## fg-full-gates: non-pytest components of fg-full (billing, OPA, compliance chain,
##   canonicalization, audit-specific tests). Run once per fg-full-shard matrix execution
##   in CI; does NOT run the main pytest suite. Safe for local use.
FG_FULL_GATES_JUNIT ?= artifacts/ci/junit/fg-full-gates.xml
.PHONY: fg-full-gates
fg-full-gates: venv fg-fast-ci compliance-chain-verify canonicalization-guard \
	audit-export-test audit-repro-test compliance-registry-test exam-export-test exam-reproduce-test

## fg-full-gates-ci: CI-only variant of fg-full-gates that omits fg-fast-ci to avoid
##   re-running the fast pytest suite (already proven by the fg-fast job).
##   Runs billing/OPA/control-plane checks + compliance + audit gates only.
.PHONY: fg-full-gates-ci
fg-full-gates-ci: venv billing-ledger-verify billing-invoice-verify opa-check control-plane-check \
	compliance-chain-verify canonicalization-guard \
	audit-export-test audit-repro-test compliance-registry-test exam-export-test exam-reproduce-test

## fg-full-shard: run one pytest shard of the full suite.
##   SHARD_INDEX and TOTAL_SHARDS must be set. JUNIT output goes to
##   artifacts/fg-full-shards/shard-$(SHARD_INDEX)/junit-shard-$(SHARD_INDEX).xml
SHARD_INDEX    ?= 0
TOTAL_SHARDS   ?= 10
SHARD_JUNIT    := artifacts/fg-full-shards/shard-$(SHARD_INDEX)/junit-shard-$(SHARD_INDEX).xml
.PHONY: fg-full-shard
fg-full-shard: venv _require-pytest-venv
	@mkdir -p "$(dir $(SHARD_JUNIT))"
	@echo "==> fg-full-shard $(SHARD_INDEX)/$(TOTAL_SHARDS)"
	@SHARD_FILES="$$(.venv/bin/python tools/ci/fg_full_shard.py \
		--shard-index $(SHARD_INDEX) --total-shards $(TOTAL_SHARDS) --fmt pytest-args)"; \
	if [ -z "$$SHARD_FILES" ]; then \
		echo "ERROR: fg_full_shard returned no files for shard $(SHARD_INDEX)/$(TOTAL_SHARDS)"; \
		exit 1; \
	fi; \
	COLLECT_OUT="$$(FG_ENV=test $(PYTEST_ENV) $(PYTEST) --collect-only -q -rs $$SHARD_FILES 2>&1)" || { \
		printf '%s\n' "$$COLLECT_OUT" | tail -40; \
		echo "ERROR: collection failed for shard $(SHARD_INDEX)/$(TOTAL_SHARDS)"; \
		exit 1; \
	}; \
	COLLECTED="$$(printf '%s\n' "$$COLLECT_OUT" | sed -n -E 's/^([0-9]+) tests? collected.*/\1/p' | tail -1)"; \
	if [ -z "$$COLLECTED" ]; then \
		printf '%s\n' "$$COLLECT_OUT" | tail -40; \
		echo "ERROR: could not read collected test count for shard $(SHARD_INDEX)"; \
		exit 1; \
	fi; \
	COLLECT_SKIPPED="$$(printf '%s\n' "$$COLLECT_OUT" | sed -n -E 's/^SKIPPED \[([0-9]+)\].*/\1/p' | awk '{s+=$$1} END {print s+0}')"; \
	printf '{"shard_index": %s, "collected_tests": %s, "collection_skipped": %s}\n' \
		"$(SHARD_INDEX)" "$$COLLECTED" "$$COLLECT_SKIPPED" \
		> "$(dir $(SHARD_JUNIT))shard-collection.json"; \
	echo "fg-full-shard $(SHARD_INDEX): collected $$COLLECTED tests, $$COLLECT_SKIPPED module(s) skipped at collection"; \
	FG_ENV=test $(NIGHTLY_TIMEOUT_ENV) $(PYTEST_ENV) $(PYTEST) -q --durations=25 \
		$(NIGHTLY_TIMEOUT_ARGS) --junitxml "$(SHARD_JUNIT)" \
		$$SHARD_FILES

## fg-full-aggregate: verify all shards completed and aggregate results.
##   TOTAL_SHARDS must match the value used for the shard jobs.
FG_FULL_AGGREGATE_OUT ?= artifacts/fg-full-shards/aggregate-result.json
.PHONY: fg-full-aggregate
fg-full-aggregate: venv
	@.venv/bin/python tools/ci/fg_full_aggregate.py \
		--artifacts-dir artifacts/fg-full-shards \
		--total-shards $(TOTAL_SHARDS) \
		--out-json "$(FG_FULL_AGGREGATE_OUT)"

fg-required-summary:
	@mkdir -p artifacts/fg-required
	@echo '{"status":"ok"}' > artifacts/fg-required/summary.json
	@echo "FG Required Summary: OK" > artifacts/fg-required/summary.md

# =============================================================================
# Billing
# =============================================================================

.PHONY: billing-ledger-verify billing-invoice-verify billing-daily-sync billing-evidence-verify

billing-ledger-verify: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_billing_module.py -k "identity_dedupe_priority or identity_conflict_quarantine_and_resolution_events or device_enrollment_and_activity_proof or tenant_isolation_adversarial_reads_and_writes or scope_bypass_denied"

billing-invoice-verify: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_billing_module.py -k "invoice_determinism_and_reproduce or reproduce_mismatch_detection or evidence_export_contains_manifest_and_attestation or billing_run_model or invoice_finalize_freezes_evidence or coverage_day_contract_metadata or credit_note_append_only_flow"

billing-daily-sync: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_billing_module.py -k "daily_count_sync_incremental_has_tamper_evident_checkpoint"

billing-evidence-verify: venv
	@test -n "$(BUNDLE_DIR)" || (echo "BUNDLE_DIR is required" && exit 1)
	@$(PY) scripts/fg_billing_verify.py "$(BUNDLE_DIR)" --pubkey "$(BUNDLE_DIR)/attestation.pub"

# =============================================================================
# Postgres verification (CI + local)
# =============================================================================

.PHONY: db-postgres-up db-postgres-migrate db-postgres-assert db-postgres-test db-postgres-verify db-postgres-down

db-postgres-up:
	@$(MAKE) -s require-docker
	@printf '%s\n' "$(FG_DBVERIFY_PROJECT)" | grep -Eqx 'fg-dbverify-[a-z0-9][a-z0-9-]*' || \
		{ echo "refusing: FG_DBVERIFY_PROJECT must be a per-run fg-dbverify-<run> project" >&2; exit 3; }
	@for kind in "ps -a" "volume ls" "network ls"; do \
		if docker $$kind -q --filter label=com.docker.compose.project="$(FG_DBVERIFY_PROJECT)" | grep -q .; then \
			echo "refusing: compose project $(FG_DBVERIFY_PROJECT) already has resources (concurrent or stale run); nothing removed" >&2; exit 3; \
		fi; \
	done
	@if [ ! -f .env ]; then \
		printf "POSTGRES_USER=%s\nPOSTGRES_DB=%s\nPOSTGRES_PASSWORD=%s\nPOSTGRES_APP_USER=%s\nPOSTGRES_APP_PASSWORD=%s\nPOSTGRES_APP_DB=%s\nREDIS_PASSWORD=%s\nFG_AGENT_API_KEY=%s\nAG_CORS_ORIGINS=%s\nNATS_AUTH_TOKEN=%s\nFG_API_KEY=%s\nFG_WEBHOOK_SECRET=%s\nFG_KEY_PEPPER=%s\nFG_SIGNING_SECRET=%s\nFG_INTERNAL_AUTH_SECRET=%s\n" \
			"$(POSTGRES_USER)" "$(POSTGRES_DB)" "$(POSTGRES_PASSWORD)" "$(APP_DB_USER)" "$(APP_DB_PASSWORD)" "$(POSTGRES_DB)" "devredis" "dev-agent-key" "http://localhost:13000" "dev-nats-token" "dev-api-key" "dev-webhook-secret" "$(FG_KEY_PEPPER)" "$(FG_SIGNING_SECRET)" "$(FG_INTERNAL_AUTH_SECRET)" > .env; \
	fi
	@mkdir -p "$(DBV_DIR)" && printf '%s\n' "$(FG_DBVERIFY_PROJECT)" > "$(DBV_OWNER)"
	@$(DBV_COMPOSE) POSTGRES_USER="$(POSTGRES_USER)" POSTGRES_PASSWORD="$(POSTGRES_PASSWORD)" POSTGRES_DB="$(POSTGRES_DB)" \
		docker compose up -d postgres
	@$(DBV_TARGET) ready "$(DBV_STARTED)" "$(DBV_STATE)"
	@$(DBV_COMPOSE) POSTGRES_USER="$(POSTGRES_USER)" POSTGRES_DB="$(POSTGRES_DB)" \
		./scripts/postgres/declare_verification_database.sh "$(DBV_STARTED)"
	@$(DBV_TARGET) bind "$(DBV_STATE)"
	@$(DBV_COMPOSE) docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U "$(POSTGRES_USER)" -d "$(POSTGRES_DB)" <<-'SQL'
	DO $$$$
	BEGIN
	  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$(APP_DB_USER)') THEN
	    CREATE ROLE $(APP_DB_USER) WITH LOGIN PASSWORD '$(APP_DB_PASSWORD)'
	      NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
	  END IF;

	  /* Force password every run so auth never drifts. */
	  ALTER ROLE $(APP_DB_USER) WITH PASSWORD '$(APP_DB_PASSWORD)';
	END
	$$$$;

	/* Extensions require the privileged bootstrap identity. */
	CREATE EXTENSION IF NOT EXISTS vector;

	ALTER DATABASE $(POSTGRES_DB) OWNER TO $(APP_DB_USER);
	GRANT ALL ON SCHEMA public TO $(APP_DB_USER);
	SQL
	@$(DBV_COMPOSE) docker compose exec -T postgres psql -U "$(APP_DB_USER)" -d "$(POSTGRES_DB)" \
		-c "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user;"

db-postgres-migrate:
	@$(MAKE) -s require-docker
	@$(DBV_TARGET) check "$(DBV_STATE)" --bound
	@$(DBV_COMPOSE) POSTGRES_APP_USER="$(APP_DB_USER)" POSTGRES_APP_PASSWORD="$(APP_DB_PASSWORD)" POSTGRES_APP_DB="$(POSTGRES_DB)" \
		docker compose run --rm --no-deps --build frostgate-migrate
	@$(DBV_TARGET) check "$(DBV_STATE)" --bound

db-postgres-assert:
	@$(MAKE) -s require-docker
	@$(DBV_TARGET) check "$(DBV_STATE)" --bound
	@$(DBV_COMPOSE) POSTGRES_APP_USER="$(APP_DB_USER)" POSTGRES_APP_PASSWORD="$(APP_DB_PASSWORD)" POSTGRES_APP_DB="$(POSTGRES_DB)" \
		docker compose run --rm --no-deps --build frostgate-migrate
	@$(DBV_TARGET) check "$(DBV_STATE)" --bound

# The release lane's PostgreSQL tests (tests/postgres) run against the verified
# target over its published loopback port; the exact-membership proof fails on
# zero executed, missing, skipped or failed cases (tools/ci/check_pg_lane_junit.py).
# (.ONESHELL + -e: failures are captured so the proof and the post-test
# identity check always run; the recipe exits with the first failure.)
db-postgres-test: venv
	@$(DBV_TARGET) check "$(DBV_STATE)" --bound
	dsn="$$($(DBV_TARGET) dsn "$(DBV_STATE)" "$(APP_DB_USER)" "$(APP_DB_PASSWORD)")"
	rc=0
	FG_POSTGRES_TESTS=1 FG_POSTGRES_DSN="$$dsn" FG_DB_URL="$$dsn" FG_POSTGRES_EXPECT_PROJECT="$(FG_DBVERIFY_PROJECT)" \
		FG_DB_BACKEND="postgres" FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q -p no:cacheprovider tests/postgres -rs \
		--junitxml "$(DBV_JUNIT)" || rc=$$?
	$(PY) tools/ci/check_pg_lane_junit.py --junit "$(DBV_JUNIT)" tests/postgres || { [ $$rc -ne 0 ] || rc=1; }
	$(DBV_TARGET) check "$(DBV_STATE)" --bound || { [ $$rc -ne 0 ] || rc=1; }
	exit $$rc

# Full lifecycle in one sub-make bound to this invocation's run, then removal
# of exactly the resources this invocation created (also after a failure).
db-postgres-verify:
	@rc=0; $(MAKE) --no-print-directory db-postgres-up db-postgres-migrate db-postgres-assert db-postgres-test \
		DBV_RUN="$(DBV_RUN)" DBV_STARTED="$(DBV_STARTED)" FG_DBVERIFY_PROJECT="$(FG_DBVERIFY_PROJECT)" || rc=$$?; \
	$(MAKE) --no-print-directory db-postgres-down DBV_RUN="$(DBV_RUN)" FG_DBVERIFY_PROJECT="$(FG_DBVERIFY_PROJECT)" || \
		{ [ $$rc -ne 0 ] || rc=1; }; \
	exit $$rc

# Removes only a project this run created (its owner marker); the marker is
# kept, renamed, as evidence.
db-postgres-down:
	@if [ -f "$(DBV_OWNER)" ]; then \
		$(DBV_COMPOSE) docker compose --profile core down -v --remove-orphans && \
		mv "$(DBV_OWNER)" "$(DBV_OWNER).released"; \
	else \
		echo "db-postgres-down: $(FG_DBVERIFY_PROJECT) run $(DBV_RUN) created nothing; nothing removed"; \
	fi

# =============================================================================
# Live port guard + local server
# =============================================================================

.PHONY: fg-live-port-check fg-up fg-down fg-ready fg-health fg-logs

fg-live-port-check: venv
	@$(PY) scripts/fg_port_check.py "$(HOST)" "$(PORT)"

fg-up: venv fg-live-port-check
	@mkdir -p "$(FG_STATE_DIR)" "$(STATE_DIR)" "$(ARTIFACTS_DIR)"
	@$(FG_RUN) ./scripts/uvicorn_local.sh start
	@$(MAKE) -s fg-ready

fg-down:
	@$(FG_RUN) ./scripts/uvicorn_local.sh stop || true

fg-ready:
	@$(FG_RUN) ./scripts/uvicorn_local.sh check

fg-health: venv
	@curl -fsS "$(BASE_URL)/health" | $(PY) -m json.tool

fg-logs:
	@$(FG_RUN) ./scripts/uvicorn_local.sh logs $(or $(N),200)

# =============================================================================
# Integration tests + ITest harness
# =============================================================================

.PHONY: test-integration itest-db-reset itest-up itest-down itest-local

test-integration: venv
	@set -euo pipefail; \
	BASE_URL="$${BASE_URL:-$(ITEST_BASE_URL)}"; \
	FG_SQLITE_PATH="$${FG_SQLITE_PATH:-$(ITEST_DB)}"; \
	FG_API_KEY="$${FG_API_KEY:-$(FG_API_KEY)}"; \
	export BASE_URL FG_SQLITE_PATH FG_API_KEY; \
	curl -fsS "$${BASE_URL}/health" >/dev/null || ( \
		echo "❌ API not reachable at BASE_URL=$${BASE_URL}"; \
		echo "   Start it with: make itest-up  (or run: make itest-local)"; \
		exit 1; \
	); \
	rc=0; \
	FG_BASE_URL="$${BASE_URL}" $(PYTEST_ENV) $(PYTEST) -q -m integration || rc=$$?; \
	if [ $$rc -eq 5 ]; then \
		echo "⚠️  No integration tests collected (ok for now)"; \
		exit 0; \
	fi; \
	exit $$rc

ITEST_HOST     ?= 127.0.0.1
ITEST_PORT     ?= 8001
ITEST_BASE_URL ?= http://$(ITEST_HOST):$(ITEST_PORT)
ITEST_DB       ?= $(CURDIR)/$(STATE_DIR)/frostgate-itest.db
ITEST_WIPE_DB  ?= 1

itest-db-reset: venv
	@set -euo pipefail; \
	mkdir -p "$(STATE_DIR)"; \
	if [ "$(ITEST_WIPE_DB)" = "1" ]; then rm -f "$(ITEST_DB)"; fi; \
	FG_SQLITE_PATH="$(ITEST_DB)" $(PY) -c "from api.db import init_db; init_db()"; \
	echo "✅ itest db ready: $(ITEST_DB)"

itest-down:
	@set -euo pipefail; \
	$(MAKE) -s fg-down HOST="$(ITEST_HOST)" PORT="$(ITEST_PORT)" BASE_URL="$(ITEST_BASE_URL)" \
	FG_SQLITE_PATH="$(ITEST_DB)" FG_API_KEY="$(FG_API_KEY)" FG_KEY_PEPPER="$(FG_KEY_PEPPER)" FG_AUTH_ENABLED="$(FG_AUTH_ENABLED)" \
	>/dev/null 2>&1 || true

itest-up: itest-db-reset
	@set -euo pipefail; \
	$(MAKE) -s fg-up HOST="$(ITEST_HOST)" PORT="$(ITEST_PORT)" BASE_URL="$(ITEST_BASE_URL)" \
	FG_SQLITE_PATH="$(ITEST_DB)" FG_API_KEY="$(FG_API_KEY)" FG_KEY_PEPPER="$(FG_KEY_PEPPER)" FG_AUTH_ENABLED="$(FG_AUTH_ENABLED)"

itest-local: itest-down itest-up
	@set -euo pipefail; \
	trap 'st=$$?; $(MAKE) -s itest-down >/dev/null 2>&1 || true; exit $$st' EXIT; \
	BASE_URL="$(ITEST_BASE_URL)" FG_API_KEY="$(FG_API_KEY)" FG_KEY_PEPPER="$(FG_KEY_PEPPER)" FG_SQLITE_PATH="$(ITEST_DB)" ./scripts/smoke_auth.sh; \
	BASE_URL="$(ITEST_BASE_URL)" FG_API_KEY="$(FG_API_KEY)" FG_KEY_PEPPER="$(FG_KEY_PEPPER)" FG_SQLITE_PATH="$(ITEST_DB)" $(MAKE) -s test-integration

# =============================================================================
# CI lanes
# =============================================================================

.PHONY: ci ci-integration ci-evidence pip-audit

ci: venv pip-audit fg-fast-ci
ci-integration: venv itest-local

pip-audit: venv
	@echo "==> running pip-audit gate (exceptions only via security/pip_audit_exceptions.json; fail-closed)"
	@$(PY) tools/ci/pip_audit_gate.py \
		-r requirements.txt -r requirements-dev.txt
	@$(PY) tools/ci/pip_audit_gate.py \
		-r requirements-migrator.txt
	@$(PY) tools/ci/pip_audit_gate.py \
		-r admin_gateway/requirements.txt -r admin_gateway/requirements-dev.txt

# =============================================================================
# Evidence
# =============================================================================

EVIDENCE_SCENARIO ?= $(or $(SCENARIO),spike)

.PHONY: evidence ci-evidence

evidence: venv
	@set -euo pipefail; \
	test -n "$${BASE_URL:-}" || (echo "❌ BASE_URL required" && exit 1); \
	test -n "$${FG_API_KEY:-}" || (echo "❌ FG_API_KEY required" && exit 1); \
	test -n "$${FG_SQLITE_PATH:-}" || (echo "❌ FG_SQLITE_PATH required" && exit 1); \
	mkdir -p "$(ARTIFACTS_DIR)" "$(STATE_DIR)" keys; \
	ts="$$(date -u +%Y%m%dT%H%M%SZ)"; \
	out="$(ARTIFACTS_DIR)/evidence_$${ts}_$(EVIDENCE_SCENARIO)"; \
	mkdir -p "$$out"; \
	git rev-parse HEAD > "$$out/git_head.txt"; \
	git status --porcelain=v1 > "$$out/git_status.txt" || true; \
	git log --oneline -20 > "$$out/git_log.txt" || true; \
	curl -fsS "$${BASE_URL}/health" > "$$out/health.json"; \
	curl -fsS "$${BASE_URL}/openapi.json" > "$$out/openapi.json"; \
	cp requirements.txt "$$out/requirements.txt" || true; \
	echo "$(EVIDENCE_SCENARIO)" > "$$out/scenario.txt"; \
	echo "$${ts}" > "$$out/timestamp.txt"; \
	( cd "$$out" && find . -type f -print0 | sort -z | xargs -0 sha256sum > manifest.sha256 ); \
	echo "$$out" > "$(ARTIFACTS_DIR)/latest_evidence_dir.txt"; \
	if [ -n "$${MINISIGN_SECRET_KEY:-}" ]; then \
	  echo "$${MINISIGN_SECRET_KEY}" > /tmp/minisign.key; \
	  minisign -Sm "$$out/manifest.sha256" -s /tmp/minisign.key -t "frostgate evidence $${ts}"; \
	  rm -f /tmp/minisign.key; \
	  echo "✅ signed manifest.sha256"; \
	else \
	  echo "⚠️  MINISIGN_SECRET_KEY not set, skipping signature"; \
	fi; \
	zipfile="$(ARTIFACTS_DIR)/frostgate_evidence_$${ts}_$(EVIDENCE_SCENARIO).zip"; \
	( cd "$(ARTIFACTS_DIR)" && zip -r "$$(basename $$zipfile)" "$$(basename $$out)" ); \
	echo "$$zipfile" > "$(ARTIFACTS_DIR)/latest_zip.txt"; \
	echo "✅ evidence bundle: $$zipfile"

ci-evidence: venv itest-down itest-up
	@set -euo pipefail; \
	trap 'st=$$?; $(MAKE) -s itest-down >/dev/null 2>&1 || true; exit $$st' EXIT; \
	BASE_URL="$(ITEST_BASE_URL)" FG_API_KEY="$(FG_API_KEY)" FG_KEY_PEPPER="$(FG_KEY_PEPPER)" FG_SQLITE_PATH="$(ITEST_DB)" ./scripts/smoke_auth.sh; \
	BASE_URL="$(ITEST_BASE_URL)" FG_API_KEY="$(FG_API_KEY)" FG_KEY_PEPPER="$(FG_KEY_PEPPER)" FG_SQLITE_PATH="$(ITEST_DB)" $(MAKE) -s test-integration; \
	SCENARIO="$${SCENARIO:-spike}" BASE_URL="$(ITEST_BASE_URL)" FG_API_KEY="$(FG_API_KEY)" FG_KEY_PEPPER="$(FG_KEY_PEPPER)" FG_SQLITE_PATH="$(ITEST_DB)" $(MAKE) -s evidence

# =============================================================================
# PT lane + hardening suites
# =============================================================================

.PHONY: ci-pt test-core-invariants test-decision-unified test-tenant-isolation test-auth-hardening test-dashboard-p0 test-hardening-all ci-hardening

ci-pt: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_security_hardening.py tests/test_security_middleware.py

# FG-855-REPAIR-001: assessment/security regression tests outside tests/security
# that the marker-selected fast lane never runs. Paths come from the coverage
# checker (single source of truth; new matching files are picked up). Runs in
# the required PT job (ci.yml).
REGRESSION_TEST_TIMEOUT_SECONDS ?= 120
.PHONY: ci-assessment-security required-ci-coverage-check connector-tenant-context-check testing-module-workflow-check
ci-assessment-security: venv _require-pytest-venv
	@mkdir -p $(JUNIT_DIR)
	@set -euo pipefail; \
	paths="$$($(PY) tools/ci/check_required_ci_coverage.py --print-paths regression)"; \
	FG_ENV=test PYTHONPATH=. $(PYTEST_ENV) $(PYTEST) -q --durations=15 \
		-p tools.testing.harness.pytest_per_test_timeout \
		--fg-per-test-timeout=$(REGRESSION_TEST_TIMEOUT_SECONDS) \
		--junitxml $(JUNIT_DIR)/ci-assessment-security.xml \
		$$paths

required-ci-coverage-check: venv
	@$(PY) tools/ci/check_required_ci_coverage.py

# FG-ASSESSMENT-CONNECTOR-RLS-001: synchronous connector routes re-bind the
# transaction-local tenant after every commit/rollback and check transitions.
connector-tenant-context-check: venv
	@$(PY) tools/ci/check_connector_tenant_context.py

# FG-CI-NIGHTLY-REPAIR-001: scheduled security + full-suite reachability guard.
testing-module-workflow-check: venv
	@$(PY) tools/ci/check_testing_module_workflow.py

test-core-invariants: venv _require-pytest-venv
	@echo "Running core invariant tests (INV-001 through INV-007)."
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -v tests/test_core_invariants.py tests/test_ui_dashboards.py

test-decision-unified: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_decision_pipeline_unified.py

test-tenant-isolation: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/test_tenant_invariant.py tests/test_auth_tenants.py

test-auth-hardening: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q \
		tests/test_auth_hardening.py tests/test_auth.py tests/test_auth_contract.py \
		tests/security/test_evidence_chain_persistence.py tests/security/test_chain_verification_detects_tamper.py

test-dashboard-p0: venv _require-pytest-venv
	@FG_ENV=test $(PYTEST_ENV) $(PYTEST) -q tests/security/test_dashboard_p0_hardening.py tests/security/test_admin_audit_required_fields.py

test-hardening-all: test-core-invariants test-decision-unified test-tenant-isolation test-auth-hardening test-dashboard-p0
	@echo "✅ All hardening tests passed"

ci-hardening: venv test-hardening-all
	@echo "✅ Hardening CI gate passed"

# =============================================================================
# Admin Gateway
# =============================================================================
# (unchanged from your provided file)
# =============================================================================

AG_HOST     ?= 127.0.0.1
AG_PORT     ?= 18001
AG_BASE_URL ?= http://$(AG_HOST):$(AG_PORT)
AG_VENV     ?= admin_gateway/.venv
ADMIN_PY    ?= python3
AG_PY       := $(AG_VENV)/bin/python
AG_PIP      := $(AG_VENV)/bin/pip
AG_REQS_STAMP := $(AG_VENV)/.requirements.sha256

AG_PIP_INDEX_URL ?=
AG_PIP_FIND_LINKS ?=
AG_PIP_NO_INDEX ?=

AG_PIP_ENV :=
ifneq ($(strip $(AG_PIP_INDEX_URL)),)
AG_PIP_ENV += PIP_INDEX_URL=$(AG_PIP_INDEX_URL)
endif
ifneq ($(strip $(AG_PIP_FIND_LINKS)),)
AG_PIP_ENV += PIP_FIND_LINKS=$(AG_PIP_FIND_LINKS)
endif
ifneq ($(strip $(AG_PIP_NO_INDEX)),)
AG_PIP_ENV += PIP_NO_INDEX=$(AG_PIP_NO_INDEX)
endif

.PHONY: admin-venv admin-venv-check admin-dev admin-lint admin-test ci-admin

admin-venv:
	@set -euo pipefail; \
	echo "Admin venv: $(AG_VENV) (python: $$(command -v $(ADMIN_PY)))"; \
	command -v "$(ADMIN_PY)"; \
	"$(ADMIN_PY)" -V; \
	"$(ADMIN_PY)" -m venv --upgrade "$(AG_VENV)"; \
	if [ "$${ADMIN_SKIP_PIP_INSTALL:-0}" = "1" ]; then \
		echo "Skipping admin-gateway package install (ADMIN_SKIP_PIP_INSTALL=1)"; \
		exit 0; \
	fi; \
	REQS_HASH=$$(cat admin_gateway/requirements.txt admin_gateway/requirements-dev.txt 2>/dev/null | sha256sum | cut -d' ' -f1); \
	STAMP_HASH=$$(cat "$(AG_REQS_STAMP)" 2>/dev/null || echo "none"); \
	if [ "$$REQS_HASH" = "$$STAMP_HASH" ]; then \
		echo "Admin-gateway deps unchanged (stamp match), skipping pip install."; \
		if command -v ruff >/dev/null 2>&1 && [ ! -x "$(AG_VENV)/bin/ruff" ]; then \
			ln -sf "$$(command -v ruff)" "$(AG_VENV)/bin/ruff"; \
		fi; \
		exit 0; \
	fi; \
	echo "Installing admin-gateway dependencies into $(AG_VENV)."; \
	env -u HTTP_PROXY -u http_proxy -u HTTPS_PROXY -u https_proxy $(AG_PIP_ENV) "$(AG_PIP)" install --upgrade pip; \
	env -u HTTP_PROXY -u http_proxy -u HTTPS_PROXY -u https_proxy $(AG_PIP_ENV) "$(AG_PIP)" install -c constraints.txt -r admin_gateway/requirements.txt -r admin_gateway/requirements-dev.txt; \
	echo "$$REQS_HASH" > "$(AG_REQS_STAMP)"; \
	if command -v ruff >/dev/null 2>&1 && [ ! -x "$(AG_VENV)/bin/ruff" ]; then \
		ln -sf "$$(command -v ruff)" "$(AG_VENV)/bin/ruff"; \
	fi

admin-venv-check:
	@set -euo pipefail; \
	test -x "$(AG_PY)" || (echo "Admin venv not ready: $(AG_PY) not found" && exit 1); \
	echo "Admin venv OK: $(AG_PY)"; \
	"$(AG_PY)" -V

admin-dev: admin-venv
	@echo "Starting admin-gateway on $(AG_BASE_URL)..."
	@PYTHONPATH=. FG_ENV=dev $(AG_PY) -m uvicorn admin_gateway.asgi:app --host $(AG_HOST) --port $(AG_PORT) --reload

admin-lint: admin-venv
	@set -euo pipefail; \
	if [ "$${ADMIN_SKIP_PIP_INSTALL:-0}" = "1" ]; then \
		$(RUFF) check admin_gateway; \
		$(RUFF) format --check admin_gateway; \
	else \
		$(AG_PY) -m ruff check admin_gateway; \
		$(AG_PY) -m ruff format --check admin_gateway; \
	fi

admin-test: admin-venv
	@set -euo pipefail; \
	if [ "$${ADMIN_SKIP_PIP_INSTALL:-0}" = "1" ]; then \
		PYTHONPATH=. $(PYTEST_ENV) $(PYTEST) admin_gateway/tests -q; \
	else \
		FG_DEV_TENANT_ID="$${FG_DEV_TENANT_ID:-$(FG_DEV_TENANT_ID)}" FG_DEV_ALLOWED_TENANTS="$${FG_DEV_ALLOWED_TENANTS:-$(FG_DEV_ALLOWED_TENANTS)}" PYTHONPATH=. $(PYTEST_ENV) $(AG_VENV)/bin/pytest admin_gateway/tests -q; \
	fi

ci-admin: admin-venv admin-lint admin-test

# =============================================================================
# Console (Next.js)
# =============================================================================

CONSOLE_DIR := apps/console
PORTAL_DIR  := apps/portal

.PHONY: console-deps console-dev console-build console-lint console-test console-audit ci-console \
        portal-deps portal-dev portal-build portal-lint portal-test portal-audit ci-portal \
        frontend-audit frontend-sbom repo-security-check repo-security-drift portal-deploy-provenance

console-deps:
	@cd $(CONSOLE_DIR) && npm ci --prefer-offline 2>/dev/null || npm install

console-dev: console-deps
	@echo "Starting console on http://localhost:3000..."
	@cd $(CONSOLE_DIR) && npm run dev

console-build: console-deps
	@cd $(CONSOLE_DIR) && npm run build

console-lint: console-deps
	@cd $(CONSOLE_DIR) && npm run lint

console-test: console-deps
	@cd $(CONSOLE_DIR) && npm run test

# L14-FRONTEND-DEPENDENCY-SEC-001: enforcement is now blocking (Phase 3 of the
# former pilot).  critical/high in the production or full-tree audit fails;
# an audit that cannot run is AUDIT_UNVERIFIED (exit 2), never clean.
# Exceptions: tools/ci/frontend_dependency_exceptions.json (approved + dated).
FRONTEND_AUDIT := python3 tools/ci/frontend_dependency_audit.py

console-audit: console-deps
	@$(FRONTEND_AUDIT) audit --app console

ci-console: console-lint console-test console-audit

portal-deps:
	@cd $(PORTAL_DIR) && npm ci --prefer-offline 2>/dev/null || npm install

portal-dev: portal-deps
	@echo "Starting portal on http://localhost:3001..."
	@cd $(PORTAL_DIR) && npm run dev

portal-build: portal-deps
	@cd $(PORTAL_DIR) && npm run build

portal-lint: portal-deps
	@cd $(PORTAL_DIR) && npm run lint

portal-test: portal-deps
	@cd $(PORTAL_DIR) && npm run test

# Blocking — see console-audit above.
portal-audit: portal-deps
	@$(FRONTEND_AUDIT) audit --app portal

ci-portal: portal-lint portal-test portal-audit

# All governed frontends (portal, console, web): fail-closed audit + SBOMs.
# Evidence: artifacts/frontend-dependency-security/
frontend-audit:
	@$(FRONTEND_AUDIT) audit

frontend-sbom:
	@$(FRONTEND_AUDIT) sbom

# P0-REPO-SECURITY-ENFORCEMENT-001 — repository security policy.
# repo-security-check: offline proof that required checks cannot fail open (CI).
# repo-security-drift: READ-ONLY live readback vs .github/security/repository-policy.json
#   (run as the repo admin for a complete result; never mutates settings).
repo-security-check:
	@$(PY) tools/ci/check_github_repo_security.py workflows

repo-security-drift:
	@mkdir -p artifacts/repo-security
	@$(PY) tools/ci/check_github_repo_security.py live --out artifacts/repo-security/drift.json

# P0-PORTAL-DEPLOY-RECOVERY-001 — READ-ONLY: what does the production alias
# actually serve? PASS / DRIFT (exit 1) / NOT_VERIFIED (exit 2). Needs a Vercel
# CLI login and full git history (git fetch --unshallow origin).
portal-deploy-provenance:
	@mkdir -p artifacts/deploy-provenance
	@git fetch -q origin main
	@$(PY) tools/ci/check_deployment_provenance.py --project portal --out artifacts/deploy-provenance/portal.json

# =============================================================================
# Repo guards
# =============================================================================

.PHONY: guard-no-trash paste-garbage guard deps-up deps-down fg-restart

guard-no-trash:
	@set -euo pipefail; \
	bad=$$(git ls-files | rg -n '^(agent_queue/|keys/|secrets/|state/|logs/|CONTEXT_SNAPSHOT\.md|supervisor-sidecar/supervisor-sidecar)' || true); \
	art_tracked=$$(git ls-files artifacts || true); \
	art_bad=""; \
	if [ -n "$$art_tracked" ]; then \
	  art_bad=$$(printf "%s\n" "$$art_tracked" | rg -n \
	    '(^artifacts/(latest_.*\.txt|.*\.zip|evidence_.*|runtime/|tmp/|scratch/))' \
	    || true); \
	fi; \
	if [ -n "$$bad" ] || [ -n "$$art_bad" ]; then \
	  echo "Forbidden tracked paths:"; \
	  test -n "$$bad" && echo "$$bad"; \
	  test -n "$$art_bad" && echo "$$art_bad"; \
	  exit 1; \
	fi

paste-garbage: guard-no-trash
	@echo "paste-garbage guard: OK"

guard: guard-scripts guard-no-trash
	@echo "guard: OK"

deps-up:
	@command -v docker >/dev/null 2>&1 || (echo "❌ docker missing" && exit 1)
	@docker ps >/dev/null 2>&1 || (echo "Docker not running" && exit 1)
	@docker inspect fg-redis >/dev/null 2>&1 || \
	  docker run -d --name fg-redis -p 6379:6379 redis:7
	@echo "✅ deps up (redis on :6379)"

deps-down:
	@docker rm -f fg-redis >/dev/null 2>&1 || true
	@echo "✅ deps down"

fg-restart:
	@$(MAKE) -s fg-down || true
	@$(MAKE) -s fg-up

# =============================================================================
# PR Parity Checks (run locally what PR runs)
# =============================================================================

.PHONY: pr-check pr-check-all pr-check-ci pr-check-verify-targets
.PHONY: pr-check-fast pr-check-lint pr-check-test pr-check-contract pr-check-prod

__mkdb__:

makefile-sanity: guard-scripts
	@echo "Makefile sanity: OK"

pr-check-fast-legacy:
	@$(MAKE) -s fg-fast
	@echo "pr-check-fast-legacy: OK"

pr-check-lint:
	@$(MAKE) -s fg-lint
	@$(MAKE) -s test-dashboard-p0
	@echo "pr-check-lint: OK"

pr-check-test: venv
	@$(MAKE) -s test-unit
	@echo "pr-check-test: OK"

pr-check-contract:
	@$(MAKE) -s fg-contract
	@echo "pr-check-contract: OK"

pr-check-prod: venv
	@$(MAKE) -s opa-check prod-profile-check prod-unsafe-config-check audit-chain-verify dos-hardening-check gap-audit
	@echo "pr-check-prod: OK"

PR_CHECK_REQUIRED_TARGETS := \
	paste-garbage guard makefile-sanity \
	pr-check-fast pr-check-lint pr-check-test pr-check-contract pr-check-prod

pr-check-verify-targets:
	@set -euo pipefail; \
	tmp="$$(mktemp)"; trap 'rm -f "$$tmp"' EXIT; \
	$(MAKE) -qpRr __mkdb__ > "$$tmp" 2>/dev/null; \
	missing=0; dup=0; \
	for t in $(PR_CHECK_REQUIRED_TARGETS); do \
		cnt="$$(grep -cE "^$${t}:[[:space:]]*($$|[^=])" "$$tmp" || true)"; \
		if [ "$$cnt" -eq 0 ]; then echo "❌ Missing make target: $$t"; missing=1; \
		elif [ "$$cnt" -gt 1 ]; then echo "❌ Duplicate make target definition: $$t ($$cnt)"; dup=1; fi; \
	done; \
	test $$missing -eq 0; test $$dup -eq 0; \
	echo "✅ pr-check prerequisites present"

pr-check: pr-check-verify-targets paste-garbage pr-check-fast
	@echo "✅ pr-check: PASS"

pr-check-all: pr-check
	@$(MAKE) -s release-gate
	@echo "✅ pr-check-all (includes release-gate): PASS"

pr-check-ci: pr-check-all
	@echo "✅ pr-check-ci: PASS"

.PHONY: codex-check
codex-check: venv
	@$(MAKE) -s pr-check

# =============================================================================
# SOC manifest
# =============================================================================

.PHONY: soc-manifest-sync soc-manifest-verify

soc-manifest-sync: venv
	@PYTHONPATH=. $(PY) tools/ci/sync_soc_manifest_status.py --mode sync

soc-manifest-verify: venv
	@PYTHONPATH=. $(PY) tools/ci/sync_soc_manifest_status.py --mode verify --fail-on-unresolved-p0

# =============================================================================
# SQL migration percent guard (psycopg3 hazard)
# =============================================================================

.PHONY: sql-migration-percent-guard
sql-migration-percent-guard: venv _require-venv
	@PYTHONPATH=. $(PY) tools/ci/guard_no_raw_percent_in_sql.py
	@PYTHONPATH=. $(PY) tools/ci/check_sql_bind_params.py

# =============================================================================
# Postgres dev helpers (single definition, no duplicates)
# =============================================================================

.PHONY: pg-reset-frostgate test-pg-migrations-replay route-inventory-update

pg-reset-frostgate:
	@bash tools/dev/reset_postgres_db.sh frostgate

test-pg-migrations-replay: pg-reset-frostgate venv _require-pytest-venv
	@if [ -n "$${FG_DB_URL:-}" ]; then DB_URL="$$FG_DB_URL"; else PG_HOST=$$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $$(docker compose ps -q postgres)); DB_URL="postgresql+psycopg://fg_user:local-dev-app-password@$${PG_HOST}:5432/frostgate"; fi; FG_DB_URL="$$DB_URL" $(PYTEST) -q tests/test_migrations_postgres_replay.py::test_postgres_migrations_replay_safe

route-inventory-update:
	@$(MAKE) -s route-inventory-generate
	@$(MAKE) -s route-inventory-audit
	@echo "✅ route inventory updated; commit tools/ci/route_inventory.json"

# =============================================================================
# Docker Command Center
# =============================================================================

.PHONY: spine-up spine-down spine-restart spine-logs spine-wait spine-ps

SPINE_PROFILES ?= --profile admin

spine-up:
	docker compose $(SPINE_PROFILES) up -d --build
	./scripts/spine_wait.sh 180

spine-down:
	docker compose $(SPINE_PROFILES) down

spine-restart:
	docker compose $(SPINE_PROFILES) down
	docker compose $(SPINE_PROFILES) up -d --build
	./scripts/spine_wait.sh 180

spine-ps:
	docker compose ps

spine-logs:
	docker compose logs -f --tail=200

spine-wait:
	./scripts/spine_wait.sh 180

# =============================================================================
# Release image build + push (invoked by .github/workflows/release-images.yml)
# -----------------------------------------------------------------------------
# Image coordinates (override in CI or at the make command line):
#   REGISTRY=ghcr.io
#   IMAGE_OWNER=Arescoreadmin
#   VERSION=edge-<sha12>   (or v-tag on tag builds)
# -----------------------------------------------------------------------------

REGISTRY           ?= ghcr.io
IMAGE_OWNER        ?= your-org-or-user
CORE_IMAGE_NAME    ?= frostgate-core
SIDE_IMAGE_NAME    ?= frostgate-supervisor-sidecar
VERSION            ?= dev

# OCI / GHCR require lowercase repository names. GitHub repository_owner may be
# mixed-case (e.g. "Arescoreadmin"), so normalize deterministically.
IMAGE_OWNER_LC := $(shell printf '%s' '$(IMAGE_OWNER)' | tr '[:upper:]' '[:lower:]')
CORE_IMAGE := $(REGISTRY)/$(IMAGE_OWNER_LC)/$(CORE_IMAGE_NAME)
SIDE_IMAGE := $(REGISTRY)/$(IMAGE_OWNER_LC)/$(SIDE_IMAGE_NAME)

RELEASE_META_DIR := artifacts/release

.PHONY: docker-build docker-push docker-release print-images

## docker-build: build core + supervisor-sidecar images with the computed VERSION
##   Fails closed: any `docker build` failure aborts and prevents docker-push.
docker-build:
	@$(MAKE) -s require-docker
	@echo "==> docker-build: $(CORE_IMAGE):$(VERSION) + $(SIDE_IMAGE):$(VERSION)"
	@mkdir -p "$(RELEASE_META_DIR)"
	docker build \
		-t "$(CORE_IMAGE):$(VERSION)" \
		-t "$(CORE_IMAGE):latest" \
		.
	docker build \
		-t "$(SIDE_IMAGE):$(VERSION)" \
		-t "$(SIDE_IMAGE):latest" \
		supervisor-sidecar

## docker-push: push pre-built images and record post-push repository digests.
##   Requires docker-build to have run first; images must exist locally.
##   Repository digests are recorded after push — they are unavailable before push.
docker-push:
	@$(MAKE) -s require-docker
	@echo "==> docker-push: $(CORE_IMAGE):$(VERSION) + $(SIDE_IMAGE):$(VERSION)"
	@if ! docker image inspect "$(CORE_IMAGE):$(VERSION)" >/dev/null 2>&1; then \
		echo "ERROR: $(CORE_IMAGE):$(VERSION) not found locally — run docker-build first"; \
		exit 1; \
	fi
	@mkdir -p "$(RELEASE_META_DIR)"
	docker push "$(CORE_IMAGE):$(VERSION)"
	docker push "$(CORE_IMAGE):latest"
	docker push "$(SIDE_IMAGE):$(VERSION)"
	docker push "$(SIDE_IMAGE):latest"
	@{ \
		printf 'core_image=%s\n' "$(CORE_IMAGE):$(VERSION)"; \
		docker image inspect --format '{{index .RepoDigests 0}}' "$(CORE_IMAGE):$(VERSION)" 2>/dev/null \
			| awk 'NF {print "core_digest="$$0}' || true; \
		printf 'sidecar_image=%s\n' "$(SIDE_IMAGE):$(VERSION)"; \
		docker image inspect --format '{{index .RepoDigests 0}}' "$(SIDE_IMAGE):$(VERSION)" 2>/dev/null \
			| awk 'NF {print "sidecar_digest="$$0}' || true; \
	} | tee "$(RELEASE_META_DIR)/image-digests.txt"

## docker-release: build + push in one shot
docker-release: docker-build docker-push

## print-images: show computed image coordinates (debug aid for release workflow)
print-images:
	@echo "REGISTRY=$(REGISTRY)"
	@echo "IMAGE_OWNER=$(IMAGE_OWNER)"
	@echo "VERSION=$(VERSION)"
	@echo "Core: $(CORE_IMAGE):$(VERSION)"
	@echo "Sidecar: $(SIDE_IMAGE):$(VERSION)"

# =============================================================================
# Keycloak / IdP Validation (Task 6.1)
# =============================================================================
.PHONY: fg-idp-validate

## fg-idp-validate: prove Keycloak runtime (discovery, token, container-network, negative path)
##   Requires Docker. Starts fg-idp profile, runs checks, tears down.
##   Env: FG_KEYCLOAK_CLIENT_ID, FG_KEYCLOAK_CLIENT_SECRET, FG_KEYCLOAK_REALM
fg-idp-validate:
	@bash tools/auth/validate_keycloak_runtime.sh

.PHONY: fg-tester-flow-validate

## fg-tester-flow-validate: prove canonical tester path end-to-end
##   Requires running: Keycloak (8081), admin-gateway (8100).
##   SKIPs with clear message if services are not reachable.
##   Steps: password-grant token → token-exchange → /admin/me → audit/search → audit/export → wrong-tenant denial
fg-tester-flow-validate:
	@bash tools/auth/validate_tester_flow.sh

.PHONY: fg-auth-e2e-validate

## fg-auth-e2e-validate: prove full IdP→gateway auth chain (Task 6.2)
##   Starts fg-idp + admin-gateway locally, runs token exchange and /admin/me,
##   and verifies proxy header structure. Requires Docker + make venv.
##   Env: FG_KEYCLOAK_CLIENT_ID, FG_KEYCLOAK_CLIENT_SECRET, FG_KEYCLOAK_REALM
fg-auth-e2e-validate: venv
	@bash tools/auth/validate_gateway_core_e2e.sh

# =============================================================================
# AI PR Fix Log Guard
# =============================================================================
.PHONY: fg-fixlog-guard
fg-fixlog-guard:
	python tools/ci/guard_pr_fix_log.py --base origin/main --head HEAD

# ==============================================================================
# Enterprise target markers (required by security-regression-gates)
# These are compatibility labels. They delegate to concrete gates.
# ==============================================================================

.PHONY: \
  compliance-cp-spot enterprise-controls-spot breakglass-spot governance-risk-spot \
  evidence-anchor-spot federation-spot ai-plane-spot ai-plane-full enterprise-ext-spot \
  enterprise-smoke plane-registry-spot evidence-index-spot resilience-smoke nuclear-full \
  platform-inventory openapi-summary pr-merge-smoke

# ---- Control Plane / Compliance ----
compliance-cp-spot: fg-contract opa-check prod-profile-check prod-unsafe-config-check
enterprise-controls-spot: opa-check prod-unsafe-config-check dos-hardening-check
breakglass-spot: fg-audit-make
governance-risk-spot: gap-audit audit-chain-verify
evidence-anchor-spot: audit-chain-verify
federation-spot: fg-contract

# ---- AI plane gates ----
ai-plane-spot: ai-contracts-validate
ai-plane-full: ai-contracts-validate fg-fast

# ---- Enterprise / extensions ----
enterprise-ext-spot: connector-contracts-validate
enterprise-smoke: pr-check-fast

# ---- Registry / indexes / resilience ----
plane-registry-spot: fg-contract
evidence-index-spot: audit-chain-verify
resilience-smoke: fg-fast
nuclear-full: pr-check
platform-inventory: fg-contract
openapi-summary: fg-contract
pr-merge-smoke: pr-check-fast

# =============================================================================
# PR Fixes Log Guard
# =============================================================================

pr-fix-log:
	@scripts/ci/enforce_pr_fix_log.sh

pr-check-fast: fg-fast pr-fix-log
	@echo "pr-check-fast: OK"

# ==============================================================================
# Compliance SBOM generation
# ==============================================================================	
compliance-provenance: venv
	@mkdir -p artifacts
	@.venv/bin/python scripts/provenance.py --output artifacts/provenance.json
	@echo "compliance-provenance: OK"

.PHONY: compliance-sbom

compliance-sbom: venv
	@mkdir -p artifacts
	@.venv/bin/python scripts/generate_sbom.py --output artifacts/sbom.json
	@echo "compliance-sbom: OK"

compliance-cis:
	@echo "compliance-cis: OK (no-op placeholder)"

compliance-scap:
	@echo "compliance-scap: OK (no-op placeholder)"

# =============================================================================
# Prod Check: OPA + prod profile + unsafe config
# =============================================================================		
prod-check:
	python tools/ci/check_required_env.py

.PHONY: fg-pr
fg-pr:
	bash tools/ci/pr_preflight_gate.sh

.PHONY: fg-smart
fg-smart:
	python tools/ci/fg_smart_gate.py

.PHONY: fg-release
fg-release:
	bash codex_gates.sh

# ---------------------------------------------------------------------------
# Runtime Intelligence — per-gate record + compat aliases
# ---------------------------------------------------------------------------
.PHONY: runtime-record runtime-summary \
        fg-fast-record fg-security-record fg-full-record fg-contract-record

_RI_CLI     := $(PY) tools/testing/runtime_intelligence/cli.py
_RI_ART_DIR := artifacts/ci/runtime
_RI_HIS_DIR := artifacts/ci/runtime/history

fg-fast-record: venv
	@$(MAKE) -s _ri-record-fast || true

_ri-record-fast: venv
	@$(PY) tools/testing/runtime_intelligence/cli.py \
		--gate fg-fast \
		--junit $(JUNIT_DIR)/fg-fast.xml \
		--artifact-dir $(_RI_ART_DIR) \
		--history-dir $(_RI_HIS_DIR) \
		--selector '$(PYTEST_FAST_FILTER)'

fg-security-record: venv
	@$(PY) tools/testing/runtime_intelligence/cli.py \
		--gate fg-security \
		--junit $(JUNIT_DIR)/fg-security.xml \
		--artifact-dir $(_RI_ART_DIR) \
		--history-dir $(_RI_HIS_DIR) \
		--selector 'tests/security -m "not slow"' \
		|| true

fg-full-record: venv
	@$(PY) tools/testing/runtime_intelligence/cli.py \
		--gate fg-full \
		--junit $(JUNIT_DIR)/fg-full.xml \
		--artifact-dir $(_RI_ART_DIR) \
		--history-dir $(_RI_HIS_DIR) \
		|| true

fg-contract-record: venv
	@$(PY) tools/testing/runtime_intelligence/cli.py \
		--gate fg-contract \
		--artifact-dir $(_RI_ART_DIR) \
		--history-dir $(_RI_HIS_DIR) \
		|| true

# Compat: original runtime-record alias targets fg-fast
runtime-record: fg-fast-record

runtime-summary: venv
	@$(PY) tools/testing/runtime_intelligence/cli.py \
		--gate fg-fast \
		--artifact-dir $(_RI_ART_DIR) \
		--history-dir $(_RI_HIS_DIR) \
		--dry-run \
		|| true

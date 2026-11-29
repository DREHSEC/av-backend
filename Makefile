# Developer shortcuts. Run `make` (or `make help`) to list the targets.
# Works with GNU Make 3.81+ (the one macOS ships).

# Virtualenvs live outside the project tree.
VENV       ?= /tmp/av_test_venv
AUDIT_VENV ?= /tmp/av_audit_venv
PYTHON     ?= python3
COMPOSE    ?= docker compose
ENV_FILE   ?= .env
ROTATE_ARGS ?=
PYTEST      = $(VENV)/bin/python -m pytest -p no:cacheprovider

.DEFAULT_GOAL := help
# `make rotate-secrets ROTATE_ARGS=--yes` skips the confirmation prompt.
.PHONY: help venv env-check secrets secrets-check rotate-secrets up up-frontend up-all down logs ps \
        test test-integration test-all test-destructive eicar \
        audit images-pinned images-check check

help: ## Show this help
	@echo "Targets:"
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  %-18s %s\n", $$1, $$2}'

# ---- environment ---------------------------------------------------------

$(VENV)/.installed: tests/requirements.txt api/requirements.txt
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/pip install -q -r tests/requirements.txt
	@touch $@

venv: $(VENV)/.installed ## Create/refresh the test virtualenv (default /tmp/av_test_venv)

env-check:
	@test -f $(ENV_FILE) || { echo "No $(ENV_FILE) file. Run: make secrets  (creates .env and frontend/.env with generated secrets)."; exit 1; }

# ---- secrets -------------------------------------------------------------

secrets: ## First-time setup: create .env and frontend/.env with generated secrets (keeps strong existing ones)
	$(PYTHON) -I scripts/rotate_secrets.py --only-missing

secrets-check: ## Validate .env and frontend/.env: present, strong, consistent between files, mode 600
	$(PYTHON) -I scripts/rotate_secrets.py --check

rotate-secrets: ## Rotate ALL secrets in both files, recreate the services and verify (asks first)
	$(PYTHON) -I scripts/rotate_secrets.py --apply $(ROTATE_ARGS)

# ---- run the stack -------------------------------------------------------

up: env-check ## Build and start the backend (API, ClamAV, Redis, RustFS)
	$(COMPOSE) up --build -d

up-frontend: ## Build and start the web frontend (needs the backend up and frontend/.env)
	@test -f frontend/.env || { echo "No frontend/.env. Run: make secrets"; exit 1; }
	cd frontend && $(COMPOSE) up --build -d

up-all: up up-frontend ## Start backend and frontend

down: ## Stop everything (data volumes are kept)
	-cd frontend && $(COMPOSE) down
	$(COMPOSE) down

logs: ## Follow the backend logs
	$(COMPOSE) logs -f --tail=100

ps: ## Show container status
	$(COMPOSE) ps

# ---- tests ---------------------------------------------------------------

test: venv ## Unit tests (fast, no Docker needed)
	$(PYTEST) tests/unit

eicar: ## Write tests/eicar.txt (harmless AV test file used by the curl examples; not kept in git)
	$(PYTHON) -I scripts/write_eicar.py

test-integration: venv ## Integration tests against the running stack (run `make up` first)
	$(PYTEST) tests/integration

test-all: test test-integration ## Unit + integration tests

test-destructive: venv ## Also run the opt-in tests that stop containers / lock this machine out (~2 min)
	AV_TEST_DESTRUCTIVE=1 $(PYTEST) tests/integration -m destructive

# ---- security / supply chain ----------------------------------------------

images-pinned: ## Fail if any container image is not pinned to a version + digest (offline)
	$(PYTHON) -I scripts/image_pins.py

images-check: ## Compare pinned image digests with Docker Hub: reports upstream rebuilds (needs network)
	$(PYTHON) -I scripts/image_pins.py --online

audit: images-pinned ## Scan the pinned Python dependencies for known vulnerabilities (pip-audit, needs network)
	@test -x $(AUDIT_VENV)/bin/pip-audit || { $(PYTHON) -m venv $(AUDIT_VENV) && $(AUDIT_VENV)/bin/pip install -q pip-audit; }
	$(AUDIT_VENV)/bin/pip-audit -r api/requirements.txt --no-deps --disable-pip
	$(AUDIT_VENV)/bin/pip-audit -r frontend/requirements.txt --no-deps --disable-pip

check: test audit ## Everything that needs no running stack: unit tests + audit + image pins

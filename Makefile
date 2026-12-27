.PHONY: help pg-up up up-openai up-openuncensored up-aimlapi down status build mcp-build test cli attack

PG_SERVICE ?= postgresql@16
PG_BIN     ?= /opt/homebrew/opt/$(PG_SERVICE)/bin
PG_HOST    ?= 127.0.0.1
PG_PORT    ?= 5432

ARTEX_BIN  ?= artex
ARTEX_URL  ?= http://127.0.0.1:8787
TARGET     ?=
AIM        ?=
WAIT       ?=
REPORT     ?=
CLI_ARGS   ?=

# Local .env file read for selected keys (never sourced/evaluated). Existing
# environment variables take precedence over values in this file.
ARTEX_ENV_FILE ?= .env
ENV_HELPER     := scripts/make-env.sh

# OpenAI API defaults for `make up-openai`.
OPENAI_BASE_URL ?= https://api.openai.com/v1
OPENAI_MODEL    ?= gpt-6.2-sol

# OpenUncensored (OpenAI-compatible) defaults for `make up-openuncensored`.
OPENUNCENSORED_BASE_URL ?= https://api.openuncensored.com/v1
OPENUNCENSORED_MODEL    ?= deepseek-v4.1-flash-1214-uncensored

# AI/ML API (OpenAI-compatible) defaults for `make up-aimlapi`.
AIMLAPI_BASE_URL ?= https://api.aimlapi.com/v1
AIMLAPI_MODEL    ?= aimlapi/deepseek-v4.1-flash-1214-uncensored

help:
	@echo "ARTEX local dev commands:"
	@echo "  make up                          Start PostgreSQL 16 + ARTEX dev stack (backend :8787, proxy :8788, UI :3000)"
	@echo "  make up-openai                   Start local dev stack with OpenAI Responses (needs OPENAI_API_KEY; sets ARTEX_SANDBOX=off)"
	@echo "                                   optional: OPENAI_MODEL=... (default $(OPENAI_MODEL)) ARTEX_SANDBOX=required"
	@echo "  make up-openuncensored           Start the stack with OpenUncensored (needs OPENUNCENSORED_API_KEY or OU_API_KEY)"
	@echo "                                   optional: OPENUNCENSORED_MODEL=... OPENUNCENSORED_BASE_URL=..."
	@echo "  make up-aimlapi                  Start the stack with AI/ML API (needs AIMLAPI_API_KEY or AIMLAPI_KEY)"
	@echo "                                   optional: AIMLAPI_MODEL=... AIMLAPI_BASE_URL=..."
	@echo "  make attack TARGET=example.com   Run a complete attack (wait, findings, frontier, outcome, report)"
	@echo "                                  HTTP error bodies are hidden. Protect report output."
	@echo "                                   optional: AIM=\"...\" WAIT=0 REPORT=0 CLI_ARGS=\"--json\" ARTEX_PASSWORD=..."
	@echo "  make down                        Stop ARTEX dev stack and PostgreSQL 16"
	@echo "  make status                      Check PostgreSQL, backend, proxy, and UI ports"
	@echo "  make build                       Build the artex binary (without embedded UI)"
	@echo "  make mcp-build                   Build the artex-mcp-server stdio binary for Codex/Cursor/Antigravity"
	@echo "  make test                        Run Go tests"
	@echo "  make cli TARGET=example.com      Create a task from the CLI (optional: AIM, WAIT=1, REPORT=1, CLI_ARGS)"
	@echo "  Auth env: ARTEX_URL, ARTEX_TOKEN or ARTEX_USERNAME/ARTEX_PASSWORD"
	@echo "  Selected keys are also read from $(ARTEX_ENV_FILE); exported env vars win."

pg-up:
	@echo "[artex] Starting $(PG_SERVICE)..."
	@brew services start $(PG_SERVICE) >/dev/null
	@until $(PG_BIN)/pg_isready -h $(PG_HOST) -p $(PG_PORT) >/dev/null 2>&1; do \
		sleep 0.5; \
	done
	@echo "[artex] PostgreSQL ready on $(PG_HOST):$(PG_PORT)"

up: pg-up
	@echo "[artex] Starting backend (:8787), proxy (:8788), frontend (http://localhost:3000)..."
	@ARTEX_ALLOW_UNISOLATED=1 bash dev.sh

up-openai: pg-up
	@set -eu; \
	export ARTEX_ENV_FILE="$(ARTEX_ENV_FILE)"; \
	. $(ENV_HELPER); \
	artex_load_dotenv_keys OPENAI_API_KEY OPENAI_MODEL OPENAI_BASE_URL ARTEX_LLM_MODEL ARTEX_SANDBOX; \
	if [ -z "$${OPENAI_API_KEY:-}" ]; then \
		echo "error: OPENAI_API_KEY is required. Export OPENAI_API_KEY or add it to $(ARTEX_ENV_FILE)." >&2; \
		exit 2; \
	fi; \
	model="$${ARTEX_LLM_MODEL:-$${OPENAI_MODEL:-$(OPENAI_MODEL)}}"; \
	sandbox="$${ARTEX_SANDBOX:-off}"; \
	export OPENAI_API_KEY; \
	export ARTEX_LLM_PROVIDER=openai-responses; \
	export ARTEX_LLM_BASE_URL="$${OPENAI_BASE_URL:-$(OPENAI_BASE_URL)}"; \
	export ARTEX_LLM_MODEL="$$model"; \
	export ARTEX_SANDBOX="$$sandbox"; \
	export ARTEX_ALLOW_UNISOLATED=1; \
	echo "[artex] OpenAI LLM: provider=openai-responses model=$$ARTEX_LLM_MODEL sandbox=$$ARTEX_SANDBOX (key configured)"; \
	echo "[artex] Starting backend (:8787), proxy (:8788), frontend (http://localhost:3000)..."; \
	bash dev.sh

up-openuncensored: pg-up
	@set -eu; \
	export ARTEX_ENV_FILE="$(ARTEX_ENV_FILE)"; \
	. $(ENV_HELPER); \
	artex_load_dotenv_keys OPENUNCENSORED_API_KEY OU_API_KEY OPENUNCENSORED_MODEL OPENUNCENSORED_BASE_URL ARTEX_LLM_MODEL; \
	key="$${OPENUNCENSORED_API_KEY:-$${OU_API_KEY:-}}"; \
	if [ -z "$$key" ]; then \
		echo "error: OpenUncensored API key is required. Export OPENUNCENSORED_API_KEY (or OU_API_KEY), or add it to $(ARTEX_ENV_FILE)." >&2; \
		exit 2; \
	fi; \
	base="$${OPENUNCENSORED_BASE_URL:-$(OPENUNCENSORED_BASE_URL)}"; \
	model="$${ARTEX_LLM_MODEL:-$${OPENUNCENSORED_MODEL:-$(OPENUNCENSORED_MODEL)}}"; \
	export OPENAI_API_KEY="$$key"; \
	export ARTEX_LLM_PROVIDER=openai; \
	export ARTEX_LLM_BASE_URL="$$base"; \
	export ARTEX_LLM_MODEL="$$model"; \
	export ARTEX_ALLOW_UNISOLATED=1; \
	echo "[artex] OpenUncensored LLM: provider=openai base=$$ARTEX_LLM_BASE_URL model=$$ARTEX_LLM_MODEL (key configured)"; \
	echo "[artex] Starting backend (:8787), proxy (:8788), frontend (http://localhost:3000)..."; \
	bash dev.sh

up-aimlapi: pg-up
	@set -eu; \
	export ARTEX_ENV_FILE="$(ARTEX_ENV_FILE)"; \
	. $(ENV_HELPER); \
	artex_load_dotenv_keys AIMLAPI_API_KEY AIMLAPI_KEY AIMLAPI_MODEL AIMLAPI_BASE_URL ARTEX_LLM_MODEL; \
	key="$${AIMLAPI_API_KEY:-$${AIMLAPI_KEY:-}}"; \
	if [ -z "$$key" ]; then \
		echo "error: AI/ML API key is required. Export AIMLAPI_API_KEY (or AIMLAPI_KEY), or add it to $(ARTEX_ENV_FILE)." >&2; \
		exit 2; \
	fi; \
	base="$${AIMLAPI_BASE_URL:-$(AIMLAPI_BASE_URL)}"; \
	model="$${ARTEX_LLM_MODEL:-$${AIMLAPI_MODEL:-$(AIMLAPI_MODEL)}}"; \
	export OPENAI_API_KEY="$$key"; \
	export ARTEX_LLM_PROVIDER=openai; \
	export ARTEX_LLM_BASE_URL="$$base"; \
	export ARTEX_LLM_MODEL="$$model"; \
	export ARTEX_ALLOW_UNISOLATED=1; \
	echo "[artex] AI/ML API LLM: provider=openai base=$$ARTEX_LLM_BASE_URL model=$$ARTEX_LLM_MODEL (key configured)"; \
	echo "[artex] Starting backend (:8787), proxy (:8788), frontend (http://localhost:3000)..."; \
	bash dev.sh

down:
	@echo "[artex] Stopping ARTEX dev stack..."
	@-pkill -f "bash dev.sh" 2>/dev/null || true
	@-pkill -f "cmd/artex" 2>/dev/null || true
	@-pkill -f "next dev" 2>/dev/null || true
	@echo "[artex] Stopping $(PG_SERVICE)..."
	@-brew services stop $(PG_SERVICE) >/dev/null
	@echo "[artex] Done."

status:
	@brew services list | grep $(PG_SERVICE) || true
	@lsof -iTCP:8787,8788,3000,$(PG_PORT) -sTCP:LISTEN 2>/dev/null || echo "No ARTEX/PostgreSQL ports listening."

build:
	@echo "[artex] Building $(ARTEX_BIN)..."
	@go build -o $(ARTEX_BIN) ./cmd/artex
	@echo "[artex] Built $(ARTEX_BIN). Run './$(ARTEX_BIN) run <target>' to create a task."

mcp-build:
	@echo "[artex] Building artex-mcp-server..."
	@go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
	@echo "[artex] Built artex-mcp-server. See docs/IDE_INTEGRATIONS.md for Codex/Cursor/Antigravity setup."

test:
	@go test ./...

cli:
	@if [ -z "$(TARGET)" ]; then \
		echo "usage: make cli TARGET=<domain|ip|url> [AIM=\"...\"] [WAIT=1] [REPORT=1] [CLI_ARGS=\"...\"]"; \
		exit 2; \
	fi
	@set -eu; \
	export ARTEX_ENV_FILE="$(ARTEX_ENV_FILE)"; \
	. $(ENV_HELPER); \
	artex_load_dotenv_keys ARTEX_URL ARTEX_TOKEN ARTEX_USERNAME ARTEX_PASSWORD; \
	url="$${ARTEX_URL:-$(ARTEX_URL)}"; \
	ARTEX_URL="$$url" go run ./cmd/artex run "$(TARGET)" \
		$(if $(AIM),--aim "$(AIM)") \
		$(if $(filter-out 0 false no off,$(WAIT)),--wait) \
		$(if $(filter-out 0 false no off,$(REPORT)),--report) \
		$(CLI_ARGS)

attack:
	@if [ -z "$(TARGET)" ]; then \
		echo "usage: make attack TARGET=<domain|ip|url> [AIM=\"...\"] [WAIT=0] [REPORT=0] [CLI_ARGS=\"...\"]"; \
		exit 2; \
	fi
	@set -eu; \
	export ARTEX_ENV_FILE="$(ARTEX_ENV_FILE)"; \
	. $(ENV_HELPER); \
	artex_load_dotenv_keys ARTEX_URL ARTEX_TOKEN ARTEX_USERNAME ARTEX_PASSWORD; \
	url="$${ARTEX_URL:-$(ARTEX_URL)}"; \
	echo "[artex] Starting attack against $(TARGET) (progress on stderr; summary and report on stdout)..."; \
	ARTEX_URL="$$url" go run ./cmd/artex run "$(TARGET)" \
		$(if $(AIM),--aim "$(AIM)") \
		$(if $(filter 0 false no off,$(WAIT)),,--wait) \
		$(if $(filter 0 false no off,$(REPORT)),,--report) \
		$(CLI_ARGS)

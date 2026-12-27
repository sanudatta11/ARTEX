.PHONY: help up down status build test cli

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

help:
	@echo "ARTEX local dev commands:"
	@echo "  make up                        Start PostgreSQL 16 and ARTEX dev stack (backend :8787, proxy :8788, UI :3000)"
	@echo "  make down                      Stop ARTEX dev stack and PostgreSQL 16"
	@echo "  make status                    Check PostgreSQL and ARTEX port status"
	@echo "  make build                     Build the artex binary (without embedded UI)"
	@echo "  make test                      Run Go tests"
	@echo "  make cli TARGET=example.com    Create a task from the CLI against ARTEX_URL (:8787)"
	@echo "                                 optional: AIM=\"...\" WAIT=1 REPORT=1 CLI_ARGS=\"--json\""

up:
	@echo "[artex] Starting $(PG_SERVICE)..."
	@brew services start $(PG_SERVICE) >/dev/null
	@until $(PG_BIN)/pg_isready -h $(PG_HOST) -p $(PG_PORT) >/dev/null 2>&1; do \
		sleep 0.5; \
	done
	@echo "[artex] PostgreSQL ready on $(PG_HOST):$(PG_PORT)"
	@echo "[artex] Starting backend (:8787), proxy (:8788), frontend (http://localhost:3000)..."
	@ARTEX_ALLOW_UNISOLATED=1 bash dev.sh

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

test:
	@go test ./...

cli:
	@if [ -z "$(TARGET)" ]; then \
		echo "usage: make cli TARGET=<domain|ip|url> [AIM=\"...\"] [WAIT=1] [REPORT=1] [CLI_ARGS=\"...\"]"; \
		exit 2; \
	fi
	@ARTEX_URL="$(ARTEX_URL)" go run ./cmd/artex run "$(TARGET)" \
		$(if $(AIM),--aim "$(AIM)") \
		$(if $(WAIT),--wait) \
		$(if $(REPORT),--report) \
		$(CLI_ARGS)

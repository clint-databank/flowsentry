SHELL := /usr/bin/env bash

DEV_COMPOSE := docker compose -f deploy/dev/docker-compose.dev.yml
export PATH := /tmp/bin:$(PATH)
MIGRATE ?= $(shell if [ -x /tmp/bin/migrate ]; then echo /tmp/bin/migrate; else command -v migrate; fi)
AIR ?= $(shell if [ -x /tmp/bin/air ]; then echo /tmp/bin/air; else command -v air; fi)
GOLANGCI_LINT ?= $(shell if [ -x /tmp/bin/golangci-lint ]; then echo /tmp/bin/golangci-lint; else command -v golangci-lint; fi)
CH_DSN ?= clickhouse://flowsentry:flowsentry@localhost:9000/flowsentry
PG_DSN ?= postgres://flowsentry:flowsentry@localhost:5432/flowsentry?sslmode=disable
CONFIG ?= config.yaml
GOFLAGS ?= -buildvcs=false
export GOCACHE ?= /tmp/flowsentry-go-build
export GOMODCACHE ?= /tmp/flowsentry-go-mod
export GOLANGCI_LINT_CACHE ?= /tmp/flowsentry-golangci-lint
export GOFLAGS

.PHONY: deps migrate-up migrate-down seed gen dev dev-backend dev-web attack down build test lint check

deps:
	$(DEV_COMPOSE) up -d --wait

migrate-up:
	./scripts/migrate-clickhouse.sh up
	$(MIGRATE) -path migrations/postgres -database "$(PG_DSN)" up

migrate-down:
	./scripts/migrate-clickhouse.sh down
	$(MIGRATE) -path migrations/postgres -database "$(PG_DSN)" down

seed:
	docker exec -i dev-postgres-1 psql -U flowsentry -d flowsentry < deploy/dev/seed/seed.sql

gen:
	@echo "Phase 5 generators are wired when api/openapi.yaml/sqlc.yaml/web package exist."

dev: deps migrate-up seed
	$(AIR) -c .air.toml & \
	backend_pid=$$!; \
	(cd web && bun install && bun dev --host 0.0.0.0) & \
	web_pid=$$!; \
	trap 'kill $$backend_pid $$web_pid' INT TERM EXIT; \
	wait $$backend_pid $$web_pid

dev-backend:
	$(AIR) -c .air.toml

dev-web:
	cd web && bun install && bun dev

attack:
	./scripts/dev-attack.sh $(S)

down:
	$(DEV_COMPOSE) down

build:
	go build $(GOFLAGS) ./...

test:
	go test ./...

lint:
	$(GOLANGCI_LINT) run

check: lint build test

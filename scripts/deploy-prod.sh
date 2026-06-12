#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$ROOT/deploy/prod/docker-compose.prod.yml"
ENV_FILE="$ROOT/deploy/prod/.env"
CONFIG_FILE="${CONFIG_FILE:-/etc/flowsentry/config.yaml}"
SKIP_BUILD="${SKIP_BUILD:-0}"
SKIP_CHECKS="${SKIP_CHECKS:-0}"

log() {
  printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"
}

fail() {
  printf 'deploy-prod: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

cd "$ROOT"
need docker
need curl

[ -f "$ENV_FILE" ] || fail "missing $ENV_FILE; copy deploy/prod/.env.example and fill secrets"
[ -f "$CONFIG_FILE" ] || fail "missing $CONFIG_FILE; copy deploy/prod/config.prod.example.yaml and fill secrets"

if grep -R "CHANGE_ME\\|CHANGE@" "$ENV_FILE" "$CONFIG_FILE" >/dev/null 2>&1; then
  fail "replace CHANGE_ME placeholders before deploying"
fi

if grep -Eq '^DOMAIN=$|^DOMAIN=flowsentry\.example\.net$|^ACME_EMAIL=$' "$ENV_FILE"; then
  fail "set DOMAIN and ACME_EMAIL in $ENV_FILE before deploying"
fi

if [ "$SKIP_CHECKS" != "1" ]; then
  log "running release checks"
  ./scripts/release-check.sh
fi

log "starting databases"
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" up -d postgres clickhouse

log "running migrations"
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" --profile migrate run --rm migrate-clickhouse
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" --profile migrate run --rm migrate-postgres

if [ "$SKIP_BUILD" != "1" ]; then
  log "building production images"
  docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" build flowsentryd web
fi

log "starting stack"
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" up -d caddy flowsentryd web

log "waiting for API health"
for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:8080/api/v1/system/health >/dev/null 2>&1; then
    curl -fsS http://127.0.0.1:8080/api/v1/system/health
    printf '\n'
    log "deploy complete"
    exit 0
  fi
  sleep 2
done

docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" ps
fail "API health did not become ready; inspect: docker compose -f $COMPOSE_FILE --env-file $ENV_FILE logs flowsentryd caddy"

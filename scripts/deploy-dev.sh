#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

START_SERVICES="${START_SERVICES:-1}"
WEB_HOST="${WEB_HOST:-0.0.0.0}"
API_CONFIG="${API_CONFIG:-config.yaml}"

log() {
  printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"
}

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'missing required command: %s\n' "$1" >&2
    exit 1
  fi
}

install_go_tool() {
  local bin="$1"
  local pkg="$2"
  if ! command -v "$bin" >/dev/null 2>&1 && [ ! -x "/tmp/bin/$bin" ]; then
    log "installing $bin"
    GOBIN=/tmp/bin go install "$pkg"
  fi
}

export PATH="/tmp/bin:$PATH"
mkdir -p /tmp/bin

log "checking host tools"
need docker
need go
need bun

install_go_tool migrate "github.com/golang-migrate/migrate/v4/cmd/migrate@v4.18.3"
install_go_tool air "github.com/air-verse/air@latest"
install_go_tool golangci-lint "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.5.0"

log "starting postgres/clickhouse/gobgp dev dependencies"
make deps

log "applying migrations"
make migrate-up

log "seeding demo data"
make seed

log "installing web dependencies"
(cd web && bun install)

log "running backend checks"
make check

log "building frontend"
(cd web && bun run typecheck && bun run build)

if [ "$START_SERVICES" = "1" ]; then
  log "starting FlowSentry API"
  pkill -f 'go run -buildvcs=false ./cmd/flowsentryd|/flowsentryd --config' >/dev/null 2>&1 || true
  setsid bash -lc "cd '$ROOT' && exec go run -buildvcs=false ./cmd/flowsentryd --config '$API_CONFIG' >/tmp/flowsentry-api.log 2>&1" >/dev/null 2>&1 &

  log "starting FlowSentry web"
  pkill -f 'nuxt dev|bun dev' >/dev/null 2>&1 || true
  setsid bash -lc "cd '$ROOT/web' && exec bun dev --host '$WEB_HOST' >/tmp/flowsentry-web.log 2>&1" >/dev/null 2>&1 &

  log "waiting for health"
  for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8080/api/v1/system/health >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  curl -fsS http://127.0.0.1:8080/api/v1/system/health
  printf '\n\nFlowSentry is running:\n'
  printf '  Web: http://127.0.0.1:3000\n'
  printf '  API: http://127.0.0.1:8080/api/v1\n'
  printf '  Login: admin@local / changeme\n'
  printf '  Logs: /tmp/flowsentry-api.log and /tmp/flowsentry-web.log\n'
else
  log "START_SERVICES=0 set; build/deploy prep complete"
fi

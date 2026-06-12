#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="/tmp/bin:$PATH"

printf '[release-check] migration pairs\n'
./scripts/check-migrations.sh

printf '[release-check] backend lint/build/test\n'
make check

printf '[release-check] frontend typecheck/build\n'
(cd web && bun install --frozen-lockfile && bun run typecheck && bun run build)

printf '[release-check] docker image builds\n'
docker build -t flowsentry-api:release-check .
docker build -t flowsentry-web:release-check web

printf '[release-check] ok\n'

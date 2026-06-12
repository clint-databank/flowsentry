#!/usr/bin/env bash
set -euo pipefail

direction="${1:-up}"
case "${direction}" in
  up)
    for file in migrations/clickhouse/*.up.sql; do
      docker exec -i dev-clickhouse-1 clickhouse-client \
        --user flowsentry \
        --password flowsentry \
        --database flowsentry \
        --multiquery < "${file}"
    done
    ;;
  down)
    for file in $(find migrations/clickhouse -name '*.down.sql' | sort -r); do
      docker exec -i dev-clickhouse-1 clickhouse-client \
        --user flowsentry \
        --password flowsentry \
        --database flowsentry \
        --multiquery < "${file}"
    done
    ;;
  *)
    echo "usage: $0 up|down" >&2
    exit 2
    ;;
esac

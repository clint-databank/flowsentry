#!/usr/bin/env bash
set -euo pipefail

check_dir() {
  local dir="$1"
  local missing=0
  while IFS= read -r up; do
    local down="${up%.up.sql}.down.sql"
    if [ ! -f "$down" ]; then
      printf 'missing down migration for %s\n' "$up" >&2
      missing=1
    fi
  done < <(find "$dir" -maxdepth 1 -name '*.up.sql' | sort)
  return "$missing"
}

check_dir migrations/postgres
check_dir migrations/clickhouse

#!/usr/bin/env bash
set -euo pipefail

scenario="${1:-baseline}"
exec go run -buildvcs=false ./scripts/flowgen --scenario "${scenario}"

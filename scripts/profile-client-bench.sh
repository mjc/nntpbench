#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_DIR"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    echo "Usage: scripts/profile-client-bench.sh [DIVAN_ARGS...]"
    echo "Capture client_roundtrip with Hot Lap; arguments pass to the Divan benchmark."
    exit 0
fi

OUT="${OUTPUT_DIR:-$PROJECT_DIR/target/profiling/hotlap/client-roundtrip-$(date +%Y%m%d-%H%M%S)}"
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native -C force-frame-pointers=yes}"
exec cargo hotlap --profile profiling --bench client_roundtrip cpu --json \
    --event "${PROFILE_EVENT:-cpu-clock}" --frequency "${PROFILE_FREQ:-997}" \
    --call-graph "${PROFILE_CALL_GRAPH:-dwarf}" --out "$OUT" -- "$@"

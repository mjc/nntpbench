#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_DIR"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<'EOF'
Usage: scripts/profile-mem.sh [nntpbench ARGS...]

Capture allocation and live-heap data with Hot Lap 0.1.0. With no arguments,
profile `nntpbench server` until it exits or Hot Lap reaches PROFILE_SECONDS.

Environment:
  OUTPUT_DIR       Capture directory (default: target/profiling/hotlap/memory-TIMESTAMP)
  PROFILE_SECONDS  Maximum capture duration (default: 3600)
EOF
    exit 0
fi

OUT="${OUTPUT_DIR:-$PROJECT_DIR/target/profiling/hotlap/memory-$(date +%Y%m%d-%H%M%S)}"
SECONDS="${PROFILE_SECONDS:-3600}"
if [[ "${1:-}" == "nntpbench" ]]; then
    shift
fi
if [[ $# -eq 0 ]]; then
    set -- server
fi
exec cargo hotlap --profile profiling memory --json --duration-secs "$SECONDS" \
    --out "$OUT" -- "$@"

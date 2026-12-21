#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_DIR"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<'EOF'
Usage: scripts/profile-mem.sh [nntpbench ARGS...]

Capture allocation and live-heap data with Hot Lap 0.1.0. With no arguments,
profile `nntpbench server` until you stop it with Ctrl-C.

Environment:
  OUTPUT_DIR       Capture directory (default: target/profiling/hotlap/memory-TIMESTAMP)
EOF
    exit 0
fi

OUT="${OUTPUT_DIR:-$PROJECT_DIR/target/profiling/hotlap/memory-$(date +%Y%m%d-%H%M%S)}"
if [[ "${1:-}" == "nntpbench" ]]; then
    shift
fi
if [[ $# -eq 0 ]]; then
    set -- server
fi
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native -C force-frame-pointers=yes}"
exec cargo hotlap --profile profiling memory --json --out "$OUT" -- "$@"

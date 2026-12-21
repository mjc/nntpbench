#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_DIR"

usage() {
    cat <<'EOF'
Usage: scripts/profile-latency.sh [latency|strace|offcpu|async] [nntpbench ARGS...]

Capture syscall latency (`latency` or `strace`), blocked-thread stacks
(`offcpu`), or Tokio runtime activity (`async`) with Hot Lap 0.1.0.
The default mode is `latency`.

Environment:
  OUTPUT_DIR       Capture directory (default: target/profiling/hotlap/MODE-TIMESTAMP)
  PROFILE_SECONDS  Capture bound where supported (default: 30)
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

MODE="latency"
case "${1:-}" in
    latency|strace|offcpu|async)
        MODE="$1"
        shift
        ;;
esac
[[ "$MODE" != "strace" ]] || MODE="latency"
OUT="${OUTPUT_DIR:-$PROJECT_DIR/target/profiling/hotlap/$MODE-$(date +%Y%m%d-%H%M%S)}"
SECONDS="${PROFILE_SECONDS:-30}"
if [[ "${1:-}" == "nntpbench" ]]; then
    shift
fi
if [[ $# -eq 0 ]]; then
    set -- server
fi

export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native -C force-frame-pointers=yes}"
CARGO_HOTLAP=(cargo hotlap --profile profiling)
if [[ "$MODE" == "async" ]]; then
    export NNTPBENCH_TOKIO_CONSOLE=1
    if [[ "$RUSTFLAGS" != *"tokio_unstable"* ]]; then
        export RUSTFLAGS="$RUSTFLAGS --cfg tokio_unstable"
    fi
    CARGO_HOTLAP+=(--features tokio-console,hotlap-tokio async --async-backend tokio-console)
else
    CARGO_HOTLAP+=("$MODE")
fi
exec "${CARGO_HOTLAP[@]}" --json --duration-secs "$SECONDS" --out "$OUT" -- "$@"

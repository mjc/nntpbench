#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_DIR"

usage() {
    cat <<'EOF'
Usage: scripts/profile.sh [--pid PID] [nntpbench ARGS...]

Capture a CPU profile with Hot Lap 0.1.0. With no arguments, profile
`nntpbench server` until you stop it with Ctrl-C. PROFILE_SECONDS bounds PID
attachments; launched commands run until they exit or you stop the capture.

Environment:
  OUTPUT_DIR       Capture directory (default: target/profiling/hotlap/cpu-TIMESTAMP)
  PROFILE_SECONDS  PID attachment duration (default: 3600)
  PROFILE_EVENT    perf event: default, cpu-clock, task-clock, or cycles
  PROFILE_FREQ     Sampling frequency (default: 997)
  PROFILE_CALL_GRAPH  dwarf or fp (default: dwarf)
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

OUT="${OUTPUT_DIR:-$PROJECT_DIR/target/profiling/hotlap/cpu-$(date +%Y%m%d-%H%M%S)}"
SECONDS="${PROFILE_SECONDS:-3600}"
EVENT="${PROFILE_EVENT:-cpu-clock}"
FREQUENCY="${PROFILE_FREQ:-997}"
CALL_GRAPH="${PROFILE_CALL_GRAPH:-dwarf}"

if [[ "${1:-}" == "--pid" ]]; then
    [[ $# -ge 2 ]] || { usage >&2; exit 2; }
    PID="$2"
    shift 2
    [[ $# -eq 0 ]] || { echo "--pid cannot be combined with a command" >&2; exit 2; }
    exec hotlap cpu --json --pid "$PID" --duration-secs "$SECONDS" \
        --event "$EVENT" --frequency "$FREQUENCY" --call-graph "$CALL_GRAPH" --out "$OUT"
fi

if [[ "${1:-}" == "nntpbench" ]]; then
    shift
fi
if [[ $# -eq 0 ]]; then
    set -- server
fi
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native -C force-frame-pointers=yes}"
exec cargo hotlap --profile profiling cpu --json \
    --event "$EVENT" --frequency "$FREQUENCY" --call-graph "$CALL_GRAPH" \
    --out "$OUT" -- "$@"

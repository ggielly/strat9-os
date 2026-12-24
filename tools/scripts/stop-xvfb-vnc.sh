#!/bin/bash
set -euo pipefail

DISPLAY_NUMBER_RAW=${1:-1}
if [[ ! $DISPLAY_NUMBER_RAW =~ ^[0-9]{1,3}$ ]] || (( 10#$DISPLAY_NUMBER_RAW < 1 )); then
    echo "error: invalid X display number: $DISPLAY_NUMBER_RAW" >&2
    exit 2
fi
DISPLAY_NUMBER=$((10#$DISPLAY_NUMBER_RAW))
RUN_DIR="${STRAT9_VNC_RUN_DIR:-/workspace/build}"
PID_FILE="$RUN_DIR/vnc-$DISPLAY_NUMBER.pid"

if [[ -f "$PID_FILE" ]]; then
    while read -r token; do
        pid="${token##*:}"
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        kill "$pid" 2>/dev/null || true
    done < <(tr ' ' '\n' < "$PID_FILE")
    rm -f "$PID_FILE"
fi
pkill -f "(^|/)Xvfb :$DISPLAY_NUMBER( |$)" 2>/dev/null || true
pkill -f "(^|/)x11vnc -display :$DISPLAY_NUMBER( |$)" 2>/dev/null || true
rm -f "$PID_FILE" || true
echo "Stopped XVFB/VNC on :$DISPLAY_NUMBER"

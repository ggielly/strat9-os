#!/bin/bash
set -euo pipefail

DISPLAY_NUMBER_RAW=${1:-1}
GEOMETRY=${2:-1024x768}
DEPTH=${3:-24}

if [[ ! $DISPLAY_NUMBER_RAW =~ ^[0-9]{1,3}$ ]] || (( 10#$DISPLAY_NUMBER_RAW < 1 )); then
    echo "error: invalid X display number: $DISPLAY_NUMBER_RAW" >&2
    exit 2
fi
if [[ ! $GEOMETRY =~ ^[0-9]{1,4}x[0-9]{1,4}$ ]]; then
    echo "error: invalid screen geometry: $GEOMETRY" >&2
    exit 2
fi
if [[ ! $DEPTH =~ ^(8|16|24|30|32)$ ]]; then
    echo "error: invalid screen depth: $DEPTH" >&2
    exit 2
fi
DISPLAY_NUMBER=$((10#$DISPLAY_NUMBER_RAW))

XVFB_LOG=/var/log/xvfb-$DISPLAY_NUMBER.log
FLUXBOX_LOG=/var/log/fluxbox-$DISPLAY_NUMBER.log
X11VNC_LOG=/var/log/x11vnc-$DISPLAY_NUMBER.log
RUN_DIR="${STRAT9_VNC_RUN_DIR:-/workspace/build}"
PID_FILE="$RUN_DIR/vnc-$DISPLAY_NUMBER.pid"

kill_previous() {
    if [[ -f "$PID_FILE" ]]; then
        local token pid
        while read -r token; do
            pid="${token##*:}"
            [[ "$pid" =~ ^[0-9]+$ ]] || continue
            kill "$pid" 2>/dev/null || true
        done < <(tr ' ' '\n' < "$PID_FILE")
        rm -f "$PID_FILE"
    fi
    # Only target the display-specific daemons; never kill unrelated fluxbox
    # sessions or other users' X servers.
    pkill -f "(^|/)Xvfb :$DISPLAY_NUMBER( |$)" 2>/dev/null || true
    pkill -f "(^|/)x11vnc -display :$DISPLAY_NUMBER( |$)" 2>/dev/null || true
}

kill_previous
sleep 0.5

# Start Xvfb
Xvfb :"$DISPLAY_NUMBER" -screen 0 "${GEOMETRY}x${DEPTH}" > "$XVFB_LOG" 2>&1 &
XVFB_PID=$!
sleep 0.5
export DISPLAY=:"$DISPLAY_NUMBER"

# Start fluxbox (use separate XAUTHORITY to avoid issues)
fluxbox > "$FLUXBOX_LOG" 2>&1 &
FLUX_PID=$!
sleep 0.5

# Start x11vnc. Loopback-only by default because this helper has no VNC
# authentication; opt in explicitly to remote unauthenticated access.
X11VNC_ARGS=(-display ":$DISPLAY_NUMBER" -nopw -forever -shared -rfbport 5901)
if [[ "${X11VNC_ALLOW_REMOTE:-0}" != 1 ]]; then
    X11VNC_ARGS+=(-localhost)
fi
x11vnc "${X11VNC_ARGS[@]}" > "$X11VNC_LOG" 2>&1 &
X11VNC_PID=$!

mkdir -p "$RUN_DIR"
printf 'Xvfb:%s fluxbox:%s x11vnc:%s\n' "$XVFB_PID" "$FLUX_PID" "$X11VNC_PID" > "$PID_FILE"
echo "Xvfb:$XVFB_PID fluxbox:$FLUX_PID x11vnc:$X11VNC_PID"
echo "VNC available on port 5901 (localhost only unless X11VNC_ALLOW_REMOTE=1). Logs: $XVFB_LOG, $FLUXBOX_LOG, $X11VNC_LOG"

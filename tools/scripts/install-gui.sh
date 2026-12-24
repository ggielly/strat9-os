#!/bin/bash
set -e

# Minimal GUI install for running QEMU with graphical output inside the container
# Installs fluxbox, tigervnc and xterm, creates a simple xstartup

export DEBIAN_FRONTEND=noninteractive
apt update
apt install -y fluxbox xterm tigervnc-standalone-server dbus-x11 x11vnc xvfb

# Setup VNC password. Never ship a hard-coded default: require VNC_PASS or
# generate a random one and print it once for the container operator.
if [ -z "${VNC_PASS:-}" ]; then
    VNC_PASS="$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 8)"
    echo "Generated VNC password: ${VNC_PASS} (set VNC_PASS to choose your own)"
fi
mkdir -p /root/.vnc
printf "%s\n" "$VNC_PASS" | vncpasswd -f > /root/.vnc/passwd
chmod 600 /root/.vnc/passwd

# Create xstartup (both legacy and tigervnc locations)
cat > /root/.vnc/xstartup <<'EOF'
#!/bin/sh
# Minimal xstartup for fluxbox
unset SESSION_MANAGER
unset DBUS_SESSION_BUS_ADDRESS
[ -r $HOME/.Xresources ] && xrdb $HOME/.Xresources
xsetroot -solid grey
export XKL_XMODMAP_DISABLE=1
# Start window manager
fluxbox &
# small terminal for convenience
xterm &
# keep running
exec /bin/sh
EOF
chmod +x /root/.vnc/xstartup

mkdir -p /root/.config/tigervnc
cat > /root/.config/tigervnc/xstartup <<'EOF'
#!/bin/sh
# tigervnc xstartup for fluxbox - robust minimal version
unset SESSION_MANAGER
unset DBUS_SESSION_BUS_ADDRESS
[ -r $HOME/.Xresources ] && xrdb $HOME/.Xresources
xsetroot -solid grey
export XKL_XMODMAP_DISABLE=1
# start a terminal for debugging
xterm -geometry 120x40 -e /bin/sh &
# exec window manager as the main process to keep the session alive
exec fluxbox
EOF
chmod +x /root/.config/tigervnc/xstartup

# Also copy password to tigervnc location (some versions expect it there)
mkdir -p /root/.config/tigervnc
cp -f /root/.vnc/passwd /root/.config/tigervnc/passwd || true
chmod 600 /root/.config/tigervnc/passwd

# Create helper to start vncserver
cat > /usr/local/bin/start-vnc.sh <<'EOF'
#!/bin/bash
set -euo pipefail
DISPLAY_NUMBER_RAW=${1:-1}
GEOMETRY=${2:-1024x768}
DEPTH=${3:-24}
[[ "$DISPLAY_NUMBER_RAW" =~ ^[0-9]{1,3}$ ]] && (( 10#$DISPLAY_NUMBER_RAW >= 1 )) || {
    echo "error: invalid display number" >&2; exit 2;
}
[[ "$GEOMETRY" =~ ^[0-9]{1,4}x[0-9]{1,4}$ ]] || {
    echo "error: invalid geometry" >&2; exit 2;
}
[[ "$DEPTH" =~ ^(8|16|24|30|32)$ ]] || {
    echo "error: invalid depth" >&2; exit 2;
}
DISPLAY_NUMBER=$((10#$DISPLAY_NUMBER_RAW))
# Kill if running
vncserver -kill ":$DISPLAY_NUMBER" >/dev/null 2>&1 || true
# Start
vncserver ":$DISPLAY_NUMBER" -geometry "$GEOMETRY" -depth "$DEPTH"
EOF
chmod +x /usr/local/bin/start-vnc.sh

# Create helper to stop vncserver
cat > /usr/local/bin/stop-vnc.sh <<'EOF'
#!/bin/bash
set -euo pipefail
DISPLAY_NUMBER_RAW=${1:-1}
[[ "$DISPLAY_NUMBER_RAW" =~ ^[0-9]{1,3}$ ]] && (( 10#$DISPLAY_NUMBER_RAW >= 1 )) || {
    echo "error: invalid display number" >&2; exit 2;
}
DISPLAY_NUMBER=$((10#$DISPLAY_NUMBER_RAW))
vncserver -kill ":$DISPLAY_NUMBER" >/dev/null 2>&1 || true
EOF
chmod +x /usr/local/bin/stop-vnc.sh

echo "GUI components installed. Use /usr/local/bin/start-vnc.sh to start VNC (display :1 -> TCP 5901)."
#!/usr/bin/env bash
# ARCHIVED legacy routed-TAP teardown (use tools/scripts/net-tap-routed.sh).
set -euo pipefail

TAP_IFACE="${1:-strat9tap0}"
UPLINK="${2:-}"
SUBNET="${3:-192.168.76.0/24}"

validate_iface() {
  local name="$1" label="$2"
  [[ "$name" =~ ^[A-Za-z0-9_.-]{1,15}$ && "$name" != -* ]] || {
    echo "ERROR: invalid ${label}: ${name}" >&2; exit 2;
  }
}
validate_iface "$TAP_IFACE" "TAP interface"
if [[ -n "$UPLINK" ]]; then validate_iface "$UPLINK" "uplink interface"; fi
[[ "$SUBNET" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]] || {
  echo "ERROR: invalid subnet CIDR: $SUBNET" >&2; exit 2;
}
[[ "$EUID" -eq 0 ]] || { echo "ERROR: this script must run as root" >&2; exit 1; }

STATE_DIR="/run/strat9-net-tap"
DATA_DIR="$STATE_DIR/${TAP_IFACE}.archive-data"
PID_FILE="$STATE_DIR/arch-${TAP_IFACE}.pid"

if command -v iptables >/dev/null 2>&1 && [[ -n "$UPLINK" ]]; then
  iptables -t nat -D POSTROUTING -s "${SUBNET}" -o "${UPLINK}" -j MASQUERADE 2>/dev/null || true
  iptables -D FORWARD -i "${UPLINK}" -o "${TAP_IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
  iptables -D FORWARD -i "${TAP_IFACE}" -o "${UPLINK}" -j ACCEPT 2>/dev/null || true
fi

if [[ -f "$PID_FILE" && ! -L "$PID_FILE" ]]; then
  PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [[ "$PID" =~ ^[0-9]+$ ]] && [[ -r "/proc/$PID/cmdline" ]]; then
    cmd="$(tr '\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null || true)"
    if [[ "$cmd" == *dnsmasq* && "$cmd" == *"--interface=${TAP_IFACE}"* ]] && kill -0 "$PID" 2>/dev/null; then
      kill "$PID" 2>/dev/null || true
    fi
  fi
  rm -f -- "$PID_FILE"
fi
pkill -f "dnsmasq.*--interface=${TAP_IFACE}( |$)" 2>/dev/null || true
rm -rf -- "$DATA_DIR"

if command -v ip >/dev/null 2>&1; then
  ip link set "${TAP_IFACE}" down 2>/dev/null || true
  ip tuntap del dev "${TAP_IFACE}" mode tap 2>/dev/null || true
fi

echo "[net] TAP routed network torn down: tap=${TAP_IFACE}"

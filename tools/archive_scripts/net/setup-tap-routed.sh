#!/usr/bin/env bash
# ARCHIVED legacy routed-TAP helper (use tools/scripts/net-tap-routed.sh).
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <uplink-iface> [tap-iface] [subnet-cidr] [host-ip]"
  echo "Example: $0 enp3s0 strat9tap0 192.168.76.0/24 192.168.76.1/24"
  exit 1
fi

UPLINK="$1"
TAP_IFACE="${2:-strat9tap0}"
SUBNET="${3:-192.168.76.0/24}"
HOST_IP_CIDR="${4:-192.168.76.1/24}"

validate_iface() {
  local name="$1" label="$2"
  [[ "$name" =~ ^[A-Za-z0-9_.-]{1,15}$ && "$name" != -* ]] || {
    echo "ERROR: invalid ${label}: ${name}" >&2; exit 2;
  }
}
validate_iface "$UPLINK" "uplink interface"
validate_iface "$TAP_IFACE" "TAP interface"
[[ "$SUBNET" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]] || {
  echo "ERROR: invalid subnet CIDR: $SUBNET" >&2; exit 2;
}
[[ "$HOST_IP_CIDR" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || {
  echo "ERROR: invalid host IP/CIDR: $HOST_IP_CIDR" >&2; exit 2;
}
[[ "$EUID" -eq 0 ]] || { echo "ERROR: this script must run as root" >&2; exit 1; }

STATE_DIR="/run/strat9-net-tap"
DATA_DIR="$STATE_DIR/${TAP_IFACE}.archive-data"
PID_FILE="$STATE_DIR/arch-${TAP_IFACE}.pid"
LEASE_FILE="$DATA_DIR/leases"

if ! command -v ip >/dev/null 2>&1; then
  echo "ip command not found"
  exit 1
fi
if ! command -v dnsmasq >/dev/null 2>&1; then
  echo "dnsmasq command not found"
  exit 1
fi
if ! command -v iptables >/dev/null 2>&1; then
  echo "iptables command not found"
  exit 1
fi

# Root-owned runtime directory, never predictable /tmp names.
[[ ! -L "$STATE_DIR" ]] || { echo "ERROR: symlinked state directory" >&2; exit 1; }
install -d -m 0700 -- "$STATE_DIR"
[[ "$(stat -c '%u %a' -- "$STATE_DIR")" == "0 700" ]] || {
  echo "ERROR: state directory must be root-owned mode 0700" >&2; exit 1;
}

echo "[net] Creating TAP ${TAP_IFACE} (or reusing existing)"
if ! ip link show "${TAP_IFACE}" >/dev/null 2>&1; then
  ip tuntap add dev "${TAP_IFACE}" mode tap user "${SUDO_USER:-$USER}"
fi

ip addr flush dev "${TAP_IFACE}" || true
ip addr add "${HOST_IP_CIDR}" dev "${TAP_IFACE}"
ip link set "${TAP_IFACE}" up

echo "[net] Enabling IPv4 forwarding"
sysctl -w net.ipv4.ip_forward=1 >/dev/null

echo "[net] Configuring NAT and forwarding rules"
iptables -t nat -C POSTROUTING -s "${SUBNET}" -o "${UPLINK}" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s "${SUBNET}" -o "${UPLINK}" -j MASQUERADE

iptables -C FORWARD -i "${UPLINK}" -o "${TAP_IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
  iptables -A FORWARD -i "${UPLINK}" -o "${TAP_IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT

iptables -C FORWARD -i "${TAP_IFACE}" -o "${UPLINK}" -j ACCEPT 2>/dev/null || \
  iptables -A FORWARD -i "${TAP_IFACE}" -o "${UPLINK}" -j ACCEPT

echo "[net] Starting dnsmasq on ${TAP_IFACE}"
if [[ -f "$PID_FILE" && ! -L "$PID_FILE" ]]; then
  old_pid="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [[ "$old_pid" =~ ^[0-9]+$ ]] && [[ -r "/proc/$old_pid/cmdline" ]] &&
     tr '\0' ' ' < "/proc/$old_pid/cmdline" | grep -Fq -- "--interface=${TAP_IFACE}"; then
    kill "$old_pid" 2>/dev/null || true
    sleep 0.1
  fi
  rm -f -- "$PID_FILE"
fi
rm -rf -- "$DATA_DIR"
run_user=""
for candidate in dnsmasq nobody; do
  if id -u "$candidate" >/dev/null 2>&1; then run_user="$candidate"; break; fi
done
if [[ -n "$run_user" ]]; then
  install -d -m 0700 -o "$run_user" -g "$(id -gn "$run_user")" -- "$DATA_DIR"
  user_args=(--user="$run_user")
else
  install -d -m 0700 -- "$DATA_DIR"
  user_args=()
fi
nohup dnsmasq \
  --keep-in-foreground \
  --conf-file=/dev/null \
  "${user_args[@]}" \
  --interface="${TAP_IFACE}" \
  --bind-interfaces \
  --except-interface=lo \
  --dhcp-range=192.168.76.9,192.168.76.200,255.255.255.0,12h \
  --dhcp-option=option:router,192.168.76.1 \
  --dhcp-option=option:dns-server,192.168.76.1 \
  --dhcp-leasefile="${LEASE_FILE}" \
  >/dev/null 2>&1 &
pid=$!
sleep 0.3
kill -0 "$pid" 2>/dev/null || { echo "ERROR: dnsmasq failed to start" >&2; exit 1; }
printf '%s\n' "$pid" > "$PID_FILE"

echo "[net] TAP routed network ready"
echo "      uplink=${UPLINK} tap=${TAP_IFACE} subnet=${SUBNET} host_ip=${HOST_IP_CIDR}"
echo "      qemu: -netdev tap,id=net0,ifname=${TAP_IFACE},script=no,downscript=no -device e1000,netdev=net0,mac=52:54:00:12:34:56"

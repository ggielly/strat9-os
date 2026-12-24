#!/usr/bin/env bash
# setup-tap.sh : Configure a TAP interface for QEMU with DHCP, SLAAC and NAT.
#
# Usage:
#   sudo ./setup-tap.sh          # create + configure TAP + DHCP + RA
#   sudo ./setup-tap.sh teardown  # tear down everything
#
# Host  : 10.0.2.1/24   (tap0)
# Guest : DHCP => 10.0.2.15/24, gateway 10.0.2.1
# IPv6  : SLAAC => fd00::2/64 via router advertisements on tap0

set -euo pipefail

# ── Network parameters ───────────────────────────────────────────────
TAP_IF="tap0"
TAP_IP="10.0.2.1"
TAP_MASK="24"
TAP_CIDR="10.0.2.0/24"
DHCP_RANGE="10.0.2.10,10.0.2.200,255.255.255.0,12h"
HOSTIF=""  # auto-detected upstream interface

# IPv6 SLAAC prefix (ULA)
V6_PREFIX="fd00::"
V6_PREFIX_LEN="64"

# Root-owned runtime directory: predictable files under /tmp would let a local
# user plant symlinks that root follows (symlink -> arbitrary file/PID).
STATE_DIR="/run/strat9-tap"
DNSMASQ_DATA="$STATE_DIR/dnsmasq"
DNSMASQ_PID="$STATE_DIR/dnsmasq.pid"
RADVD_PID="$STATE_DIR/radvd.pid"
RADVD_CONF="$STATE_DIR/radvd.conf"
DHCP_LEASE="$DNSMASQ_DATA/dnsmasq.leases"
DNSMASQ_LOG="$DNSMASQ_DATA/dnsmasq.log"

# ── Helpers ──────────────────────────────────────────────────────────

die()  { echo "[!] $*" >&2; exit 1; }
info() { echo "[*] $*"; }
warn() { echo "[!] $*" >&2; }

require_root() {
    [[ $EUID -eq 0 ]] || die "This script must be run as root."
}

detect_upstream_iface() {
    HOSTIF=$(ip route show default | awk '/default/ {print $5; exit}')
    [[ -n "$HOSTIF" ]] || die "Cannot detect default network interface."
    [[ "$HOSTIF" =~ ^[A-Za-z0-9_.-]{1,15}$ && "$HOSTIF" != -* ]] ||
        die "Invalid upstream interface name: $HOSTIF"
    info "Upstream interface: $HOSTIF"
}

check_deps() {
    local missing=()
    command -v dnsmasq  >/dev/null 2>&1 || missing+=("dnsmasq")
    command -v radvd     >/dev/null 2>&1 || missing+=("radvd")
    if [[ ${#missing[@]} -gt 0 ]]; then
        die "Missing dependencies: ${missing[*]}.  Install with: sudo apt install ${missing[*]}"
    fi
}

ensure_state_dir() {
    [[ ! -L "$STATE_DIR" ]] || die "refusing symlinked state directory: $STATE_DIR"
    install -d -m 0700 -- "$STATE_DIR" || die "cannot create state directory: $STATE_DIR"
    [[ "$(stat -c '%u %a' -- "$STATE_DIR")" == "0 700" ]] ||
        die "state directory must be root-owned mode 0700: $STATE_DIR"
}

resolve_dnsmasq_user() {
    local user
    for user in dnsmasq nobody; do
        if id -u "$user" >/dev/null 2>&1; then
            printf '%s' "$user"
            return 0
        fi
    done
    return 0
}

pid_matches_pattern() {
    local pid="$1" pattern="$2" cmd
    [[ "$pid" =~ ^[0-9]+$ && -r "/proc/$pid/cmdline" ]] || return 1
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    [[ "$cmd" == *"$pattern"* ]]
}

stop_pid_file() {
    local pid_file="$1" pattern="$2" pid
    [[ -f "$pid_file" && ! -L "$pid_file" ]] || return 0
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    if pid_matches_pattern "$pid" "$pattern" && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
    fi
    rm -f -- "$pid_file"
}

# ── dnsmasq (DHCPv4 + DNS) ──────────────────────────────────────────

start_dnsmasq() {
    stop_dnsmasq
    ensure_state_dir
    local run_user
    run_user="$(resolve_dnsmasq_user)"
    rm -rf -- "$DNSMASQ_DATA"
    if [[ -n "$run_user" ]]; then
        install -d -m 0700 -o "$run_user" -g "$(id -gn "$run_user")" -- "$DNSMASQ_DATA" ||
            die "cannot create dnsmasq data dir: $DNSMASQ_DATA"
    else
        install -d -m 0700 -- "$DNSMASQ_DATA" || die "cannot create dnsmasq data dir: $DNSMASQ_DATA"
    fi
    rm -f -- "$DNSMASQ_PID"

    info "Starting dnsmasq (DHCPv4 on $TAP_IF)..."
    local -a dnsmasq_args=(
        --interface="$TAP_IF"
        --bind-interfaces
        --except-interface=lo
        --dhcp-range="$DHCP_RANGE"
        --dhcp-option=option:router,"$TAP_IP"
        --dhcp-option=option:dns-server,"$TAP_IP"
        --dhcp-option=option:domain-name,strat9.local
        --dhcp-leasefile="$DHCP_LEASE"
        --log-facility="$DNSMASQ_LOG"
        --no-daemon
    )
    if [[ -n "$run_user" ]]; then
        dnsmasq_args+=(--user="$run_user")
    fi
    nohup dnsmasq "${dnsmasq_args[@]}" >/dev/null 2>&1 &
    DNSMASQ_PID_ACTUAL=$!
    sleep 0.3
    if kill -0 "$DNSMASQ_PID_ACTUAL" 2>/dev/null; then
        printf '%s\n' "$DNSMASQ_PID_ACTUAL" > "$DNSMASQ_PID"
        info "dnsmasq running (PID $DNSMASQ_PID_ACTUAL)"
    else
        warn "dnsmasq failed to start; check $DNSMASQ_LOG"
    fi
}

stop_dnsmasq() {
    stop_pid_file "$DNSMASQ_PID" "--interface=$TAP_IF"
    pkill -f "dnsmasq.*--interface=$TAP_IF( |$)" 2>/dev/null || true
}

# ── radvd (IPv6 Router Advertisements => SLAAC) ──────────────────────

write_radvd_conf() {
    cat > "$RADVD_CONF" <<EOF
interface $TAP_IF {
    AdvSendAdvert on;
    MinRtrAdvInterval 3;
    MaxRtrAdvInterval 10;
    AdvManagedFlag off;
    AdvOtherConfigFlag off;
    prefix ${V6_PREFIX}/${V6_PREFIX_LEN} {
        AdvOnLink on;
        AdvAutonomous on;
        AdvRouterAddr on;
    };
    route ::/0 {
    };
};
EOF
    info "radvd config written to $RADVD_CONF"
}

start_radvd() {
    stop_radvd
    ensure_state_dir
    rm -f -- "$RADVD_PID"

    write_radvd_conf
    info "Starting radvd (IPv6 RA on $TAP_IF)..."
    radvd -n -C "$RADVD_CONF" -p "$RADVD_PID" &
    RADVD_PID_ACTUAL=$!
    sleep 0.3
    if kill -0 "$RADVD_PID_ACTUAL" 2>/dev/null; then
        printf '%s\n' "$RADVD_PID_ACTUAL" > "$RADVD_PID"
        info "radvd running (PID $RADVD_PID_ACTUAL)"
    else
        warn "radvd failed to start; IPv6 SLAAC will not work"
    fi
}

stop_radvd() {
    stop_pid_file "$RADVD_PID" "$RADVD_CONF"
    pkill -f "radvd.*$RADVD_CONF" 2>/dev/null || true
}

# ── Teardown ─────────────────────────────────────────────────────────

teardown() {
    require_root
    info "Tearing down TAP network..."

    stop_dnsmasq
    stop_radvd

    # Resolve the uplink explicitly: the old code left HOSTIF empty here, so
    # iptables -D silently failed and left NAT/FORWARD rules behind.
    if [[ -z "$HOSTIF" ]]; then
        HOSTIF="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
    fi
    if [[ -n "$HOSTIF" && "$HOSTIF" =~ ^[A-Za-z0-9_.-]{1,15}$ && "$HOSTIF" != -* ]]; then
        iptables -t nat -D POSTROUTING -s "$TAP_CIDR" -o "$HOSTIF" -j MASQUERADE 2>/dev/null || true
        iptables -D FORWARD -i "$TAP_IF" -o "$HOSTIF" -j ACCEPT 2>/dev/null || true
        iptables -D FORWARD -i "$HOSTIF" -o "$TAP_IF" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    else
        warn "could not determine uplink interface; iptables rules may need manual cleanup"
    fi

    sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1 || true

    ip link del "$TAP_IF" 2>/dev/null || true

    rm -rf -- "$DNSMASQ_DATA"
    rm -f -- "$RADVD_CONF" "$DNSMASQ_PID" "$RADVD_PID" "$DNSMASQ_LOG"
    rmdir -- "$STATE_DIR" 2>/dev/null || true

    info "Teardown complete."
}

# ── Setup ────────────────────────────────────────────────────────────

setup() {
    require_root
    detect_upstream_iface
    check_deps

    # ── TAP interface ──
    info "Ensuring /dev/net/tun is accessible..."
    if [[ -e /dev/net/tun ]]; then
        # Do not broaden permissions on an existing device node; administrators
        # can grant the invoking user group/ACL access explicitly.
        [[ -r /dev/net/tun && -w /dev/net/tun ]] ||
            warn "/dev/net/tun is not readable/writable by this shell; QEMU may fail to open it"
    else
        mkdir -p /dev/net
        mknod /dev/net/tun c 10 200
        chmod 0660 /dev/net/tun
        warn "created /dev/net/tun mode 0660; grant your user/group access if QEMU needs it"
    fi

    # Remove existing TAP if any (e.g. leftover from a previous run)
    ip link del "$TAP_IF" 2>/dev/null || true

    info "Creating TAP interface $TAP_IF..."
    ip tuntap add dev "$TAP_IF" mode tap user "${SUDO_USER:-$(id -un)}"

    info "Assigning IP $TAP_IP/$TAP_MASK to $TAP_IF..."
    ip addr flush dev "$TAP_IF" 2>/dev/null || true
    ip addr add "${TAP_IP}/${TAP_MASK}" dev "$TAP_IF"
    ip link set "$TAP_IF" up

    # ── IPv6 link-local on TAP ──
    # radvd needs a link-local address to send RAs.
    # The kernel auto-generates one; we just ensure IPv6 is up.
    sysctl -w "net.ipv6.conf.$TAP_IF.accept_ra=2" >/dev/null 2>&1 || true
    sysctl -w "net.ipv6.conf.$TAP_IF.forwarding=1" >/dev/null 2>&1 || true

    # ── Forwarding + NAT ──
    info "Enabling IP forwarding..."
    sysctl -w net.ipv4.ip_forward=1 >/dev/null
    sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true

    info "Setting up NAT (MASQUERADE)..."
    iptables -D FORWARD -i "$TAP_IF" -o "$HOSTIF" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -i "$HOSTIF" -o "$TAP_IF" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s "$TAP_CIDR" -o "$HOSTIF" -j MASQUERADE 2>/dev/null || true

    iptables -A FORWARD -i "$TAP_IF" -o "$HOSTIF" -j ACCEPT
    iptables -A FORWARD -i "$HOSTIF" -o "$TAP_IF" -m state --state RELATED,ESTABLISHED -j ACCEPT
    iptables -t nat -A POSTROUTING -s "$TAP_CIDR" -o "$HOSTIF" -j MASQUERADE

    # ── Services ──
    start_dnsmasq
    start_radvd

    echo ""
    echo "════════════════════════════════════════════════════════════"
    echo "  TAP network ready on $TAP_IF"
    echo "════════════════════════════════════════════════════════════"
    echo ""
    echo "  IPv4 (DHCP)  : 10.0.2.10-200 via dnsmasq"
    echo "  IPv6 (SLAAC) : fd00::/64 via radvd"
    echo "  Gateway       : $TAP_IP"
    echo "  DNS           : $TAP_IP"
    echo ""
    echo ""
    echo "  Inside the guest, DHCP and SLAAC are automatic."
    echo "  To check:  ip address show"
    echo "  To teardown: sudo $0 teardown"
    echo "════════════════════════════════════════════════════════════"
}

# ── Main ─────────────────────────────────────────────────────────────

case "${1:-setup}" in
    setup)   setup    ;;
    teardown) teardown ;;
    *)       echo "Usage: $0 [setup|teardown]"; exit 1 ;;
esac

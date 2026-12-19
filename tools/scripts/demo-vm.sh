#!/usr/bin/env bash
set -euo pipefail

# Server-side runner for the live demo: a QEMU guest (UEFI/OVMF) plus a
# websockify bridge that exposes its VNC framebuffer over WebSocket.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

IMAGE=""
VNC_PORT=5900
WS_PORT=6080
MEM=2G
SMP=2
CERT=""
KEY=""
DETACH=0
DRY_RUN=0

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
WEBSOCKIFY_CMD="${WEBSOCKIFY_CMD:-websockify}"
DEMO_VNC_PASSWORD="${DEMO_VNC_PASSWORD:-}"

usage() {
    cat <<'EOF'
Usage: tools/scripts/demo-vm.sh [options]

Run a Strat9 OS guest under QEMU and expose its VNC console through websockify.

Options:
  --image PATH      Guest image (default: build/strat9-os-uefi.iso, else newest build/*-uefi.img)
  --vnc-port PORT   Local VNC port, bound to 127.0.0.1 (default: 5900)
  --ws-port PORT    WebSocket port served by websockify (default: 6080)
  --mem SIZE        Guest RAM (default: 2G)
  --smp N           Guest vCPUs (default: 2)
  --cert PATH       TLS certificate for websockify
  --key PATH        TLS private key for websockify
  --detach          Start in the background and print pids
  --dry-run         Print the commands without executing them
  -h, --help        Show this help

Environment:
  QEMU_BIN          QEMU binary (default: qemu-system-x86_64)
  OVMF_CODE         OVMF code firmware (default: /usr/share/OVMF/OVMF_CODE_4M.fd)
  OVMF_VARS         OVMF variable template (default: /usr/share/OVMF/OVMF_VARS_4M.fd)
  WEBSOCKIFY_CMD    websockify command (default: websockify)
  DEMO_VNC_PASSWORD When set, the VNC server requires this password

Produces:
  build/demo/qemu.pid, build/demo/websockify.pid, build/demo/OVMF_VARS.fd
EOF
}

die() {
    echo "Error: $*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --image)
            [[ $# -ge 2 ]] || die "missing value for $1"
            IMAGE="$2"
            shift 2
            ;;
        --vnc-port)
            [[ $# -ge 2 ]] || die "missing value for $1"
            VNC_PORT="$2"
            shift 2
            ;;
        --ws-port)
            [[ $# -ge 2 ]] || die "missing value for $1"
            WS_PORT="$2"
            shift 2
            ;;
        --mem)
            [[ $# -ge 2 ]] || die "missing value for $1"
            MEM="$2"
            shift 2
            ;;
        --smp)
            [[ $# -ge 2 ]] || die "missing value for $1"
            SMP="$2"
            shift 2
            ;;
        --cert)
            [[ $# -ge 2 ]] || die "missing value for $1"
            CERT="$2"
            shift 2
            ;;
        --key)
            [[ $# -ge 2 ]] || die "missing value for $1"
            KEY="$2"
            shift 2
            ;;
        --detach)
            DETACH=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (see --help)"
            ;;
    esac
done

cd "${ROOT_DIR}"

if [[ -z "${IMAGE}" ]]; then
    if [[ -f build/strat9-os-uefi.iso ]]; then
        IMAGE="build/strat9-os-uefi.iso"
    else
        IMAGE="$(ls -t build/*-uefi.img 2>/dev/null | head -n 1 || true)"
        [[ -n "${IMAGE}" ]] || die "no build/strat9-os-uefi.iso or build/*-uefi.img; run 'cargo make iso-uefi-release' first"
    fi
fi

[[ -f "${IMAGE}" ]] || die "image not found: ${IMAGE}"
[[ -r "${OVMF_CODE}" ]] || die "OVMF code firmware not found: ${OVMF_CODE} (set OVMF_CODE)"
[[ -r "${OVMF_VARS}" ]] || die "OVMF variable template not found: ${OVMF_VARS} (set OVMF_VARS)"
command -v "${QEMU_BIN}" >/dev/null 2>&1 \
    || die "QEMU not found: ${QEMU_BIN} (install qemu-system-x86 or set QEMU_BIN)"

DEMO_DIR="build/demo"
VARS_COPY="${DEMO_DIR}/OVMF_VARS.fd"
MONITOR_SOCK="${DEMO_DIR}/monitor.sock"

QEMU_CMD=(
    "${QEMU_BIN}"
    -machine q35
    -cpu qemu64
    -smp "${SMP}"
    -m "${MEM}"
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}"
    -drive "if=pflash,format=raw,file=${VARS_COPY}"
)

case "${IMAGE}" in
    *.iso)
        QEMU_CMD+=(-cdrom "${IMAGE}")
        ;;
    *.img)
        QEMU_CMD+=(-drive "file=${IMAGE},format=raw,if=ide")
        ;;
    *)
        die "unsupported image type (expected .iso or .img): ${IMAGE}"
        ;;
esac

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    QEMU_CMD+=(-enable-kvm)
else
    QEMU_CMD+=(-accel tcg)
fi

VNC_ARGS="127.0.0.1:${VNC_PORT}"
if [[ -n "${DEMO_VNC_PASSWORD}" ]]; then
    VNC_ARGS+=",password=on"
    QEMU_CMD+=(-monitor "unix:${MONITOR_SOCK},server,nowait")
fi

QEMU_CMD+=(
    -device VGA
    -vnc "${VNC_ARGS}"
    -display none
    -no-reboot
    -pidfile "${DEMO_DIR}/qemu.pid"
)

read -r -a WS_BIN <<< "${WEBSOCKIFY_CMD}"
WS_CMD=("${WS_BIN[@]}" --web /dev/null)
[[ -n "${CERT}" ]] && WS_CMD+=(--cert "${CERT}")
[[ -n "${KEY}" ]] && WS_CMD+=(--key "${KEY}")
WS_CMD+=("127.0.0.1:${WS_PORT}" "127.0.0.1:${VNC_PORT}")

print_cmd() {
    local arg
    for arg in "$@"; do
        if [[ "${arg}" == *[[:space:]]* ]]; then
            printf "'%s' " "${arg}"
        else
            printf '%s ' "${arg}"
        fi
    done
    printf '\n'
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "==> QEMU:"
    print_cmd "${QEMU_CMD[@]}"
    echo "==> websockify:"
    print_cmd "${WS_CMD[@]}"
    if [[ -n "${DEMO_VNC_PASSWORD}" ]]; then
        echo "==> VNC password: applied via the QEMU monitor socket after startup"
    fi
    echo "==> WebSocket URL: wss://<your-host>:${WS_PORT}/websockify"
    exit 0
fi

if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    echo "Warning: /dev/kvm unavailable, falling back to TCG emulation (slow)" >&2
fi

command -v "${WS_BIN[0]}" >/dev/null 2>&1 \
    || die "websockify not found: ${WS_BIN[0]} (install websockify or set WEBSOCKIFY_CMD)"

mkdir -p "${DEMO_DIR}"
# Never mutate the packaged template: QEMU writes to its pflash var store.
cp -f "${OVMF_VARS}" "${VARS_COPY}"
rm -f "${MONITOR_SOCK}" "${DEMO_DIR}/qemu.pid" "${DEMO_DIR}/websockify.pid"

QEMU_PID=""
WS_PID=""

cleanup() {
    [[ -n "${WS_PID}" ]] && kill "${WS_PID}" 2>/dev/null || true
    [[ -n "${QEMU_PID}" ]] && kill "${QEMU_PID}" 2>/dev/null || true
    rm -f "${MONITOR_SOCK}"
}
trap cleanup EXIT INT TERM

"${QEMU_CMD[@]}" &
QEMU_PID=$!

if [[ -n "${DEMO_VNC_PASSWORD}" ]]; then
    # QEMU reads commands from the monitor socket; wait for it, then set the password.
    for _ in $(seq 1 50); do
        [[ -S "${MONITOR_SOCK}" ]] && break
        sleep 0.1
    done
    [[ -S "${MONITOR_SOCK}" ]] || die "QEMU monitor socket did not appear: ${MONITOR_SOCK}"
    python3 - "${MONITOR_SOCK}" "${DEMO_VNC_PASSWORD}" <<'PY'
import socket
import sys
import time

sock_path, password = sys.argv[1], sys.argv[2]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(sock_path)
    time.sleep(0.2)
    s.recv(4096)
    s.sendall(f"change vnc password {password}\n".encode())
    time.sleep(0.2)
PY
fi

"${WS_CMD[@]}" &
WS_PID=$!
echo "${WS_PID}" > "${DEMO_DIR}/websockify.pid"

echo "==> QEMU pid ${QEMU_PID} (VNC 127.0.0.1:${VNC_PORT}, image ${IMAGE})"
echo "==> websockify pid ${WS_PID} (ws 127.0.0.1:${WS_PORT})"
echo "==> Set DEMO_VNC_WSS=wss://<your-host>:${WS_PORT}/websockify"
[[ -n "${CERT}" ]] || echo "==> No TLS configured: terminate TLS in front of port ${WS_PORT} for a public wss:// endpoint"

if [[ "${DETACH}" -eq 1 ]]; then
    echo "==> Running in background (pids in ${DEMO_DIR}/)"
    trap - EXIT INT TERM
    exit 0
fi

wait "${QEMU_PID}"

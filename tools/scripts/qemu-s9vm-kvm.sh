#!/usr/bin/env bash
# Blocking s9vm QEMU gate: KVM + nested VT-x only, never software emulation.
# Usage: qemu-s9vm-kvm.sh [--iso PATH] [--timeout SECONDS]
#        [--pass-marker REGEX]... [--done-marker REGEX]
# Exit codes: 0 = all markers + controlled QEMU exit 0, 1 = failed/incomplete
# run, 2 = missing prerequisite. Logs are always kept under build/.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$ROOT" || exit 2

ISO="build/s9vm-test-uefi.iso"
TIMEOUT=180
QEMU="${QEMU:-qemu-system-x86_64}"
OVMF_CODE="${OVMF_CODE:-}"
OVMF_VARS="${OVMF_VARS:-}"
LOG="build/s9vm-kvm.log"
QEMU_LOG="build/s9vm-kvm.log.qemu"

READY_MARKER='\[s9vm\] ready \([0-9]+ CPU activated\)'
PASS_MARKERS=(
    '\[s9vm\] selftest PASS:'
    '\[s9vm\] consoletest PASS:'
    '\[s9vm\] nettest PASS:'
    '\[s9vm\] blktest PASS:'
    '\[s9vm\] irqtest PASS:'
    '\[s9vm\] loadertest PASS:'
    '\[s9vm\] acpitest PASS:'
    '\[s9vm\] guestostest PASS:'
    '\[s9vm\] smptest PASS:'
    '\[s9vm-vmm\] RESULT: PASS'
    '\[s9vm-vmm\] daemon selftest PASS'
)
FAIL_MARKER='\[s9vm\].* FAIL([[:space:]:]|$)'
VMM_NON_PASS_MARKER='\[s9vm-vmm\] RESULT: (FAIL|BLOCKED|SKIP)([[:space:](]|$)'
NO_VTX_MARKER='\[s9vm\] (VT-x absent|platform unusable|activation failed|ready on AMD-V)'
DONE_MARKER=""
PASS_MARKERS_CUSTOMIZED=0

usage_error() { echo "ERROR: $*" >&2; exit 2; }
environment_error() {
    echo "ERROR: $*" >&2
    echo "S9VM-KVM RESULT: ENVIRONMENT-FAIL ($*)" >> "$QEMU_LOG"
    exit 2
}

while (( $# )); do
    case "$1" in
        --iso|--timeout|--pass-marker|--done-marker)
            (( $# >= 2 )) && [[ -n "$2" ]] || usage_error "$1 requires a value"
            case "$1" in
                --iso) ISO="$2" ;;
                --timeout) TIMEOUT="$2" ;;
                --pass-marker)
                    if (( PASS_MARKERS_CUSTOMIZED == 0 )); then
                        PASS_MARKERS=()
                        PASS_MARKERS_CUSTOMIZED=1
                    fi
                    PASS_MARKERS+=("$2")
                    ;;
                --done-marker) DONE_MARKER="$2" ;;
            esac
            shift 2
            ;;
        -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
        *) usage_error "unknown option: $1" ;;
    esac
done
[[ "$TIMEOUT" =~ ^[1-9][0-9]{0,6}$ ]] || usage_error "timeout must be a positive integer"
case "${S9VM_REQUIRE_NESTED:-0}" in 0|1) ;; *) usage_error "S9VM_REQUIRE_NESTED must be 0 or 1" ;; esac

mkdir -p build || exit 2
: > "$LOG"
: > "$QEMU_LOG"
for tool in "$QEMU" grep sed mktemp cp rm sleep cat stat; do
    command -v "$tool" >/dev/null 2>&1 || environment_error "required tool '$tool' not found"
done
[[ -s "$ISO" ]] || environment_error "ISO missing or empty: $ISO (run cargo make s9vm-iso)"

# Opening the device checks effective access, not merely its presence or mode.
[[ -c /dev/kvm ]] || environment_error "/dev/kvm is missing; this gate never falls back to TCG"
[[ -r /dev/kvm && -w /dev/kvm ]] || environment_error "/dev/kvm is not readable and writable"
exec {KVM_FD}<>/dev/kvm || environment_error "cannot open /dev/kvm read/write"
exec {KVM_FD}>&-

grep -qE '^vendor_id[[:space:]]*:[[:space:]]*GenuineIntel$' /proc/cpuinfo ||
    environment_error "VT-x gate requires an Intel GenuineIntel host"
grep -qE '^flags[[:space:]]*:.*[[:space:]]vmx([[:space:]]|$)' /proc/cpuinfo ||
    environment_error "VT-x is not exposed in /proc/cpuinfo (vmx flag missing)"

if [[ "${S9VM_REQUIRE_NESTED:-0}" == 1 ]]; then
    NESTED_PARAM=/sys/module/kvm_intel/parameters/nested
    [[ -r "$NESTED_PARAM" ]] || environment_error "cannot verify nested VT-x: $NESTED_PARAM missing"
    nested="$(cat "$NESTED_PARAM")" || environment_error "cannot read $NESTED_PARAM"
    case "$nested" in Y|y|1) ;; *) environment_error "nested VT-x is disabled ($NESTED_PARAM=$nested)" ;; esac
fi

# Select a matching OVMF CODE/VARS pair; an explicit half-pair is an error.
if [[ -n "$OVMF_CODE" || -n "$OVMF_VARS" ]]; then
    [[ -n "$OVMF_CODE" && -n "$OVMF_VARS" ]] || environment_error "provide both OVMF_CODE and OVMF_VARS"
else
    for directory in /usr/share/OVMF /usr/share/edk2/x64 /usr/share/edk2-ovmf/x64 /usr/share/edk2/ovmf; do
        for suffix in _4M .4m ""; do
            code="$directory/OVMF_CODE$suffix.fd"
            vars="$directory/OVMF_VARS$suffix.fd"
            if [[ -r "$code" && -r "$vars" ]]; then
                OVMF_CODE="$code"; OVMF_VARS="$vars"; break 2
            fi
        done
    done
fi
[[ -r "$OVMF_CODE" && -r "$OVMF_VARS" ]] ||
    environment_error "provide a readable OVMF CODE/VARS pair (OVMF_CODE and OVMF_VARS)"

BUILD_DIR="$(cd build && pwd -P)" || environment_error "cannot resolve build directory"
RUN_DIR="$(mktemp -d "$BUILD_DIR/.qemu-s9vm-kvm.XXXXXXXX")" || environment_error "cannot create QEMU work directory"
SERIAL_LOG="$BUILD_DIR/s9vm-kvm.log"
CLEAN_LOG="$RUN_DIR/serial-clean.log"
QEMU_PID=""
MONITOR_FD=""
controlled=0
reason=""
qemu_status=0
LAST_LOG_SIZE=""
LOG_CHANGED=1

cleanup() {
    local status=$? resolved
    trap - EXIT
    if [[ -n "$QEMU_PID" ]]; then
        kill "$QEMU_PID" 2>/dev/null || true
        for _ in {1..20}; do
            kill -0 "$QEMU_PID" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    if [[ -n "$MONITOR_FD" ]]; then exec {MONITOR_FD}>&-; fi
    if [[ -d "$RUN_DIR" ]]; then
        resolved="$(cd "$RUN_DIR" && pwd -P)" || status=1
        if [[ "${resolved%/*}" == "$BUILD_DIR" && "${resolved##*/}" == .qemu-s9vm-kvm.* ]]; then
            rm -rf -- "$resolved" || status=1
        else
            echo "ERROR: refusing cleanup outside the QEMU work directory" >&2
            status=1
        fi
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap '' PIPE

refresh_log() {
    # Serial output may contain SGR colours inside a verdict token. Only
    # rewrite the cleaned copy when the serial log actually grew.
    local size
    size="$(stat -c%s "$SERIAL_LOG" 2>/dev/null)" || return 1
    if [[ "$size" == "$LAST_LOG_SIZE" && -f "$CLEAN_LOG" ]]; then
        LOG_CHANGED=0
        return 0
    fi
    sed -E $'s/\x1B\\[[0-9;]*[[:alpha:]]//g' "$SERIAL_LOG" > "$CLEAN_LOG" || return 1
    LAST_LOG_SIZE="$size"
    LOG_CHANGED=1
}
failure_seen() {
    grep -qE "$FAIL_MARKER|$VMM_NON_PASS_MARKER|$NO_VTX_MARKER" "$CLEAN_LOG"
}
all_markers_seen() {
    grep -qE "$READY_MARKER" "$CLEAN_LOG" || return 1
    for marker in "${PASS_MARKERS[@]}"; do
        grep -qE "$marker" "$CLEAN_LOG" || return 1
    done
}

: > "$SERIAL_LOG"
: > "$QEMU_LOG"
cp -- "$OVMF_VARS" "$RUN_DIR/OVMF_VARS.fd" || { echo "ERROR: cannot copy OVMF_VARS" >&2; exit 2; }
QEMU_ARGS=(
    -accel kvm
    -machine q35
    -cpu host,+vmx
    -smp 2
    -m 2G
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE//,/,,}"
    -drive "if=pflash,format=raw,file=${RUN_DIR//,/,,}/OVMF_VARS.fd"
    -cdrom "$ISO"
    -display none
    -serial "file:$SERIAL_LOG"
    -monitor stdio
    -no-reboot
    -no-shutdown
)

echo "==> Booting $ISO (KVM, -cpu host,+vmx, timeout=${TIMEOUT}s)"
# The private HMP pipe permits a controlled stop without a guest exit device.
exec {MONITOR_FD}> >(exec "$QEMU" "${QEMU_ARGS[@]}" > "$QEMU_LOG" 2>&1)
QEMU_PID=$!
deadline=$((SECONDS + TIMEOUT))
while kill -0 "$QEMU_PID" 2>/dev/null; do
    refresh_log || { reason="LOG-ERROR"; break; }
    if [[ "$LOG_CHANGED" == 1 ]]; then
        if [[ -n "$DONE_MARKER" ]]; then
            if grep -qE "$DONE_MARKER" "$CLEAN_LOG"; then
                if failure_seen; then reason="failure marker observed"; break; fi
                if printf 'quit\n' >&"$MONITOR_FD"; then controlled=1; else reason="MONITOR-ERROR"; fi
                break
            fi
        elif failure_seen; then
            reason="failure marker observed"; break
        elif all_markers_seen; then
            if printf 'quit\n' >&"$MONITOR_FD"; then controlled=1; else reason="MONITOR-ERROR"; fi
            break
        fi
    fi
    if (( SECONDS >= deadline )); then reason="TIMEOUT (${TIMEOUT}s)"; break; fi
    sleep 0.2
done

if [[ "$controlled" == 1 ]]; then
    deadline=$((SECONDS + 5))
    while kill -0 "$QEMU_PID" 2>/dev/null; do
        if (( SECONDS >= deadline )); then reason="STOP-TIMEOUT"; break; fi
        sleep 0.1
    done
fi
if ! kill -0 "$QEMU_PID" 2>/dev/null; then
    wait "$QEMU_PID"
    qemu_status=$?
    QEMU_PID=""
fi
refresh_log || reason="LOG-ERROR"
if (( qemu_status != 0 )); then
    reason="QEMU exited with status $qemu_status"
elif [[ -z "$reason" ]] && ! all_markers_seen; then
    reason="QEMU exited before all PASS markers"
fi

echo "==> Serial log: $LOG; QEMU diagnostics: $QEMU_LOG"
if [[ "$controlled" == 1 && "$qemu_status" == 0 && -z "$reason" ]] && all_markers_seen; then
    echo "S9VM-KVM RESULT: PASS"
    exit 0
fi
echo "S9VM-KVM RESULT: FAIL (${reason:-incomplete run})"
exit 1

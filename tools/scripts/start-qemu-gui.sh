#!/bin/bash
set -e

# Start QEMU in graphical mode (GTK).
# Mouse is configured as absolute pointer to avoid grab/capture.
# Usage: start-qemu-gui.sh [--foreground] [extra qemu args]

foreground=false
xhci=false
EXTRA_ARGS=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --foreground|-f)
            foreground=true; shift ;;
        --xhci|--usb)
            xhci=true; shift ;;
        --)
            shift; while [ "$#" -gt 0 ]; do EXTRA_ARGS+=("$1"); shift; done ;;
        *) EXTRA_ARGS+=("$1"); shift ;;
    esac
done

WORKDIR="${STRAT9_WORKDIR:-/workspace}"
ISO="$WORKDIR/build/strat9-os.iso"
IMG="$WORKDIR/qemu-stuff/disk.img"
LOG="$WORKDIR/build/qemu-gui.log"
PIDFILE="$WORKDIR/build/qemu-gui.pid"

cd "$WORKDIR"

if [ ! -f "$ISO" ]; then
    echo "ISO not found at $ISO, building image first..."
    bash /workspace/tools/scripts/container-build.sh image
fi
if [ ! -f "$IMG" ]; then
    echo "Disk image not found at $IMG, building image first..."
    bash /workspace/tools/scripts/container-build.sh image
fi

qemu_accel=tcg
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    qemu_accel=kvm
    echo "QEMU acceleration: KVM"
else
    echo "QEMU acceleration: TCG (/dev/kvm unavailable; expose KVM to the host/container for hardware acceleration)"
fi

QEMU_CMD=(qemu-system-x86_64
    -accel "$qemu_accel"
    -cdrom "$ISO"
    -drive "file=$IMG,format=raw,if=none,id=drv0"
    -device "virtio-blk-pci,drive=drv0"
    -machine q35
    -cpu qemu64
    -m 256M
    -display gtk,grab-on-hover=off,zoom-to-fit=on
    -no-reboot
    -no-shutdown
    -serial mon:stdio
    -debugcon "file:$WORKDIR/build/qemu-debugcon.log"
    -global isa-debugcon.iobase=0xe9
    -D "$LOG"
)

if [ "$xhci" = true ]; then
    QEMU_CMD+=(
        -device qemu-xhci
        -device usb-kbd
        -device usb-tablet
    )
fi

if [ ${#EXTRA_ARGS[@]} -gt 0 ]; then
    QEMU_CMD+=("${EXTRA_ARGS[@]}")
fi

echo "QEMU command: ${QEMU_CMD[*]}"

if [ "$foreground" = true ]; then
    exec "${QEMU_CMD[@]}"
else
    nohup "${QEMU_CMD[@]}" >/dev/null 2>&1 &
    echo $! > "$PIDFILE"
    echo "QEMU (GUI/GTK) started (detached) with PID $(cat $PIDFILE)"
    echo "Logs: $LOG"
fi

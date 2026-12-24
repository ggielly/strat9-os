#!/bin/bash

# =====================================================================
# Create strat9 Bootable Disk Image (LEGACY custom bootloader)
# =====================================================================

set -euo pipefail

echo ""
echo "=== Création de l'image disque ==="
echo ""

# Chemins
build_dir="build"
disk_img="$build_dir/strat9-os.img"
boot_bin="$build_dir/boot.bin"
kernel_elf="target/x86_64-unknown-none/release/kernel"

# Vérifier que les fichiers existent
if [ ! -f "$boot_bin" ]; then
    echo "Bootloader not found: $boot_bin"
    echo "Run 'cargo make assemble-bootloader' first."
    exit 1
fi

if [ ! -f "$kernel_elf" ]; then
    echo "Kernel not found: $kernel_elf"
    echo "Run 'cargo make kernel-release' first."
    exit 1
fi

mkdir -p -- "$build_dir"

# Copier le kernel dans build/
cp -- "$kernel_elf" "$build_dir/kernel.elf"

# Tailles et limites de la disposition (bootloader: secteurs 0..16)
boot_size=$(stat -c%s "$boot_bin")
kernel_size=$(stat -c%s "$kernel_elf")
boot_sectors=$(( (boot_size + 511) / 512 ))
kernel_offset=$((17 * 512))
boot_limit=$kernel_offset
disk_size=$((64 * 1024 * 1024))
if (( boot_size > boot_limit )); then
    echo "ERROR: bootloader is ${boot_size} bytes, exceeds the ${boot_limit}-byte area before the kernel" >&2
    exit 1
fi
if (( kernel_offset + kernel_size > disk_size )); then
    echo "ERROR: kernel (${kernel_size} bytes) does not fit in the 64 MiB disk image" >&2
    exit 1
fi

echo "  Composants :"
echo "    Bootloader : $boot_size bytes ($boot_sectors secteurs)"
echo "    Kernel     : $kernel_size bytes"
echo ""

# Construire l'image dans un fichier temporaire du même répertoire puis la
# publier atomiquement : un échec ne laisse pas d'image partielle.
scratch="$(mktemp "$build_dir/.strat9-image.XXXXXX")"
trap 'rm -f -- "$scratch"' EXIT
dd if=/dev/zero of="$scratch" bs=1M count=64 status=none 2>/dev/null

# Écrire le bootloader au début (blocs de 512 octets, dernier bloc partiel inclus)
dd if="$boot_bin" of="$scratch" bs=512 conv=notrunc status=none 2>/dev/null

# Écrire le kernel au secteur 17 (offset 8704) sans copie octet par octet
dd if="$kernel_elf" of="$scratch" bs=512 seek=17 conv=notrunc status=none 2>/dev/null
mv -fT -- "$scratch" "$disk_img"
trap - EXIT

echo "============================================"
echo "  Image disque bootable créée !"
echo "============================================"
echo ""
echo "  Fichier : $disk_img (64 MB)"
echo ""
echo "  Layout :"
echo "    - Secteur  0     : Bootloader stage1 (MBR)"
echo "    - Secteurs 1-16  : Bootloader stage2 (8KB)"
echo "    - Secteur  17+   : Kernel ELF ($kernel_size bytes)"
echo ""
echo "--------------------------------------------"
echo "  Lancer avec : cargo make run-gui"
echo "============================================"
echo ""

exit 0

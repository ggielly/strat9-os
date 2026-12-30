# OS test images

Downloaded test ISOs live here and are not versioned (`*.iso` is ignored).

## Alpine Linux virt 3.25.1 (x86_64)

- Source: <https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/alpine-virt-3.25.1-x86_64.iso>
- Size: 71,303,168 bytes
- SHA-256: `898a1dbca84095f8d154feb34c190d2e7d0c158057bf4013b41b666212d57352`
- Boots in BIOS (ISOLINUX) and UEFI (`EFI/BOOT/BOOTX64.EFI`), serial console on `ttyS0`.

Fetch and verify:

```bash
curl -LOf https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/alpine-virt-3.25.1-x86_64.iso
echo "898a1dbca84095f8d154feb34c190d2e7d0c158057bf4013b41b666212d57352  alpine-virt-3.25.1-x86_64.iso" | sha256sum -c -
```

Quick QEMU BIOS check:

```bash
qemu-system-x86_64 -m 512 -cdrom tools/iso/alpine-virt-3.25.1-x86_64.iso \
  -boot d -display none -serial stdio
```

For UEFI use a matching OVMF CODE/VARS pair (`-drive if=pflash,...`).

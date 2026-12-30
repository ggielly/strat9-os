#!/usr/bin/env python3
"""Build a FAT ESP image from a staged root with our selftest kernel.

Usage: python tools/kmod-selftest/make_esp.py <staged-root> <kernel.elf> <out.img>
"""
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools" / "scripts"))
from uefi_image_common import build_fat_image  # noqa: E402

src = pathlib.Path(sys.argv[1]).resolve()
kernel = pathlib.Path(sys.argv[2]).resolve()
out = pathlib.Path(sys.argv[3]).resolve()
root = out.parent / "kmod-selftest-root"
if root.exists():
    shutil.rmtree(root)
shutil.copytree(src, root)
shutil.copy2(kernel, root / "boot" / "kernel.elf")
size_mb = 64
image, _ = build_fat_image(root, size_mb * 1024 * 1024, hidden_sectors=0)
out.parent.mkdir(parents=True, exist_ok=True)
out.write_bytes(image)
print(f"wrote {out} ({len(image)} bytes) with kernel {kernel}")

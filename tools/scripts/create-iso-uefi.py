#!/usr/bin/env python3
"""Build and validate an El Torito UEFI ISO from the matching image's staging."""

import filecmp
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from uefi_image_common import (
    MIB,
    SCRIPT_DIR,
    build_fat_image,
    find_xorriso,
    validate_basename,
    validate_image,
    validate_payload,
)


def apparent_size(path):
    total = 0
    for root, directories, files in os.walk(path):
        total += 4096 * (len(directories) + len(files))
        for name in files:
            total += (Path(root) / name).stat().st_size
    return total


def main():
    build_dir = Path(os.environ.get("STRAT9_BUILD_DIR", "build"))
    basename = os.environ.get("STRAT9_IMAGE_BASENAME", "strat9-os")
    try:
        validate_basename(basename)
        build_dir.mkdir(parents=True, exist_ok=True)
        build_dir = build_dir.resolve()
        esp_src = build_dir / f"{basename}-uefi-root"
        iso_file = build_dir / f"{basename}-uefi.iso"
        if iso_file.is_dir():
            raise ValueError("ERROR: ISO destination is a directory")
        validate_payload(esp_src)

        payload_mb = max(1, (apparent_size(esp_src) + MIB - 1) // MIB)
        efiboot_mb = max(64, payload_mb + payload_mb // 16 + 16)
        xorriso = find_xorriso()

        work = Path(tempfile.mkdtemp(prefix=".uefi-work.", dir=build_dir))
        try:
            iso_staging = work / "iso-root"
            iso_staging.mkdir(parents=True)
            efiboot_img = iso_staging / "efiboot.img"
            fat_bytes, _ = build_fat_image(
                esp_src, efiboot_mb * MIB, hidden_sectors=0
            )
            efiboot_img.write_bytes(fat_bytes)
            validate_image("fat", efiboot_img)

            iso_tmp = work / "output.iso"
            subprocess.run(
                [
                    str(xorriso),
                    "-abort_on",
                    "FAILURE",
                    "-as",
                    "mkisofs",
                    "-R",
                    "-o",
                    "output.iso",
                    "--efi-boot",
                    "efiboot.img",
                    "-efi-boot-part",
                    "--efi-boot-image",
                    "--protective-msdos-label",
                    "iso-root",
                ],
                cwd=work,
                check=True,
            )
            if not iso_tmp.is_file() or iso_tmp.stat().st_size == 0:
                raise ValueError("ERROR: xorriso produced no ISO")

            report = subprocess.run(
                [
                    str(xorriso),
                    "-abort_on",
                    "FAILURE",
                    "-indev",
                    "output.iso",
                    "-report_el_torito",
                    "plain",
                ],
                cwd=work,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=True,
            )
            report_path = work / "el-torito.txt"
            report_path.write_text(
                report.stdout + report.stderr, encoding="utf-8"
            )
            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_DIR / "validate-uefi-iso-report.py"),
                    str(report_path),
                ],
                check=True,
            )
            extracted = work / "extracted-efiboot.img"
            subprocess.run(
                [
                    str(xorriso),
                    "-abort_on",
                    "FAILURE",
                    "-osirrox",
                    "on",
                    "-indev",
                    "output.iso",
                    "-extract",
                    "/efiboot.img",
                    "extracted-efiboot.img",
                ],
                cwd=work,
                check=True,
            )
            if not filecmp.cmp(efiboot_img, extracted, shallow=False):
                raise ValueError("ERROR: extracted efiboot.img differs from source")
            os.replace(iso_tmp, iso_file)
        finally:
            shutil.rmtree(work, ignore_errors=True)

        print(
            f"[OK] UEFI ISO created and validated: {iso_file} "
            f"({iso_file.stat().st_size} bytes)"
        )
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Build a GPT disk containing one 256 MiB FAT32 EFI System Partition."""

import os
from pathlib import Path
import shutil
import sys
import tempfile

from uefi_image_common import (
    MIB,
    SECTOR,
    SCRIPT_DIR,
    build_fat_image,
    build_gpt_disk,
    validate_basename,
    validate_image,
    validate_module_sources,
    validate_payload,
)

ESP_START = 2048
ESP_SECTORS = 256 * MIB // SECTOR
DISK_SECTORS = 512 * MIB // SECTOR


def main():
    build_dir = Path(os.environ.get("STRAT9_BUILD_DIR", "build"))
    basename = os.environ.get("STRAT9_IMAGE_BASENAME", "strat9-os")
    profile = os.environ.get("STRAT9_PROFILE", "debug")
    module_profile = os.environ.get("STRAT9_MODULE_PROFILE", "release")
    include_tests = os.environ.get("STRAT9_INCLUDE_TESTS", "0")
    manifest = os.environ.get("STRAT9_MODULE_MANIFEST", "tools/uefi-modules.manifest")
    module_target = Path(f"target/x86_64-unknown-none/{module_profile}")
    bootloader = Path(f"target/x86_64-unknown-uefi/{profile}/strat9-bootloader.efi")
    kernel = Path(f"target/x86_64-unknown-none/{profile}/kernel")
    silo_config = SCRIPT_DIR.parents[1] / "workspace/assets/boot/silo.toml"
    boot_config = Path(
        os.environ.get(
            "STRAT9_BOOT_CONFIG",
            str(SCRIPT_DIR.parents[1] / "workspace/assets/boot/strat9.cfg"),
        )
    )

    try:
        validate_basename(basename)
        if f"{profile}:{module_profile}" not in (
            "debug:debug",
            "debug:release",
            "release:debug",
            "release:release",
        ):
            raise ValueError("ERROR: profiles must be debug or release")
        if not bootloader.is_file() or bootloader.stat().st_size == 0:
            raise ValueError(f"ERROR: missing or empty loader/kernel for profile {profile}")
        if not kernel.is_file() or kernel.stat().st_size == 0:
            raise ValueError(f"ERROR: missing or empty loader/kernel for profile {profile}")
        names = validate_module_sources(module_target, manifest, include_tests)
        if not silo_config.is_file() or silo_config.stat().st_size == 0:
            raise ValueError(f"ERROR: missing or empty silo configuration: {silo_config}")

        build_dir.mkdir(parents=True, exist_ok=True)
        build_dir = build_dir.resolve()
        image_file = build_dir / f"{basename}-uefi.img"
        payload_dir = build_dir / f"{basename}-uefi-root"
        if image_file.is_dir() or payload_dir.is_symlink():
            raise ValueError("ERROR: invalid image/staging destination")

        work = Path(tempfile.mkdtemp(prefix=".uefi-work.", dir=build_dir))
        try:
            root = work / "payload"
            (root / "efi/boot").mkdir(parents=True)
            (root / "boot/initfs").mkdir(parents=True)
            shutil.copyfile(bootloader, root / "efi/boot/BOOTX64.EFI")
            shutil.copyfile(kernel, root / "boot/kernel.elf")
            shutil.copyfile(manifest, root / "modules.manifest")
            (root / "include-tests").write_text(f"{include_tests}\n", encoding="utf-8")
            for name in names:
                shutil.copyfile(module_target / name, root / "boot/initfs" / name)
                print(f"  [OK] Module: {name} ({module_target})")
            shutil.copyfile(silo_config, root / "boot/initfs/silo.toml")

            assets = SCRIPT_DIR.parents[1] / "workspace/assets"
            wifi_config = assets / "boot/wifi.toml"
            if wifi_config.is_file():
                shutil.copyfile(wifi_config, root / "boot/initfs/wifi.toml")
            firmware = assets / "firmware"
            if firmware.is_dir():
                for pattern in ("*.ucode", "*.bin"):
                    for source in sorted(firmware.glob(pattern)):
                        if source.is_file():
                            shutil.copyfile(
                                source, root / "boot/initfs" / source.name
                            )
            if boot_config.is_file() and boot_config.stat().st_size > 0:
                shutil.copyfile(boot_config, root / "boot/strat9.cfg")
            validate_payload(root)

            esp_bytes, _ = build_fat_image(
                root, ESP_SECTORS * SECTOR, hidden_sectors=ESP_START
            )
            disk_bytes = build_gpt_disk(
                esp_bytes, ESP_START, ESP_SECTORS, DISK_SECTORS
            )
            disk = work / "disk.img"
            disk.write_bytes(disk_bytes)
            validate_image(
                "disk",
                disk,
                "--esp-start",
                str(ESP_START),
                "--esp-sectors",
                str(ESP_SECTORS),
            )

            previous = None
            if payload_dir.exists():
                previous = work / "previous-payload"
                os.replace(payload_dir, previous)
            moved_payload = False
            try:
                os.replace(root, payload_dir)
                moved_payload = True
                os.replace(disk, image_file)
            except BaseException:
                if moved_payload and payload_dir.exists():
                    os.replace(payload_dir, work / "unpublished-payload")
                if previous is not None and previous.exists():
                    os.replace(previous, payload_dir)
                raise
        finally:
            shutil.rmtree(work, ignore_errors=True)

        print(
            f"[OK] UEFI image created and validated: {image_file} "
            f"({image_file.stat().st_size} bytes)"
        )
        print(
            f"     ESP: sectors {ESP_START}..{ESP_START + ESP_SECTORS - 1} "
            f"({ESP_SECTORS} sectors); modules: {len(names)}"
        )
        return 0
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Cross-platform helpers for the UEFI disk/ISO image producers."""

import importlib.util
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import uuid
import zlib

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
SECTOR = 512
MIB = 1024 * 1024
ESP_TYPE = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le


def load_make_esp_image():
    spec = importlib.util.spec_from_file_location(
        "make_esp_image", SCRIPT_DIR / "make-esp-image.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_basename(name):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", name):
        raise ValueError(f"ERROR: invalid STRAT9_IMAGE_BASENAME: {name}")


def parse_manifest(manifest, include_tests):
    if include_tests not in ("0", "1"):
        raise ValueError("ERROR: STRAT9_INCLUDE_TESTS must be 0 or 1")
    path = Path(manifest)
    if not path.is_file():
        raise ValueError(f"ERROR: module manifest not readable: {manifest}")
    names = []
    seen = set()
    has_init = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        fields = raw.split()
        if not fields or fields[0].startswith("#"):
            continue
        if len(fields) != 3 or fields[0] not in ("base", "test"):
            raise ValueError(f"ERROR: invalid module manifest entry: {raw.strip()}")
        group, name, _producer = fields
        if (
            len(name) > 63
            or not re.fullmatch(r"[a-zA-Z0-9._-]+", name)
            or name.endswith(".")
        ):
            raise ValueError(f"ERROR: invalid module manifest entry: {raw.strip()}")
        if group == "test" and include_tests == "0":
            continue
        key = name.casefold()
        if key in seen:
            raise ValueError(f"ERROR: duplicate module filename: {name}")
        seen.add(key)
        names.append(name)
        if name in ("init", "strate-init"):
            has_init = True
    if not has_init or len(names) > 64:
        raise ValueError(
            "ERROR: module manifest requires init/strate-init and at most 64 files"
        )
    return names


def validate_module_sources(target_dir, manifest, include_tests):
    names = parse_manifest(manifest, include_tests)
    for name in names:
        source = Path(target_dir) / name
        if not source.is_file() or source.stat().st_size == 0:
            raise ValueError(f"ERROR: required module missing or empty: {source}")
        with source.open("rb") as handle:
            magic = handle.read(6)
        if magic != b"\x7fELF\x02\x01":
            raise ValueError(
                f"ERROR: required module is not ELF64 little-endian: {source}"
            )
    return names


def validate_payload(root):
    root = Path(root)
    for relative in (
        "boot/initfs/silo.toml",
        "efi/boot/BOOTX64.EFI",
        "boot/kernel.elf",
    ):
        path = root / relative
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"ERROR: missing or empty payload file: {path}")
    include_tests = (root / "include-tests").read_text(encoding="utf-8").strip()
    return validate_module_sources(
        root / "boot/initfs", root / "modules.manifest", include_tests
    )


def _gpt_header(
    current_lba,
    alternate_lba,
    entries_lba,
    first_usable,
    last_usable,
    disk_guid,
    entries_crc,
):
    header = bytearray(SECTOR)
    header[0:8] = b"EFI PART"
    struct.pack_into("<I", header, 8, 0x00010000)
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<I", header, 20, 0)
    struct.pack_into("<Q", header, 24, current_lba)
    struct.pack_into("<Q", header, 32, alternate_lba)
    struct.pack_into("<Q", header, 40, first_usable)
    struct.pack_into("<Q", header, 48, last_usable)
    header[56:72] = disk_guid
    struct.pack_into("<Q", header, 72, entries_lba)
    struct.pack_into("<I", header, 80, 128)
    struct.pack_into("<I", header, 84, 128)
    struct.pack_into("<I", header, 88, entries_crc)
    struct.pack_into("<I", header, 16, zlib.crc32(header[:92]) & 0xFFFFFFFF)
    return header


def build_gpt_disk(esp_bytes, esp_start, esp_sectors, disk_sectors):
    if len(esp_bytes) != esp_sectors * SECTOR:
        raise ValueError("ESP size does not match requested sector count")
    if not (34 <= esp_start <= esp_start + esp_sectors - 1 < disk_sectors - 34):
        raise ValueError("ESP lies outside GPT usable range")
    disk = bytearray(disk_sectors * SECTOR)
    mbr = memoryview(disk)[:SECTOR]
    record = bytearray(16)
    record[0] = 0
    record[1:4] = b"\x00\x02\x00"
    record[4] = 0xEE
    record[5:8] = b"\xff\xff\xff"
    struct.pack_into("<I", record, 8, 1)
    struct.pack_into("<I", record, 12, min(disk_sectors - 1, 0xFFFFFFFF))
    mbr[446:462] = record
    mbr[510:512] = b"\x55\xaa"

    entries = bytearray(128 * 128)
    entries[0:16] = ESP_TYPE
    entries[16:32] = uuid.uuid4().bytes_le
    struct.pack_into("<Q", entries, 32, esp_start)
    struct.pack_into("<Q", entries, 40, esp_start + esp_sectors - 1)
    struct.pack_into("<Q", entries, 48, 0)
    name = "EFI System".encode("utf-16-le")
    entries[56 : 56 + len(name)] = name
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    first_usable = 34
    last_usable = disk_sectors - 34
    primary_entries_lba = 2
    backup_entries_lba = disk_sectors - 33
    disk_guid = uuid.uuid4().bytes
    primary = _gpt_header(
        1,
        disk_sectors - 1,
        primary_entries_lba,
        first_usable,
        last_usable,
        disk_guid,
        entries_crc,
    )
    backup = _gpt_header(
        disk_sectors - 1,
        1,
        backup_entries_lba,
        first_usable,
        last_usable,
        disk_guid,
        entries_crc,
    )
    disk[SECTOR : 2 * SECTOR] = primary
    disk[primary_entries_lba * SECTOR : primary_entries_lba * SECTOR + len(entries)] = entries
    disk[backup_entries_lba * SECTOR : backup_entries_lba * SECTOR + len(entries)] = entries
    disk[(disk_sectors - 1) * SECTOR : disk_sectors * SECTOR] = backup
    disk[esp_start * SECTOR : esp_start * SECTOR + len(esp_bytes)] = esp_bytes
    return disk


def build_fat_image(source, total_bytes, hidden_sectors=0):
    esp = load_make_esp_image()
    esp.validate_source_tree(source)
    image = esp.Fat32Image(
        total_bytes,
        part_start_lba=0,
        hidden_sectors=hidden_sectors,
        sectors_per_cluster=1,
    )
    return image.build(source), image


def validate_image(kind, path, *extra):
    subprocess.run(
        [sys.executable, str(SCRIPT_DIR / "validate-uefi-image.py"), kind, str(path), *extra],
        check=True,
    )


def find_xorriso():
    env = os.environ.get("XORRISO")
    if env and Path(env).is_file():
        return Path(env)
    found = shutil.which("xorriso")
    if found:
        return Path(found)
    bundled = REPO_ROOT / "tools" / "xorriso-win32.2026-02-25" / "xorriso.exe"
    if bundled.is_file():
        return bundled
    raise ValueError("ERROR: required tool 'xorriso' not found")

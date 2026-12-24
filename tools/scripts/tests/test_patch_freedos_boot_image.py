#!/usr/bin/env python3
"""Regression tests for the FAT12 FreeDOS boot image patcher bounds checks."""
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts/patch-freedos-boot-image.py"


def load_module():
    spec = importlib.util.spec_from_file_location("patch_freedos", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PATCH = load_module()


def set_fat12(image, cluster, value):
    offset = 512 + cluster + cluster // 2
    word = struct.unpack_from("<H", image, offset)[0]
    if cluster & 1:
        word = (word & 0x000F) | ((value & 0x0FFF) << 4)
    else:
        word = (word & 0xF000) | (value & 0x0FFF)
    struct.pack_into("<H", image, offset, word)


def make_image(fdconfig=b"@echo off\r\nSHELL=\\FREEDOS\\BIN\\COMMAND.COM\r\n"):
    image = bytearray(64 * 512)
    struct.pack_into("<H", image, 0x0B, 512)  # bytes per sector
    image[0x0D] = 1  # sectors per cluster
    struct.pack_into("<H", image, 0x0E, 1)  # reserved sectors
    image[0x10] = 2  # FAT count
    struct.pack_into("<H", image, 0x11, 16)  # root entries
    struct.pack_into("<H", image, 0x16, 1)  # FAT size
    image[0x1FE:0x200] = b"\x55\xaa"
    for cluster, payload in ((2, fdconfig), (3, b"@ECHO OFF\r\n")):
        set_fat12(image, cluster, 0xFFF)
        offset = 2048 + (cluster - 2) * 512
        image[offset:offset + len(payload)] = payload

    def root_entry(index, name, cluster, size):
        offset = 1536 + index * 32
        image[offset:offset + 11] = name.ljust(11, b" ")
        image[offset + 11] = 0x20
        struct.pack_into("<H", image, offset + 26, cluster)
        struct.pack_into("<I", image, offset + 28, size)

    root_entry(0, b"FDCONFIGSYS", 2, len(fdconfig))
    root_entry(1, b"FDAUTO  BAT", 3, 11)
    return image


class PatchFreedosTests(unittest.TestCase):
    def test_read_bpb_and_patch_fdconfig_on_minimal_fat12(self):
        image = make_image()
        bpb = PATCH.read_bpb(image)
        entry = PATCH.find_entry(image, bpb, *PATCH.short_name("FDCONFIG.SYS"))
        self.assertEqual(PATCH.read_file(image, entry, bpb),
                         b"@echo off\r\nSHELL=\\FREEDOS\\BIN\\COMMAND.COM\r\n")

        self.assertTrue(PATCH.patch_fdconfig(image, bpb))
        self.assertEqual(PATCH.read_file(image, entry, bpb),
                         b"SHELL=\\FREEDOS\\BIN\\COMMAND.COM\r\n")
        self.assertFalse(PATCH.patch_fdconfig(image, bpb))

    def test_malformed_images_raise_instead_of_extending_or_crashing(self):
        for data in (b"", b"\x00" * 511, b"\x00" * 1024):
            with self.subTest(size=len(data)):
                with self.assertRaises(ValueError):
                    PATCH.read_bpb(data)

        image = make_image()
        bpb = PATCH.read_bpb(image)
        missing = PATCH.find_entry(image, bpb, *PATCH.short_name("FDAUTO.BAT"))
        with self.assertRaises(ValueError):
            PATCH.write_file(image, missing, b"x" * 1000, bpb)
        with self.assertRaises(ValueError):
            PATCH.write_file(image, len(image) - 10, b"x", bpb)

    def test_cli_rejects_tiny_file_without_modifying_it(self):
        with tempfile.TemporaryDirectory(prefix="freedos-patch-") as directory:
            path = Path(directory) / "tiny.img"
            path.write_bytes(b"tiny")
            result = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(path)],
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("error:", result.stderr)
            self.assertEqual(path.read_bytes(), b"tiny")
            self.assertEqual(list(Path(directory).iterdir()), [path])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for add_pvh_notes.py ELF note injection."""
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools/scripts/add_pvh_notes.py"
PHDR_FMT = "<IIQQQQQQ"


def load_module():
    spec = importlib.util.spec_from_file_location("add_pvh_notes", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PVH = load_module()


def make_elf(include_pt_phdr=True, pad_value=0):
    data = bytearray(0x240)
    data[0:4] = b"\x7fELF"
    data[4] = 2  # ELFCLASS64
    data[5] = 1  # little endian
    data[6] = 1  # current
    struct.pack_into("<HHI", data, 16, 2, 62, 1)  # ET_EXEC, x86_64
    struct.pack_into("<Q", data, 0x18, 0x100000)  # e_entry
    struct.pack_into("<Q", data, 0x20, 64)  # e_phoff
    struct.pack_into("<H", data, 0x36, 56)  # e_phentsize
    phnum = 2 if include_pt_phdr else 1
    struct.pack_into("<H", data, 0x38, phnum)
    offset = 64
    if include_pt_phdr:
        struct.pack_into(PHDR_FMT, data, offset, 6, 4, 64, 0x400000, 0x400000, 112, 112, 8)
        offset += 56
    struct.pack_into(PHDR_FMT, data, offset, 1, 5, 0x200, 0x100000, 0x100000, 0x20, 0x20, 0x1000)
    data[0x200:0x220] = b"PAYLOAD-CONTENT-MUST-STAY-OK"
    table_end = 64 + phnum * 56
    for i in range(table_end, 0x200):
        data[i] = pad_value
    return data


class AddPvhNotesTests(unittest.TestCase):
    def test_phdr_is_appended_in_padding_without_shifting_load_offsets(self):
        original = bytes(make_elf(include_pt_phdr=True))
        patched = PVH.patch_elf(original)
        self.assertGreater(len(patched), len(original))
        self.assertEqual(patched[0x200:0x220], original[0x200:0x220])
        self.assertEqual(struct.unpack_from("<H", patched, 0x38)[0], 3)

        # Existing PT_PHDR grows to cover the new header; the new PT_NOTE is
        # written at the old table end, not inserted with a file-wide shift.
        phdr0 = struct.unpack_from(PHDR_FMT, patched, 64)
        self.assertEqual(phdr0[0], 6)
        self.assertEqual((phdr0[5], phdr0[6]), (168, 168))
        new = struct.unpack_from(PHDR_FMT, patched, 64 + 2 * 56)
        self.assertEqual(new[0], 4)
        note_offset = new[2]
        note_size = new[5]
        self.assertEqual(note_offset, len(original))
        self.assertEqual(note_size, len(patched) - len(original))
        self.assertEqual(new[3], 0x100000 + 0x1000000)
        self.assertIn(b"Xen\x00", patched[note_offset:note_offset + note_size])

    def test_missing_pt_phdr_still_patches_without_shifting(self):
        original = bytes(make_elf(include_pt_phdr=False))
        patched = PVH.patch_elf(original)
        self.assertEqual(patched[0x200:0x220], original[0x200:0x220])
        self.assertEqual(struct.unpack_from("<H", patched, 0x38)[0], 2)
        new = struct.unpack_from(PHDR_FMT, patched, 64 + 56)
        self.assertEqual(new[0], 4)
        self.assertEqual(new[2], len(original))

    def test_rejects_malformed_or_overlapping_files_without_modifying_them(self):
        bad_inputs = [
            b"",
            b"not an elf" * 20,
            bytes(make_elf()[:80]),
            bytes(make_elf().replace(b"\x7fELF", b"\x7fELG")),
            bytes(make_elf(pad_value=0x41)),
        ]
        no_load = bytearray(make_elf(include_pt_phdr=False))
        struct.pack_into(PHDR_FMT, no_load, 64, 4, 0, 0, 0, 0, 0, 0, 4)
        bad_inputs.append(bytes(no_load))

        for index, data in enumerate(bad_inputs):
            with self.subTest(index=index):
                with self.assertRaises((ValueError, struct.error)):
                    PVH.patch_elf(data)

    def test_cli_is_atomic_and_preserves_permissions(self):
        with tempfile.TemporaryDirectory(prefix="add-pvh-") as directory:
            path = Path(directory) / "kernel.elf"
            path.write_bytes(bytes(make_elf()))
            path.chmod(0o640)
            result = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(path)],
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            self.assertEqual(struct.unpack_from("<H", path.read_bytes(), 0x38)[0], 3)
            self.assertEqual(list(Path(directory).iterdir()), [path])

            original = path.read_bytes()
            result = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(Path(directory) / "missing.elf")],
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("error:", result.stderr)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(Path(directory).iterdir()), [path])


if __name__ == "__main__":
    unittest.main()

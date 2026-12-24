#!/usr/bin/env python3
"""Regression tests for make-esp-image.py input validation."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools/scripts/make-esp-image.py"


def load_module():
    spec = importlib.util.spec_from_file_location("make_esp_image", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ESP = load_module()


class MakeEspImageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="make-esp-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, args)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_image_size_must_describe_fat32_and_be_bounded(self):
        image = object.__new__(ESP.Fat32Image)
        image.part_sectors = (64 * 1024 * 1024 // ESP.SECTOR) - ESP.PART_START_LBA
        with self.assertRaisesRegex(ValueError, "too small for FAT32"):
            image._layout()
        with self.assertRaisesRegex(ValueError, "too small for a FAT32"):
            ESP.Fat32Image(1024)
        with self.assertRaises(ValueError):
            ESP.Fat32Image(1000)  # not a sector multiple

        output = self.root / "out.img"
        result = self.run_cli("--source", self.source, "--output", output, "--size-mb", "1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("too small", result.stderr)
        self.assertFalse(output.exists())

        result = self.run_cli("--source", self.source, "--output", output,
                              "--size-mb", str(ESP.MAX_SIZE_MB + 1))
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid --size-mb", result.stderr)
        self.assertFalse(output.exists())

    def test_symlinks_special_files_and_case_duplicates_are_rejected(self):
        outside = self.root / "secret"
        outside.write_bytes(b"host secret")
        link = self.source / "leak.txt"
        link.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink not allowed"):
            ESP.validate_source_tree(self.source)
        output = self.root / "out.img"
        result = self.run_cli("--source", self.source, "--output", output)
        self.assertEqual(result.returncode, 1)
        self.assertIn("symlink not allowed", result.stderr)
        self.assertFalse(output.exists())
        link.unlink()

        fifo = self.source / "pipe"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, "unsupported file type"):
            ESP.validate_source_tree(self.source)
        fifo.unlink()

        (self.source / "Name.txt").write_text("a", encoding="utf-8")
        (self.source / "name.txt").write_text("b", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate case-insensitive"):
            ESP.validate_source_tree(self.source)

    def test_names_and_short_aliases_are_safe_ascii(self):
        for name in ("", ".", "..", "a/b", "a\\b", "a\x00b", "\ud800x", "x" * 256):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    ESP.validate_entry_name(name)

        self.assertFalse(ESP.is_plain_83("café.TXT"))
        used = set()
        short = ESP.make_short("café.TXT", used)
        self.assertEqual(len(short), 11)
        short.encode("ascii")
        reserved = {ESP.natural_short("FOO~1.TXT")}
        generated = ESP.make_short("long file name.txt", reserved)
        self.assertNotEqual(generated, ESP.natural_short("FOO~1.TXT"))


if __name__ == "__main__":
    unittest.main()

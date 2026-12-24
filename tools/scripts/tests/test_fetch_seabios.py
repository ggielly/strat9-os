#!/usr/bin/env python3
"""Regression tests for fetch-seabios.py download bounds and atomic writes."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools/scripts/fetch-seabios.py"


def load_module():
    spec = importlib.util.spec_from_file_location("fetch_seabios", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FETCH = load_module()


class FakeResponse:
    def __init__(self, data, url):
        self.data = data
        self.url = url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def geturl(self):
        return self.url

    def read(self, limit=-1):
        return self.data if limit < 0 else self.data[:limit]


class FetchSeabiosTests(unittest.TestCase):
    def test_download_requires_https_after_redirects_and_is_bounded(self):
        with mock.patch.object(FETCH.urllib.request, "urlopen",
                               return_value=FakeResponse(b"abc", "https://example.test/a")):
            self.assertEqual(FETCH.download("https://example.test/a", max_bytes=3), b"abc")
        with mock.patch.object(FETCH.urllib.request, "urlopen",
                               return_value=FakeResponse(b"abc", "http://example.test/a")):
            with self.assertRaisesRegex(ValueError, "non-HTTPS"):
                FETCH.download("https://example.test/a")
        with mock.patch.object(FETCH.urllib.request, "urlopen",
                               return_value=FakeResponse(b"abcd", "https://example.test/a")):
            with self.assertRaisesRegex(ValueError, "exceeds"):
                FETCH.download("https://example.test/a", max_bytes=3)

    def test_write_if_needed_is_atomic_and_cleans_temp_files(self):
        with tempfile.TemporaryDirectory(prefix="seabios-") as directory:
            path = Path(directory) / "bios.bin"
            FETCH.write_if_needed(str(path), b"new")
            self.assertEqual(path.read_bytes(), b"new")
            self.assertEqual(list(Path(directory).iterdir()), [path])
            self.assertEqual(FETCH.sha256(b"new"), FETCH.sha256(path.read_bytes()))


if __name__ == "__main__":
    unittest.main()

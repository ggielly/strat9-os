#!/usr/bin/env python3
"""Regression tests for the docs dead-link checker."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools/scripts/check-links.py"


def load_module():
    spec = importlib.util.spec_from_file_location("check-links", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECK = load_module()


class CheckLinksTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="check-links-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.site = self.base / "site"
        (self.site / "sub").mkdir(parents=True)
        (self.base / "outside.html").write_text("<p>outside</p>", encoding="utf-8")
        (self.site / "my file.html").write_text("<p>space</p>", encoding="utf-8")
        (self.site / "sub/page.html").write_text(
            '<p id="target">page</p><a name="legacy">legacy</a>', encoding="utf-8"
        )
        (self.site / "index.html").write_text(
            "\n".join([
                '<a href="sub/page.html#target">target</a>',
                '<a href="sub/page.html?x=1#target">query + target</a>',
                '<a href="/sub/page.html#target">site root absolute</a>',
                '<a href="my%20file.html">encoded space</a>',
                '<a href="#local">local id</a>',
                '<a href="#legacy">local name anchor</a>',
                '<a href="sub/page.html#legacy">remote name anchor</a>',
                '<a href="?q=1">query only</a>',
                '<a href="sub/page.html#missing">missing fragment</a>',
                '<a href="../outside.html">outside site</a>',
                '<a href="https://example.invalid/x">external ignored</a>',
                '<a href="mailto:test@example.invalid">mail ignored</a>',
                '<span id="local">local target</span>',
                '<a name="legacy">local name target</a>',
            ]),
            encoding="utf-8",
        )

    def test_internal_links_use_site_root_and_reject_escape(self):
        errors = CHECK.check_internal_links(self.site)
        self.assertEqual(len(errors), 2, "\n".join(errors))
        self.assertTrue(any("#missing" in item for item in errors), errors)
        self.assertTrue(any("outside site" in item for item in errors), errors)
        self.assertFalse(any("site root absolute" in item for item in errors), errors)
        self.assertFalse(any("encoded" in item for item in errors), errors)
        self.assertFalse(any("local name anchor" in item for item in errors), errors)
        self.assertFalse(any("my%20" in item for item in errors), errors)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for scripts/update_changelog.py in a temporary git repository."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "update_changelog.py"


def git(repo, *args):
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


class UpdateChangelogTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="update-changelog-")
        self.repo = Path(self._tmp.name)
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.email", "test@example.com")
        git(self.repo, "config", "user.name", "Test User")
        (self.repo / "file.txt").write_text("one\n", encoding="utf-8")
        git(self.repo, "add", "file.txt")
        git(self.repo, "commit", "-q", "-m", "Initial commit")
        git(self.repo, "tag", "v0.1.0")
        (self.repo / "file.txt").write_text("two\n", encoding="utf-8")
        git(self.repo, "commit", "-q", "-am", "Second commit")

    def tearDown(self):
        self._tmp.cleanup()

    def run_script(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(self.repo), *args],
            capture_output=True,
            text=True,
        )

    def test_generates_from_scratch(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        changelog = (self.repo / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(changelog.startswith("# Changelog\n\n<!-- AUTO-CHANGELOG:START -->\n"))
        self.assertIn("- **Total commits:** `2`", changelog)
        self.assertIn("- **Latest tag:** `v0.1.0`", changelog)
        self.assertIn("Second commit", changelog)
        self.assertIn("Initial commit", changelog)
        self.assertTrue(changelog.rstrip().endswith("<!-- AUTO-CHANGELOG:END -->"))

    def test_replaces_block_and_preserves_surrounding_text(self):
        changelog_path = self.repo / "CHANGELOG.md"
        changelog_path.write_text(
            "# Custom title\n\nIntro kept.\n\n"
            "<!-- AUTO-CHANGELOG:START -->\nold content\n<!-- AUTO-CHANGELOG:END -->\n\n"
            "Footer kept.\n",
            encoding="utf-8",
        )
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        text = changelog_path.read_text(encoding="utf-8")
        self.assertIn("# Custom title\n\nIntro kept.\n\n", text)
        self.assertIn("\n\nFooter kept.\n", text)
        self.assertNotIn("old content", text)
        self.assertIn("Second commit", text)
        self.assertEqual(text.count("<!-- AUTO-CHANGELOG:START -->"), 1)
        self.assertEqual(text.count("<!-- AUTO-CHANGELOG:END -->"), 1)

    def test_missing_markers_fails(self):
        changelog_path = self.repo / "CHANGELOG.md"
        original = "# Handwritten changelog\n\nNo markers here.\n"
        changelog_path.write_text(original, encoding="utf-8")
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AUTO-CHANGELOG:START", result.stderr)
        self.assertEqual(changelog_path.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for scripts/release.py: validation, assets, and dry-run plan."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts/release.py"


def load_module():
    spec = importlib.util.spec_from_file_location("release", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RELEASE = load_module()


class ReleaseTests(unittest.TestCase):
    def test_tag_validation(self):
        for tag in ("v1.0.0", "build-abc123", "2026.01.01_rc1"):
            RELEASE.validate_tag(tag)
        for tag in ("", "-bad", "--upload-pack=x", "v1/2", "has space", "a;b"):
            with self.subTest(tag=tag):
                with self.assertRaises(RELEASE.ReleaseError):
                    RELEASE.validate_tag(tag)

    def test_asset_resolution_defaults_and_validation(self):
        with tempfile.TemporaryDirectory(prefix="release-assets-") as directory:
            root = Path(directory)
            build = root / "build"
            build.mkdir()
            (build / "strat9-os-uefi.iso").write_bytes(b"iso")
            (build / "strat9-os-uefi.img").write_bytes(b"img")

            resolved = RELEASE.resolve_assets(root, RELEASE.DEFAULT_ASSETS)
            self.assertEqual(
                resolved,
                [
                    (build / "strat9-os-uefi.iso").resolve(),
                    (build / "strat9-os-uefi.img").resolve(),
                ],
            )

            (build / "strat9-os-uefi.img").write_bytes(b"")
            with self.assertRaisesRegex(RELEASE.ReleaseError, "empty"):
                RELEASE.resolve_assets(root, RELEASE.DEFAULT_ASSETS)

            (build / "strat9-os-uefi.img").unlink()
            with self.assertRaisesRegex(RELEASE.ReleaseError, "not found"):
                RELEASE.resolve_assets(root, RELEASE.DEFAULT_ASSETS)

    def test_dry_run_plan_in_temporary_git_repo(self):
        with tempfile.TemporaryDirectory(prefix="release-repo-") as directory:
            root = Path(directory)
            self._git(root, "init")
            self._git(root, "checkout", "-b", "main")
            self._git(root, "config", "user.email", "test@example.test")
            self._git(root, "config", "user.name", "Test")
            build = root / "build"
            build.mkdir()
            (build / "strat9-os-uefi.iso").write_bytes(b"iso")
            (build / "strat9-os-uefi.img").write_bytes(b"img")
            self._git(root, "add", ".")
            self._git(root, "commit", "-m", "initial")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = RELEASE.main(
                    ["--tag", "v0.1.0", "--dry-run"], root=root
                )

            self.assertEqual(code, 0, stderr.getvalue())
            output = stdout.getvalue()
            self.assertIn("git tag -a v0.1.0", output)
            self.assertIn("git push origin refs/tags/v0.1.0", output)
            self.assertIn("https://github.com/ggielly/strat9-os.git", output)
            self.assertIn("glab release create v0.1.0", output)
            self.assertIn("gh release create v0.1.0", output)
            self.assertIn("--notes-file", output)
            self.assertIn("build/strat9-os-uefi.iso", output)
            self.assertIn("build/strat9-os-uefi.img", output)

            tags = self._git(root, "tag").stdout.strip()
            self.assertEqual(tags, "")

    def _git(self, root, *args):
        return subprocess.run(
            ["git", *args],
            cwd=root,
            text=True,
            capture_output=True,
            check=True,
        )


if __name__ == "__main__":
    unittest.main()

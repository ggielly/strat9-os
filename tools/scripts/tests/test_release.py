#!/usr/bin/env python3
"""Tests for scripts/release.py: validation, assets, packaging, and dry-run."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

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

    def test_workspace_version_and_derived_tag(self):
        with tempfile.TemporaryDirectory(prefix="release-version-") as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text(
                '[workspace.package]\nversion = "1.2.3"\n', encoding="utf-8"
            )
            version = RELEASE.workspace_version(root)
            self.assertEqual(version, "1.2.3")
            self.assertEqual(RELEASE.derive_tag(root, version, 42), "1.2.3-42")

    def test_auto_packaging_names_content_and_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="release-package-") as directory:
            root = Path(directory)
            build = root / "build"
            build.mkdir()
            iso = (build / "strat9-os-uefi.iso").resolve()
            img = (build / "strat9-os-uefi.img").resolve()
            iso.write_bytes(b"iso-bytes")
            img.write_bytes(b"img-bytes")
            existing_zip = (build / "custom.zip").resolve()
            existing_zip.write_bytes(b"zip")

            packaged, created, raw = RELEASE.package_assets(
                root, [iso, img, existing_zip], "0.1.0", 1559
            )
            self.assertEqual(
                packaged,
                [
                    (build / "strat9-os-0.1.0-1559-iso.zip").resolve(),
                    (build / "strat9-os-0.1.0-1559-img.zip").resolve(),
                    existing_zip,
                ],
            )
            self.assertEqual(
                created,
                [
                    (build / "strat9-os-0.1.0-1559-iso.zip").resolve(),
                    (build / "strat9-os-0.1.0-1559-img.zip").resolve(),
                ],
            )
            self.assertEqual(raw, [iso, img])
            with zipfile.ZipFile(packaged[0]) as archive:
                self.assertEqual(
                    archive.namelist(), ["strat9-os-0.1.0-1559.iso"]
                )
                self.assertEqual(
                    archive.read("strat9-os-0.1.0-1559.iso"), b"iso-bytes"
                )

            RELEASE.cleanup_assets(root, created, raw)
            self.assertFalse(packaged[0].exists())
            self.assertFalse(packaged[1].exists())
            self.assertFalse(iso.exists())
            self.assertFalse(img.exists())
            self.assertTrue(existing_zip.exists())

    def test_dry_run_plan_in_temporary_git_repo(self):
        with tempfile.TemporaryDirectory(prefix="release-repo-") as directory:
            root = Path(directory)
            self._git(root, "init")
            self._git(root, "checkout", "-b", "main")
            self._git(root, "config", "user.email", "test@example.test")
            self._git(root, "config", "user.name", "Test")
            (root / "Cargo.toml").write_text(
                '[workspace.package]\nversion = "0.1.0"\n', encoding="utf-8"
            )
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
            self.assertIn("gh release create v0.1.0", output)
            self.assertIn("--notes-file", output)
            self.assertIn("glab api", output)
            self.assertIn("projects/:id/releases", output)
            self.assertIn("https://github.com/ggielly/strat9-os/releases/download/v0.1.0/strat9-os-0.1.0-1-iso.zip", output)
            self.assertIn("build/strat9-os-uefi.iso", output)
            self.assertIn("build/strat9-os-uefi.img", output)
            # Dry-run must not create zips.
            self.assertFalse((build / "strat9-os-0.1.0-1-iso.zip").exists())

            tags = self._git(root, "tag").stdout.strip()
            self.assertEqual(tags, "")

    def test_dry_run_derives_tag_and_title(self):
        with tempfile.TemporaryDirectory(prefix="release-repo-") as directory:
            root = Path(directory)
            self._git(root, "init")
            self._git(root, "checkout", "-b", "main")
            self._git(root, "config", "user.email", "test@example.test")
            self._git(root, "config", "user.name", "Test")
            (root / "Cargo.toml").write_text(
                '[workspace.package]\nversion = "0.1.0"\n', encoding="utf-8"
            )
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
                    ["--dry-run", "--allow-dirty"], root=root
                )

            self.assertEqual(code, 0, stderr.getvalue())
            output = stdout.getvalue()
            self.assertIn("git tag -a 0.1.0-1", output)
            self.assertIn("Strat9-OS 0.1.0 (build 1)", output)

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

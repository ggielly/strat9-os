#!/usr/bin/env python3
"""Tests for Windows QEMU detection and temporary-directory installation."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools/scripts/run-gui-qemu.py"


def load_module():
    spec = importlib.util.spec_from_file_location("run_gui_qemu", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RUN = load_module()


class RunGuiQemuTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="run-qemu-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def test_windows_finds_env_then_cached_project_qemu(self):
        cached = self.root / "cache" / "qemu-20261218" / "qemu-system-x86_64.exe"
        cached.parent.mkdir(parents=True)
        cached.write_bytes(b"exe")
        explicit = self.root / "custom-qemu.exe"
        explicit.write_bytes(b"exe")

        self.assertEqual(
            RUN.find_qemu(env={}, cache_dir=self.root / "cache", platform_name="Windows"),
            cached,
        )
        self.assertEqual(
            RUN.find_qemu(
                env={"QEMU": str(explicit)},
                cache_dir=self.root / "cache",
                platform_name="Windows",
            ),
            explicit,
        )

    def test_latest_windows_installer_parser_picks_newest_version(self):
        index = """
        qemu-w64-setup-20261213.exe  2026-12-13
        qemu-w64-setup-20261218.exe  2026-12-18
        qemu-w64-setup-20261218.sha512
        """
        url, filename, version = RUN.parse_latest_windows_installer(index)
        self.assertEqual(filename, "qemu-w64-setup-20261218.exe")
        self.assertEqual(version, "20261218")
        self.assertEqual(url, "https://qemu.weilnetz.de/w64/qemu-w64-setup-20261218.exe")
        with self.assertRaises(ValueError):
            RUN.parse_latest_windows_installer("no installer here")

    def test_windows_prompt_download_installs_into_untracked_cache(self):
        cache = self.root / "build-tools-qemu"
        downloaded = []
        installed = []

        def fake_fetch(url):
            self.assertEqual(url, RUN.QEMU_WINDOWS_INDEX)
            return "qemu-w64-setup-20261218.exe"

        def fake_download(url, destination):
            downloaded.append((url, Path(destination)))
            Path(destination).parent.mkdir(parents=True, exist_ok=True)
            Path(destination).write_bytes(b"installer")

        def fake_install(installer, install_dir):
            installed.append((Path(installer), Path(install_dir)))
            qemu = Path(install_dir) / "qemu-system-x86_64.exe"
            qemu.parent.mkdir(parents=True, exist_ok=True)
            qemu.write_bytes(b"exe")

        prompts = []
        qemu = RUN.ensure_qemu(
            platform_name="Windows",
            env={},
            cache_dir=cache,
            input_fn=lambda prompt: prompts.append(prompt) or "y",
            fetch_fn=fake_fetch,
            download_fn=fake_download,
            install_fn=fake_install,
        )
        self.assertEqual(qemu, cache / "qemu-20261218" / "qemu-system-x86_64.exe")
        self.assertEqual(len(prompts), 1)
        self.assertEqual(downloaded[0][1], cache / "qemu-w64-setup-20261218.exe")
        self.assertEqual(installed[0][1], cache / "qemu-20261218")

    def test_windows_silent_install_avoids_elevation(self):
        installer = self.root / "setup.exe"
        install_dir = self.root / "qemu-20261218"
        with mock.patch.object(RUN.subprocess, "run") as run:
            RUN.install_qemu_windows(installer, install_dir)
        command = run.call_args.args[0]
        self.assertEqual(command, [str(installer), "/S", f"/D={install_dir}"])
        self.assertEqual(run.call_args.kwargs["env"]["__COMPAT_LAYER"], "RunAsInvoker")
        self.assertTrue(run.call_args.kwargs["check"])
        self.assertTrue(install_dir.is_dir())

    def test_windows_prompt_can_decline_download(self):
        with self.assertRaisesRegex(ValueError, "declined"):
            RUN.ensure_qemu(
                platform_name="Windows",
                env={},
                cache_dir=self.root / "cache",
                input_fn=lambda prompt: "n",
                fetch_fn=lambda url: "qemu-w64-setup-20261218.exe",
            )

    def test_default_cache_is_inside_ignored_build_directory(self):
        relative = RUN.QEMU_CACHE_DIR.relative_to(RUN.REPO_ROOT)
        self.assertEqual(relative.parts[0], "build")
        ignored = (RUN.REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("build/", ignored)

    def test_windows_command_uses_tcg_and_project_firmware(self):
        fake_build = self.root / "build"
        fake_repo = self.root / "repo"
        (fake_repo / "qemu-stuff").mkdir(parents=True)
        (fake_repo / "qemu-stuff/disk.img").write_bytes(b"disk")
        fake_build.mkdir()
        (fake_build / "strat9-os-uefi.img").write_bytes(b"image")
        qemu = self.root / "qemu" / "qemu-system-x86_64.exe"
        qemu.parent.mkdir()
        qemu.write_bytes(b"exe")
        code = qemu.parent / "share" / "edk2-x86_64-code.fd"
        variables = qemu.parent / "share" / "edk2-i386-vars.fd"
        code.parent.mkdir()
        code.write_bytes(b"code")
        variables.write_bytes(b"vars")
        with mock.patch.object(RUN, "BUILD_DIR", fake_build), mock.patch.object(
            RUN, "REPO_ROOT", fake_repo
        ):
            command = RUN.build_qemu_command(qemu, platform_name="Windows")
        self.assertEqual(command[0], str(qemu))
        self.assertEqual(command[command.index("-accel") + 1], "tcg")
        self.assertEqual(command[command.index("-cpu") + 1], "qemu64")
        self.assertEqual(command[command.index("-vga") + 1], "none")
        debugcon = command[command.index("-debugcon") + 1]
        self.assertTrue(debugcon.startswith("file:"))
        self.assertNotIn(":", debugcon[len("file:") :])
        self.assertIn(f"file={code}", " ".join(command))
        self.assertTrue((fake_build / "OVMF_VARS.fd").is_file())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for shell tooling safety fixes (no QEMU/root required)."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPTS = REPO / "tools/scripts"
ARCHIVE = REPO / "tools/archive_scripts"
BASH = os.environ.get("STRAT9_TEST_BASH") or shutil.which("bash")


def write_executable(path: Path, body: str):
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


class ShellToolTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(BASH, "bash required")
        self.temporary = tempfile.TemporaryDirectory(prefix="shell-tools-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.env = os.environ.copy()
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"

    def run_script(self, script, *args, env=None, cwd=None, timeout=20):
        merged = self.env.copy()
        if env:
            merged.update(env)
        return subprocess.run(
            [BASH, str(script), *map(str, args)],
            cwd=cwd or self.root,
            env=merged,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def test_detached_qemu_passes_arguments_verbatim_without_shell_eval(self):
        marker = self.root / "INJECTED"
        log = self.root / "qemu-argv.txt"
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        write_executable(
            fake_bin / "qemu-system-x86_64",
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$@\" > \"$FAKE_QEMU_LOG\"\n"
            "sleep 0.2\n",
        )
        work = self.root / "work"
        (work / "build").mkdir(parents=True)
        (work / "qemu-stuff").mkdir()
        (work / "build/strat9-os.iso").write_bytes(b"iso")
        (work / "qemu-stuff/disk.img").write_bytes(b"disk")
        malicious = f"$(touch {marker})"
        malicious2 = f"'; touch {marker}; echo '"
        env = {
            "PATH": str(fake_bin) + os.pathsep + self.env["PATH"],
            "STRAT9_WORKDIR": str(work),
            "FAKE_QEMU_LOG": str(log),
        }
        for name in ("run-qemu-nographic.sh", "start-qemu-gui.sh"):
            with self.subTest(script=name):
                log.unlink(missing_ok=True)
                marker.unlink(missing_ok=True)
                result = self.run_script(SCRIPTS / name, "--", malicious, malicious2, env=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                deadline = time.monotonic() + 5
                while not log.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(log.exists(), f"{name} did not launch fake qemu")
                argv = log.read_text(encoding="utf-8").splitlines()
                self.assertIn(malicious, argv)
                self.assertIn(malicious2, argv)
                self.assertFalse(marker.exists(), f"shell injection in {name}")
                pid_file = work / "build" / (
                    "qemu.pid" if "nographic" in name else "qemu-gui.pid"
                )
                self.assertTrue(pid_file.is_file())
        for archive_name in ("run-qemu-nographic.sh", "start-qemu-gui.sh"):
            archive_text = (ARCHIVE / archive_name).read_text(encoding="utf-8")
            self.assertNotIn("nohup bash -lc", archive_text)

    def test_podman_make_quotes_task_and_arguments(self):
        log = self.root / "podman-args.bin"
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        write_executable(
            fake_bin / "podman",
            "#!/usr/bin/env bash\n"
            "if [[ \"$1\" == ps ]]; then\n"
            "  [[ \"$*\" == *-a* ]] && printf 'strat9-os-dev\\n'\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"$1\" == exec ]]; then printf '%s\\0' \"$@\" >> \"$FAKE_PODMAN_LOG\"; fi\n"
            "exit 0\n",
        )
        task = "safe; touch " + str(self.root / "SHOULD_NOT_RUN")
        args = ["arg with spaces", "$(touch also-not-run)"]
        result = self.run_script(
            SCRIPTS / "podman-make.sh", task, *args,
            env={"PATH": str(fake_bin) + os.pathsep + self.env["PATH"],
                 "FAKE_PODMAN_LOG": str(log)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        records = log.read_bytes().split(b"\0")
        texts = [r.decode() for r in records if r]
        command_index = next(i for i, item in enumerate(texts) if item.startswith("cd /workspace"))
        self.assertEqual(texts[command_index - 2:command_index], ["bash", "-lc"])
        remote = texts[command_index]
        self.assertEqual(subprocess.run([BASH, "-n", "-c", remote], capture_output=True).returncode, 0)
        suffix = remote.split("cargo make ", 1)[1]
        self.assertEqual(shlex.split(suffix), [task, *args])
        self.assertFalse((self.root / "SHOULD_NOT_RUN").exists())

    def test_add_gpl_header_excludes_are_not_find_expressions(self):
        tree = self.root / "rust"
        tree.mkdir()
        first = tree / "a.rs"
        second = tree / "b.rs"
        first.write_text("pub fn a() {}\n", encoding="utf-8")
        second.write_text("pub fn b() {}\n", encoding="utf-8")
        result = self.run_script(
            SCRIPTS / "add_gpl_header.sh",
            "--path", tree, "--exclude", "x/ -delete ",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("This file is part of strat9-os", first.read_text())
        self.assertIn("This file is part of strat9-os", second.read_text())
        self.assertEqual(sorted(path.name for path in tree.iterdir()), ["a.rs", "b.rs"])
        missing = self.run_script(SCRIPTS / "add_gpl_header.sh", "--path")
        self.assertNotEqual(missing.returncode, 0)

    def test_create_image_writes_kernel_at_lba17_and_rejects_oversized_boot(self):
        work = self.root / "image-work"
        (work / "build").mkdir(parents=True)
        kernel_dir = work / "target/x86_64-unknown-none/release"
        kernel_dir.mkdir(parents=True)
        boot = bytes(range(256)) * 2 + b"boot!"
        kernel = (b"K" * 512) + b"tail"  # non-sector-multiple kernel
        (work / "build/boot.bin").write_bytes(boot)
        (kernel_dir / "kernel").write_bytes(kernel)
        result = self.run_script(SCRIPTS / "create-image.sh", cwd=work, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        image = work / "build/strat9-os.img"
        self.assertEqual(image.stat().st_size, 64 * 1024 * 1024)
        with image.open("rb") as handle:
            self.assertEqual(handle.read(len(boot)), boot)
            handle.seek(17 * 512)
            self.assertEqual(handle.read(len(kernel)), kernel)
            handle.seek(17 * 512 + len(kernel))
            self.assertEqual(handle.read(512), b"\0" * 512)

        (work / "build/boot.bin").write_bytes(b"x" * (17 * 512 + 1))
        image.unlink()
        result = self.run_script(SCRIPTS / "create-image.sh", cwd=work, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertIn("exceeds", result.stderr)
        self.assertFalse(image.exists())

    def test_create_uboot_image_rejects_unsafe_env_before_tooling(self):
        result = self.run_script(
            SCRIPTS / "create-uboot-image.sh",
            env={"STRAT9_IMAGE_BASENAME": "../escape"},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid STRAT9_IMAGE_BASENAME", result.stderr)
        result = self.run_script(
            SCRIPTS / "create-uboot-image.sh",
            env={"STRAT9_PROFILE": "../release"},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid STRAT9_PROFILE", result.stderr)

    def test_demo_vm_dry_run_validates_ports_and_does_not_echo_password(self):
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        write_executable(fake_bin / "qemu-system-x86_64", "#!/usr/bin/env bash\nexit 99\n")
        image = self.root / "image.img"
        image.write_bytes(b"fixture")
        ovmf_code = self.root / "OVMF_CODE.fd"
        ovmf_vars = self.root / "OVMF_VARS.fd"
        ovmf_code.write_bytes(b"code")
        ovmf_vars.write_bytes(b"vars")
        env = {
            "PATH": str(fake_bin) + os.pathsep + self.env["PATH"],
            "OVMF_CODE": str(ovmf_code),
            "OVMF_VARS": str(ovmf_vars),
            "DEMO_VNC_PASSWORD": "very-secret-123",
        }
        result = self.run_script(
            SCRIPTS / "demo-vm.sh", "--dry-run", "--image", image, env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("very-secret-123", result.stdout + result.stderr)
        self.assertIn("password=on", result.stdout)

        env["DEMO_VNC_PASSWORD"] = "line1\nline2"
        result = self.run_script(
            SCRIPTS / "demo-vm.sh", "--dry-run", "--image", image, env=env,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("control characters", result.stderr)

    def test_build_docs_site_uses_private_temp_and_literal_commit_text(self):
        repo = self.root / "docs-repo"
        (repo / "tools/scripts").mkdir(parents=True)
        (repo / "workspace/abi/src").mkdir(parents=True)
        (repo / "docs-site/src").mkdir(parents=True)
        (repo / "docs-site/book").mkdir(parents=True)
        (repo / "docs-site/book/index.html").write_text("<html></html>", encoding="utf-8")
        shutil.copy(SCRIPTS / "build-docs-site.sh", repo / "tools/scripts/build-docs-site.sh")
        shutil.copy(SCRIPTS / "update_changelog.py", repo / "tools/scripts/update_changelog.py")
        (repo / "workspace/abi/src/lib.rs").write_text(
            "pub const ABI_VERSION_MAJOR: u16 = 1;\npub const ABI_VERSION_MINOR: u16 = 2;\n",
            encoding="utf-8",
        )
        markers = "<!-- AUTO-ABI-CHANGELOG:START -->\nold\n<!-- AUTO-ABI-CHANGELOG:END -->\n"
        (repo / "docs-site/src/abi-changelog.md").write_text(markers, encoding="utf-8")
        (repo / "docs-site/src/changelog.md").write_text(
            markers.replace("ABI-", ""), encoding="utf-8"
        )
        (repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
        fake_bin = self.root / "doc-bin"
        fake_bin.mkdir()
        write_executable(
            fake_bin / "git",
            "#!/usr/bin/env bash\n"
            "case \"$*\" in\n"
            "  *--pretty=*) printf -- '- 2026-01-01 [abc](https://example/abc) subj \\\\1 \\\\g<0>\\n' ;;\n"
            "  *rev-list*) echo 12 ;;\n"
            "  *describe*) echo v1 ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n",
        )
        write_executable(
            fake_bin / "cargo",
            "#!/usr/bin/env bash\n"
            "if [[ \"$*\" == *\"metadata\"* ]]; then\n"
            "  printf '%s\\n' '{\"packages\":[{\"id\":\"id1\",\"name\":\"demo\"}],\"workspace_members\":[\"id1\"]}'\n"
            "fi\n"
            "exit 0\n",
        )
        write_executable(fake_bin / "mdbook", "#!/usr/bin/env bash\nexit 0\n")
        tmpdir = self.root / "docs-tmp"
        tmpdir.mkdir()
        env = {
            "PATH": str(fake_bin) + os.pathsep + self.env["PATH"],
            "TMPDIR": str(tmpdir),
        }
        result = self.run_script(
            repo / "tools/scripts/build-docs-site.sh", env=env, cwd=repo, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        abi = (repo / "docs-site/src/abi-changelog.md").read_text(encoding="utf-8")
        self.assertIn(r"\1", abi)
        self.assertIn(r"\g<0>", abi)
        self.assertEqual(list(tmpdir.iterdir()), [])
        self.assertTrue((repo / "build/docs-site/index.html").is_file())

    def test_network_scripts_reject_invalid_names_and_guest_ip(self):
        result = self.run_script(
            SCRIPTS / "net-tap-routed.sh", "status",
            env={"STRAT9_TAP_IFACE": "../escape", "STRAT9_SUDO": ""},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid TAP interface", result.stderr)
        result = self.run_script(
            SCRIPTS / "net-tap-routed.sh", "check", "-oProxyCommand=bad",
            env={"STRAT9_SUDO": ""},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid guest IPv4", result.stderr)
        result = self.run_script(
            ARCHIVE / "net/setup-tap-routed.sh", "bad;interface",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid uplink interface", result.stderr)

    def test_xvfb_scripts_validate_display_geometry_and_depth(self):
        run_dir = self.root / "vnc"
        env = {"STRAT9_VNC_RUN_DIR": str(run_dir)}
        for script in (SCRIPTS / "start-xvfb-vnc.sh", SCRIPTS / "stop-xvfb-vnc.sh"):
            for args in (["../escape"],):
                result = self.run_script(script, *args, env=env)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("invalid X display number", result.stderr)
        result = self.run_script(SCRIPTS / "start-xvfb-vnc.sh", "1", "1024x768;bad", env=env)
        self.assertEqual(result.returncode, 2)
        result = self.run_script(SCRIPTS / "start-xvfb-vnc.sh", "1", "1024x768", "99", env=env)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(run_dir.exists())

    def test_publish_and_demo_scripts_reject_unsafe_env_before_running_tools(self):
        marker = self.root / "TOOL_CALLED"
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        write_executable(fake_bin / "cargo", f"#!/usr/bin/env bash\ntouch {marker}\nexit 99\n")
        write_executable(fake_bin / "git", f"#!/usr/bin/env bash\ntouch {marker}\nexit 99\n")
        env = {
            "PATH": str(fake_bin) + os.pathsep + self.env["PATH"],
            "VHOST_SSH_PORT": "2223; touch " + str(marker),
            "VHOST_REMOTE_PATH": "/srv/www'; touch " + str(marker) + '; echo \'',
        }
        doc = self.run_script(REPO / "publish-doc.sh", "--no-vhost-upload", env=env)
        self.assertEqual(doc.returncode, 1)
        self.assertIn("invalid VHOST_SSH_PORT", doc.stderr)
        demo = self.run_script(REPO / "publish-demo.sh", "--no-upload", env=env)
        self.assertEqual(demo.returncode, 1)
        self.assertIn("invalid VHOST_SSH_PORT", demo.stderr)
        self.assertFalse(marker.exists())
        demo_port = self.run_script(
            SCRIPTS / "demo-vm.sh", "--vnc-port", "99999", "--dry-run",
            env={"PATH": str(fake_bin) + os.pathsep + self.env["PATH"]},
        )
        self.assertEqual(demo_port.returncode, 1)
        self.assertIn("invalid --vnc-port", demo_port.stderr)

    def test_publish_crates_refuses_dirty_tree_and_bad_manifest(self):
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        called = self.root / "CARGO_CALLED"
        write_executable(fake_bin / "git", "#!/usr/bin/env bash\nprintf ' M dirty\\n'\nexit 0\n")
        write_executable(fake_bin / "cargo", f"#!/usr/bin/env bash\ntouch {called}\nexit 0\n")
        env = {
            "PATH": str(fake_bin) + os.pathsep + self.env["PATH"],
            "HOME": str(self.root / "home"),
            "CRATES_IO_CONFIRM": "publish",
        }
        result = self.run_script(REPO / "scripts/publish-crates.sh", "--publish", "--only", "strat9-abi", env=env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("refusing to publish from a dirty working tree", result.stderr)
        self.assertFalse(called.exists())

        manifest = self.root / "bad.manifest"
        manifest.write_text("strat9-abi|../escape\n", encoding="utf-8")
        result = self.run_script(
            REPO / "scripts/publish-crates.sh", "--dry-run",
            env={"PATH": str(fake_bin) + os.pathsep + self.env["PATH"],
                 "MANIFEST": str(manifest)},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid crate path", result.stderr)


if __name__ == "__main__":
    unittest.main()

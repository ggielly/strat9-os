#!/usr/bin/env python3
"""Regression tests for the Python s9vm QEMU gate (no QEMU launch)."""
import argparse
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools/scripts/qemu-s9vm.py"


def load_module():
    spec = importlib.util.spec_from_file_location("qemu_s9vm", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GATE = load_module()


class QemuS9vmTests(unittest.TestCase):
    def test_strip_sgr_cleans_verdict_tokens(self):
        raw = "\x1b[32m[s9vm] selftest PASS: ok\x1b[0m\r\n"
        self.assertEqual(GATE.strip_sgr(raw), "[s9vm] selftest PASS: ok\r\n")

    def test_failure_markers(self):
        self.assertTrue(GATE.failure_seen("[s9vm] selftest FAIL: boom"))
        self.assertTrue(GATE.failure_seen("[s9vm] something FAIL"))
        self.assertTrue(GATE.failure_seen("[s9vm-vmm] RESULT: BLOCKED (x)"))
        self.assertTrue(GATE.failure_seen("[s9vm-vmm] RESULT: SKIP"))
        self.assertTrue(GATE.failure_seen("[s9vm] VT-x absent"))
        self.assertTrue(GATE.failure_seen("[s9vm] platform unusable"))
        self.assertTrue(GATE.failure_seen("[s9vm] activation failed"))
        self.assertTrue(GATE.failure_seen("[s9vm] ready on AMD-V"))
        self.assertFalse(GATE.failure_seen("[s9vm] selftest PASS: ok"))
        self.assertFalse(GATE.failure_seen("[s9vm-vmm] RESULT: PASS"))

    def test_all_markers_requires_ready_and_every_default_pass(self):
        ready = "[s9vm] ready (2 CPU activated)\n"
        samples = (
            "[s9vm] selftest PASS: ok",
            "[s9vm] consoletest PASS: ok",
            "[s9vm] nettest PASS: ok",
            "[s9vm] blktest PASS: ok",
            "[s9vm] irqtest PASS: ok",
            "[s9vm] loadertest PASS: ok",
            "[s9vm] acpitest PASS: ok",
            "[s9vm] guestostest PASS: ok",
            "[s9vm] smptest PASS: ok",
            "[s9vm-vmm] RESULT: PASS",
            "[s9vm-vmm] daemon selftest PASS",
        )
        self.assertEqual(len(GATE.PASS_MARKERS), len(samples))
        text = ready + "\n".join(samples)
        self.assertTrue(GATE.all_markers_seen(text))
        for sample in samples:
            without = "\n".join(s for s in samples if s != sample)
            self.assertFalse(GATE.all_markers_seen(ready + without), sample)
        self.assertFalse(GATE.all_markers_seen("\n".join(GATE.PASS_MARKERS)))
        self.assertTrue(GATE.all_markers_seen(ready + "custom ok", ["custom"]))
        self.assertFalse(GATE.all_markers_seen(ready + "other ok", ["custom"]))

    def test_positive_int(self):
        self.assertEqual(GATE.positive_int("180"), 180)
        for bad in ("0", "-1", "1.5", "", "abc", "12345678"):
            with self.assertRaises(argparse.ArgumentTypeError):
                GATE.positive_int(bad)

    def test_qemu_path_relative_and_comma_escaped(self):
        self.assertEqual(
            GATE.qemu_path(REPO / "build" / "a,b.iso"), "build/a,,b.iso"
        )
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "x,y" / "OVMF_VARS.fd"
            shown = GATE.qemu_path(outside)
            self.assertNotIn(",", shown.replace(",,", ""))
            self.assertIn(",,", shown)

    def test_build_qemu_args_for_kvm_and_tcg(self):
        iso = REPO / "build" / "s9vm-test-uefi.iso"
        code = REPO / "build" / "OVMF_CODE.fd"
        vars_copy = REPO / "build" / "run" / "OVMF_VARS.fd"
        serial = REPO / "build" / "s9vm-kvm.log"
        args = GATE.build_qemu_args(
            Path("qemu-system-x86_64"), "tcg", "qemu64", iso, code, vars_copy, serial
        )
        self.assertEqual(args[0], "qemu-system-x86_64")
        self.assertEqual(args[args.index("-accel") + 1], "tcg,tb-size=256")
        self.assertEqual(args[args.index("-cpu") + 1], "qemu64")
        self.assertEqual(args[args.index("-machine") + 1], "q35")
        self.assertEqual(args[args.index("-smp") + 1], "2")
        self.assertEqual(args[args.index("-m") + 1], "2G")
        self.assertIn("if=pflash,format=raw,readonly=on,file=build/OVMF_CODE.fd", args)
        self.assertIn("if=pflash,format=raw,file=build/run/OVMF_VARS.fd", args)
        self.assertIn("file:build/s9vm-kvm.log", args)
        self.assertEqual(args[args.index("-display") + 1], "none")
        self.assertEqual(args[args.index("-monitor") + 1], "stdio")
        self.assertIn("-no-reboot", args)
        self.assertIn("-no-shutdown", args)
        kvm = GATE.build_qemu_args(
            Path("qemu-system-x86_64"), "kvm", "host,+vmx", iso, code, vars_copy, serial
        )
        self.assertEqual(kvm[kvm.index("-accel") + 1], "kvm")
        self.assertEqual(kvm[kvm.index("-cpu") + 1], "host,+vmx")

    def test_resolve_accel_tcg_is_explicit_and_never_satisfies_nested(self):
        self.assertEqual(GATE.resolve_accel("tcg", False, "Windows"), ("tcg", "qemu64"))
        with self.assertRaises(GATE.GateError):
            GATE.resolve_accel("tcg", True, "Linux")

    def test_resolve_accel_auto_falls_back_to_tcg_off_linux(self):
        self.assertEqual(GATE.resolve_accel("auto", False, "Windows"), ("tcg", "qemu64"))
        with self.assertRaises(GATE.GateError):
            GATE.resolve_accel("auto", True, "Windows")

    def test_resolve_accel_explicit_kvm_never_falls_back(self):
        with self.assertRaises(GATE.GateError):
            GATE.resolve_accel("kvm", False, "Windows")
        with self.assertRaises(GATE.GateError):
            GATE.resolve_accel("bogus", False, "Linux")

    def test_find_ovmf_explicit_pair_requires_both_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = Path(tmp) / "OVMF_CODE.fd"
            vars_file = Path(tmp) / "OVMF_VARS.fd"
            code.write_bytes(b"code")
            vars_file.write_bytes(b"vars")
            self.assertEqual(
                GATE.find_ovmf_pair(
                    Path("qemu"), {"OVMF_CODE": str(code), "OVMF_VARS": str(vars_file)}
                ),
                (code, vars_file),
            )
            with self.assertRaises(GATE.GateError):
                GATE.find_ovmf_pair(Path("qemu"), {"OVMF_CODE": str(code), "OVMF_VARS": ""})
            with self.assertRaises(GATE.GateError):
                GATE.find_ovmf_pair(
                    Path("qemu"),
                    {"OVMF_CODE": str(code), "OVMF_VARS": str(Path(tmp) / "absent.fd")},
                )

    def test_find_ovmf_discovers_pair_next_to_qemu_share(self):
        with tempfile.TemporaryDirectory() as tmp:
            qemu = Path(tmp) / "bin" / "qemu-system-x86_64"
            qemu.parent.mkdir(parents=True)
            qemu.write_bytes(b"")
            share = qemu.parent / "share"
            share.mkdir()
            code = share / "OVMF_CODE_4M.fd"
            vars_file = share / "OVMF_VARS_4M.fd"
            code.write_bytes(b"code")
            vars_file.write_bytes(b"vars")
            found = GATE.find_ovmf_pair(qemu, {}, roots=[share])
            self.assertEqual(found, (code, vars_file))
            with self.assertRaises(GATE.GateError):
                GATE.find_ovmf_pair(qemu, {}, roots=[share / "missing"])

    def test_find_qemu_explicit_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            qemu = Path(tmp) / "qemu-system-x86_64.exe"
            qemu.write_bytes(b"")
            self.assertEqual(GATE.find_qemu({"QEMU": str(qemu)}, "Windows"), qemu)
            with self.assertRaises(GATE.GateError):
                GATE.find_qemu({"QEMU": str(Path(tmp) / "absent")}, "Windows")

    def test_find_qemu_reuses_gui_runner_and_allows_windows_install(self):
        fake = mock.Mock()
        fake.find_qemu.return_value = None
        with mock.patch.object(GATE, "_load_gui_runner", return_value=fake):
            with self.assertRaises(GATE.GateError):
                GATE.find_qemu({}, "Windows", allow_install=False)
            fake.find_qemu.assert_called_once()
        with tempfile.TemporaryDirectory() as tmp:
            installed = Path(tmp) / "qemu-system-x86_64.exe"
            installed.write_bytes(b"")
            fake = mock.Mock()
            fake.ensure_qemu.return_value = installed
            with mock.patch.object(GATE, "_load_gui_runner", return_value=fake):
                self.assertEqual(GATE.find_qemu({}, "Windows", allow_install=True), installed)
            fake.ensure_qemu.assert_called_once_with(platform_name="Windows", env={})

    def test_find_ovmf_accepts_gui_runner_vars_template_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = Path(tmp) / "code.fd"
            vars_file = Path(tmp) / "vars.fd"
            code.write_bytes(b"c")
            vars_file.write_bytes(b"v")
            self.assertEqual(
                GATE.find_ovmf_pair(
                    Path("qemu"),
                    {
                        "OVMF_CODE": str(code),
                        "OVMF_VARS_TEMPLATE": str(vars_file),
                    },
                ),
                (code, vars_file),
            )

    def test_shared_gui_runner_exposes_install_and_firmware(self):
        runner = GATE._load_gui_runner()
        self.assertTrue(callable(runner.ensure_qemu))
        self.assertTrue(callable(runner.find_qemu))
        self.assertTrue(callable(runner.find_firmware))

    def test_harness_has_no_bash_dependency(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("qemu-s9vm-kvm.sh", source)
        self.assertIn("S9VM_REQUIRE_NESTED", source)
        self.assertIn("ENVIRONMENT-FAIL", source)


if __name__ == "__main__":
    unittest.main()
